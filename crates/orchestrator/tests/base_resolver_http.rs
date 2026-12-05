//! A device that moves base across a node restart (http while unprovisioned,
//! https once the restart applied provisioning), played by two in-process fakes
//! on 127.0.0.1: A goes away on the restart, B answers with the rotated node boot.
//! The fakes serve the legacy tree, or `/v1` in the node form.
#![cfg(feature = "dialect-legacy")]

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    extract::{Path, Request, State},
    http::{
        header::{AUTHORIZATION, LOCATION},
        HeaderMap, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use orchestrator::{
    flash_keystore, flash_keystore_activated, flash_keystore_with_resolver, BaseResolver, Dialect,
    ProbingBaseResolver, RigToken,
};
use serde_json::{json, Value};
use sovd_client::testing::TestServer;
use sumo_sovd_flash_engine::TokenSource;

/// One base of the device. A and B share `node_boot` and `restarts` (it is one
/// node); only A goes away once restarted.
#[derive(Clone)]
struct Device {
    /// The hsm's declared `x-ota-update-mode` `reset_kind`; `None` = not declared.
    reset_kind: Option<&'static str>,
    node_boot: Arc<AtomicU32>,
    restarts: Arc<AtomicU32>,
    /// Set by the node restart; a base with `goes_away` drops every request after.
    restarted: Arc<AtomicBool>,
    goes_away: bool,
    /// Every request this base received, as `METHOD path`.
    seen: Arc<Mutex<Vec<String>>>,
    /// The requests in `seen` that carried an `Authorization` header.
    authorized: Arc<Mutex<Vec<String>>>,
    /// The `/updates` phase the last lifecycle verb reached.
    phase: Arc<Mutex<&'static str>>,
    /// The bearer the node restart demands (`None` = unauthenticated). Models
    /// the keystore's trust anchor making the device require one once installed;
    /// only the restart PUT is gated — whether the node manager also gates status reads
    /// after the install is not knowable here, so the fake doesn't.
    restart_bearer: Option<&'static str>,
    /// The status the node restart answers a missing or wrong bearer with.
    restart_refusal: StatusCode,
    /// The hsm's path and the node-level prefix of the tree served.
    hsm: &'static str,
    node_level: &'static str,
}

impl Device {
    fn new(reset_kind: Option<&'static str>) -> Self {
        Self {
            reset_kind,
            node_boot: Arc::new(AtomicU32::new(1)),
            restarts: Arc::new(AtomicU32::new(0)),
            restarted: Arc::new(AtomicBool::new(false)),
            goes_away: true,
            seen: Arc::new(Mutex::new(Vec::new())),
            authorized: Arc::new(Mutex::new(Vec::new())),
            phase: Arc::new(Mutex::new("prepare")),
            restart_bearer: None,
            restart_refusal: StatusCode::UNAUTHORIZED,
            hsm: "/vehicle/v1/components/hsm",
            node_level: "/vehicle/v1",
        }
    }

    /// The same device serving `/v1` in the node form, as node `node`.
    #[cfg(feature = "dialect-v1")]
    fn on_v1(self) -> Self {
        Self {
            hsm: "/v1/components/node/subcomponents/hsm",
            node_level: "/v1/components/node",
            ..self
        }
    }

    /// The same node, answering on another base that stays up.
    fn other_base(&self) -> Self {
        Self {
            goes_away: false,
            seen: Arc::new(Mutex::new(Vec::new())),
            authorized: Arc::new(Mutex::new(Vec::new())),
            ..self.clone()
        }
    }
}

async fn record_or_drop(State(d): State<Device>, req: Request, next: Next) -> Response {
    if d.goes_away && d.restarted.load(Ordering::SeqCst) {
        // Unwinds this connection's task, so hyper drops the socket with no
        // reply — a connect-level failure to the client, as a dead base gives.
        panic!("simulated base gone after the node restart: connection dropped");
    }
    let line = format!("{} {}", req.method(), req.uri().path());
    if req.headers().contains_key(AUTHORIZATION) {
        d.authorized.lock().unwrap().push(line.clone());
    }
    d.seen.lock().unwrap().push(line);
    next.run(req).await
}

async fn components() -> Json<Value> {
    Json(json!({"items": [{"id": "hsm", "name": "HSM", "type": "hsm"}]}))
}

async fn node_listing() -> Json<Value> {
    Json(json!({"items": [{"id": "node", "name": "node", "type": "node"}]}))
}

async fn update_mode(State(d): State<Device>) -> Json<Value> {
    let mut mode = json!({"update_mode": "singleshot", "supports_rollback": false});
    if let Some(kind) = d.reset_kind {
        mode["reset_kind"] = json!(kind);
    }
    Json(json!({"did": null, "value": mode}))
}

async fn open_update(State(d): State<Device>) -> (StatusCode, Json<Value>) {
    let base = format!("{}/updates/u1", d.hsm);
    (
        StatusCode::CREATED,
        Json(json!({
            "update_id": "u1",
            "href": base,
            "bulk_data_href": format!("{base}/bulk-data"),
            "executions_href": format!("{base}/executions"),
        })),
    )
}

async fn upload_part(
    State(d): State<Device>,
    Path((id, part)): Path<(String, String)>,
) -> Json<Value> {
    Json(json!({
        "part_id": part,
        "size": 0,
        "sha256": "",
        "href": format!("{}/updates/{id}/bulk-data/{part}", d.hsm),
    }))
}

/// `/v1`: a part is created by a POST on the update's bulk-data collection.
async fn create_part(State(d): State<Device>, Path(id): Path<String>) -> Response {
    let href = format!("{}/updates/{id}/bulk-data/manifest", d.hsm);
    (
        StatusCode::CREATED,
        [(LOCATION, href)],
        Json(json!({"id": "manifest"})),
    )
        .into_response()
}

async fn prepare(State(d): State<Device>) -> StatusCode {
    *d.phase.lock().unwrap() = "prepare";
    StatusCode::ACCEPTED
}

async fn execute(State(d): State<Device>) -> StatusCode {
    *d.phase.lock().unwrap() = "execute";
    StatusCode::ACCEPTED
}

/// Singleshot: each verb completes at once, execute without awaiting a verdict.
async fn update_status(State(d): State<Device>) -> Json<Value> {
    Json(json!({"phase": *d.phase.lock().unwrap(), "status": "completed"}))
}

/// The hsm's heartbeat `boot_id` follows the node boot, so a restart of
/// either kind rotates it.
async fn component_status(State(d): State<Device>) -> Json<Value> {
    let boot = d.node_boot.load(Ordering::SeqCst);
    Json(json!({
        "status": "ready",
        "x-runtime": {"boot_id": boot, "node_boot_id": format!("node-{boot}")},
    }))
}

/// The refusal a restart gets without the bearer the device demands, if any.
fn restart_refused(d: &Device, headers: &HeaderMap) -> Option<Response> {
    let want = d.restart_bearer?;
    let got = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    if got == Some(&format!("Bearer {want}")) {
        return None;
    }
    let body = json!({
        "error_code": "insufficient-access-rights",
        "message": "missing or malformed bearer token",
    });
    Some((d.restart_refusal, Json(body)).into_response())
}

async fn node_restart(State(d): State<Device>, headers: HeaderMap) -> Response {
    if let Some(refusal) = restart_refused(&d, &headers) {
        return refusal;
    }
    d.restarts.fetch_add(1, Ordering::SeqCst);
    d.node_boot.fetch_add(1, Ordering::SeqCst);
    d.restarted.store(true, Ordering::SeqCst);
    StatusCode::ACCEPTED.into_response()
}

/// The hsm restarting alone: its heartbeat rotates, the node stays on its base.
async fn component_restart(State(d): State<Device>, headers: HeaderMap) -> Response {
    if let Some(refusal) = restart_refused(&d, &headers) {
        return refusal;
    }
    d.restarts.fetch_add(1, Ordering::SeqCst);
    d.node_boot.fetch_add(1, Ordering::SeqCst);
    Json(json!({"status": "completed", "reset_type": "hard"})).into_response()
}

async fn boot_id(State(d): State<Device>) -> String {
    format!("\"boot-{}\"", d.node_boot.load(Ordering::SeqCst))
}

async fn ecu_id() -> &'static str {
    "ecu-thumbprint"
}

async fn serve(d: Device) -> TestServer {
    let (hsm, node) = (d.hsm, d.node_level);
    let listing = hsm.trim_end_matches("/hsm");
    let router = Router::new()
        .route(listing, get(components))
        .route(&format!("{hsm}/data/x-ota-update-mode"), get(update_mode))
        .route(&format!("{hsm}/updates"), post(open_update))
        .route(
            &format!("{hsm}/updates/{{id}}/bulk-data/{{part}}"),
            put(upload_part),
        )
        .route(
            &format!("{hsm}/updates/{{id}}/bulk-data"),
            post(create_part),
        )
        .route(&format!("{hsm}/updates/{{id}}/prepare"), put(prepare))
        .route(&format!("{hsm}/updates/{{id}}/execute"), put(execute))
        .route(&format!("{hsm}/updates/{{id}}/status"), get(update_status))
        .route(&format!("{hsm}/status"), get(component_status))
        .route(&format!("{hsm}/status/restart"), put(component_restart))
        .route(&format!("{hsm}/x-ecu-id"), get(ecu_id))
        .route(&format!("{node}/status/restart"), put(node_restart))
        .route(&format!("{node}/status/x-boot-id"), get(boot_id));
    // `/v1` node discovery: the node is the one top-level component.
    let router = if listing == "/vehicle/v1/components" {
        router
    } else {
        router.route("/v1/components", get(node_listing))
    };
    let router = router
        .layer(middleware::from_fn_with_state(d.clone(), record_or_drop))
        .with_state(d);
    TestServer::start(router).await.expect("SOVD test server")
}

/// `before` until the node restart was issued, `after` from then on — where
/// the device answers, as the caller knows it.
struct MovesOnRestart {
    restarted: Arc<AtomicBool>,
    before: String,
    after: String,
    calls: Arc<AtomicU32>,
}

impl MovesOnRestart {
    fn new(dev: &Device, before: &TestServer, after: &TestServer) -> Self {
        Self {
            restarted: dev.restarted.clone(),
            before: before.base_url(),
            after: after.base_url(),
            calls: Arc::new(AtomicU32::new(0)),
        }
    }
}

#[async_trait]
impl BaseResolver for MovesOnRestart {
    async fn resolve(&self) -> Option<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Some(if self.restarted.load(Ordering::SeqCst) {
            self.after.clone()
        } else {
            self.before.clone()
        })
    }
}

/// The engine only needs a well-formed COSE_Key; the opaque keystore never
/// validates against it.
fn dummy_trust_anchor() -> Vec<u8> {
    let mut key = vec![0xA3, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
    key.extend_from_slice(&[0u8; 32]);
    key
}

#[tokio::test]
async fn keystore_requiring_ecu_reset_restarts_the_node_and_follows_the_device() {
    let dev = Device::new(Some("requires_ecu_reset"));
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;

    let result = flash_keystore_with_resolver(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        Dialect::Legacy,
        false,
        None,
        Arc::new(MovesOnRestart::new(&dev, &a, &b)),
    )
    .await
    .expect("keystore installed and the node restart witnessed on the new base");

    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "exactly one node restart"
    );
    assert_eq!(
        result.base_url,
        b.base_url(),
        "the caller learns the new base"
    );
    assert_eq!(result.components.len(), 1);
    assert_eq!(result.components[0].entity, "hsm");
    assert_eq!(result.components[0].state, "Committed");
}

#[tokio::test]
async fn keystore_without_a_declared_reset_kind_is_not_restarted() {
    let dev = Device::new(None);
    let a = serve(dev.clone()).await;

    let result = flash_keystore(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        Dialect::Legacy,
        false,
        None,
    )
    .await
    .expect("keystore installed");

    assert_eq!(dev.restarts.load(Ordering::SeqCst), 0, "no restart issued");
    assert!(
        !dev.seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.ends_with("/restart")),
        "no restart request of any kind"
    );
    assert_eq!(result.base_url, a.base_url());
    assert_eq!(result.components[0].state, "Committed");
}

/// A device whose keystore install is unauthenticated but whose activation
/// restart demands a bearer (the installed anchor now verifies one).
fn anchored_once_installed() -> Device {
    Device {
        restart_bearer: Some("activation-jwt"),
        ..Device::new(Some("requires_ecu_reset"))
    }
}

#[tokio::test]
async fn keystore_activation_with_the_install_token_is_refused() {
    let dev = anchored_once_installed();
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;

    let err = flash_keystore_with_resolver(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        Dialect::Legacy,
        false,
        None,
        Arc::new(MovesOnRestart::new(&dev, &a, &b)),
    )
    .await
    .expect_err("the empty install token cannot issue the activation restart");

    let msg = err.to_string();
    assert!(msg.contains("401"), "{msg}");
    assert!(msg.contains("bearer token"), "{msg}");
    assert_eq!(dev.restarts.load(Ordering::SeqCst), 0, "restart refused");
}

#[tokio::test]
async fn keystore_activation_uses_the_activation_token() {
    let dev = anchored_once_installed();
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;

    let result = flash_keystore_activated(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        RigToken::fixed("activation-jwt"),
        Dialect::Legacy,
        false,
        None,
        Arc::new(MovesOnRestart::new(&dev, &a, &b)),
    )
    .await
    .expect("installed unauthenticated, activated with the activation token");

    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "exactly one node restart"
    );
    assert_eq!(
        result.base_url,
        b.base_url(),
        "the caller learns the new base"
    );
    assert_eq!(result.components[0].state, "Committed");
}

async fn mint(Json(req): Json<Value>) -> Json<Value> {
    let boot = req["boot_id"].as_str().unwrap_or_default();
    Json(json!({"token": format!("tok-{boot}"), "expires_at": "never"}))
}

/// A minter that counts the tokens it mints.
async fn counting_minter() -> (TestServer, Arc<AtomicU32>) {
    let mints = Arc::new(AtomicU32::new(0));
    let router = Router::new()
        .route(
            "/mint",
            post(
                |State(n): State<Arc<AtomicU32>>, req: Json<Value>| async move {
                    n.fetch_add(1, Ordering::SeqCst);
                    mint(req).await
                },
            ),
        )
        .with_state(mints.clone());
    (TestServer::start(router).await.expect("minter"), mints)
}

#[tokio::test]
async fn keystore_activation_on_plain_http_mints_and_sends_no_token() {
    let (minter, mints) = counting_minter().await;
    let dev = Device::new(Some("requires_ecu_reset"));
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;
    let resolver = Arc::new(MovesOnRestart::new(&dev, &a, &b));
    let activation = RigToken::minting(
        minter.base_url(),
        "op",
        a.base_url(),
        None,
        Dialect::Legacy,
        false,
        None,
    )
    .with_base_resolver(resolver.clone());

    let result = flash_keystore_activated(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        activation,
        Dialect::Legacy,
        false,
        None,
        resolver,
    )
    .await
    .expect("activated by a tokenless restart");

    assert_eq!(
        mints.load(Ordering::SeqCst),
        0,
        "no activation token minted"
    );
    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "exactly one node restart"
    );
    assert_eq!(result.base_url, b.base_url());
    assert_eq!(result.components[0].state, "Committed");
}

#[tokio::test]
async fn keystore_activation_on_plain_http_falls_back_to_the_token_when_refused() {
    let (minter, mints) = counting_minter().await;
    // The token minted against the pre-restart boot is the one the device demands.
    let dev = Device {
        restart_bearer: Some("tok-boot-1"),
        restart_refusal: StatusCode::FORBIDDEN,
        ..Device::new(Some("requires_ecu_reset"))
    };
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;
    let resolver = Arc::new(MovesOnRestart::new(&dev, &a, &b));
    let activation = RigToken::minting(
        minter.base_url(),
        "op",
        a.base_url(),
        None,
        Dialect::Legacy,
        false,
        None,
    )
    .with_base_resolver(resolver.clone());

    let result = flash_keystore_activated(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        activation,
        Dialect::Legacy,
        false,
        None,
        resolver,
    )
    .await
    .expect("tokenless restart refused with 403, activated with the token");

    assert!(mints.load(Ordering::SeqCst) >= 1, "activation token minted");
    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "exactly one node restart"
    );
    assert_eq!(
        dev.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.as_str() == "PUT /vehicle/v1/status/restart")
            .count(),
        2,
        "a refused tokenless restart, then the one with the token"
    );
    assert_eq!(result.base_url, b.base_url());
    assert_eq!(result.components[0].state, "Committed");
}

#[tokio::test]
async fn keystore_local_restart_on_plain_http_falls_back_to_the_token_when_refused() {
    let dev = Device {
        restart_bearer: Some("activation-jwt"),
        restart_refusal: StatusCode::FORBIDDEN,
        ..Device::new(Some("local"))
    };
    let a = serve(dev.clone()).await;

    let result = flash_keystore_activated(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        RigToken::fixed("activation-jwt"),
        Dialect::Legacy,
        false,
        None,
        Arc::new(ProbingBaseResolver::new(
            &a.base_url(),
            Dialect::Legacy,
            false,
            None,
        )),
    )
    .await
    .expect("tokenless hsm restart refused with 403, restarted with the token");

    let restarts = |path: &str| {
        dev.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.as_str() == format!("PUT {path}"))
            .count()
    };
    assert_eq!(
        restarts("/vehicle/v1/components/hsm/status/restart"),
        2,
        "a refused tokenless hsm restart, then the one with the token"
    );
    assert_eq!(restarts("/vehicle/v1/status/restart"), 0, "no node restart");
    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "one effective restart"
    );
    assert_eq!(result.base_url, a.base_url());
    assert_eq!(result.components[0].state, "Committed");
}

/// A keystore activation on `/v1` against `dev` over plain HTTP, its activation
/// token minted on demand by a counting minter: the result and the mint count.
#[cfg(feature = "dialect-v1")]
async fn activate_on_v1_over_plain_http(
    dev: &Device,
) -> (
    Result<orchestrator::FlashResult, orchestrator::Error>,
    u32,
    TestServer,
) {
    let (minter, mints) = counting_minter().await;
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;
    let resolver = Arc::new(MovesOnRestart::new(dev, &a, &b));
    let activation = RigToken::minting(
        minter.base_url(),
        "op",
        a.base_url(),
        None,
        Dialect::V1,
        false,
        None,
    )
    .with_base_resolver(resolver.clone());

    let result = flash_keystore_activated(
        &a.base_url(),
        b"opaque keystore suit".to_vec(),
        dummy_trust_anchor(),
        RigToken::fixed(String::new()),
        activation,
        Dialect::V1,
        false,
        None,
        resolver,
    )
    .await;
    (result, mints.load(Ordering::SeqCst), b)
}

/// The node restarts `dev` received on `/v1`, and how many carried a bearer.
#[cfg(feature = "dialect-v1")]
fn v1_node_restarts(dev: &Device) -> (usize, usize) {
    let restart = "PUT /v1/components/node/status/restart";
    let count = |seen: &Mutex<Vec<String>>| {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|r| r.as_str() == restart)
            .count()
    };
    (count(&dev.seen), count(&dev.authorized))
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_keystore_activation_on_plain_http_mints_and_sends_no_token() {
    let dev = Device::new(Some("requires_ecu_reset")).on_v1();

    let (result, mints, b) = activate_on_v1_over_plain_http(&dev).await;
    let result = result.expect("activated by a tokenless restart");

    assert_eq!(mints, 0, "no activation token minted");
    assert_eq!(
        dev.restarts.load(Ordering::SeqCst),
        1,
        "exactly one node restart"
    );
    assert_eq!(v1_node_restarts(&dev), (1, 0), "one tokenless node restart");
    assert_eq!(result.base_url, b.base_url());
    assert_eq!(result.components[0].state, "Committed");
}

/// On `/v1` a device refusing the tokenless node restart with `refusal` fails
/// the activation: no token is minted, no restart is sent with one.
#[cfg(feature = "dialect-v1")]
async fn v1_refused_tokenless_restart_is_an_error(refusal: StatusCode) {
    let dev = Device {
        restart_bearer: Some("tok-boot-1"),
        restart_refusal: refusal,
        ..Device::new(Some("requires_ecu_reset")).on_v1()
    };

    let (result, mints, _b) = activate_on_v1_over_plain_http(&dev).await;
    let msg = result
        .expect_err("a refused tokenless restart is not retried with the token")
        .to_string();

    assert!(msg.contains("without a token on plain HTTP"), "{msg}");
    assert!(msg.contains("bearer token"), "the device's refusal: {msg}");
    assert_eq!(mints, 0, "no activation token minted");
    assert_eq!(dev.restarts.load(Ordering::SeqCst), 0, "restart refused");
    assert_eq!(
        v1_node_restarts(&dev),
        (1, 0),
        "one tokenless node restart, none with a token"
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_keystore_activation_on_plain_http_refused_with_403_is_an_error() {
    v1_refused_tokenless_restart_is_an_error(StatusCode::FORBIDDEN).await;
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_keystore_activation_on_plain_http_refused_with_401_is_an_error() {
    v1_refused_tokenless_restart_is_an_error(StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn minting_token_follows_the_device_to_a_new_base() {
    let minter = TestServer::start(Router::new().route("/mint", post(mint)))
        .await
        .expect("minter");
    let dev = Device::new(None);
    let a = serve(dev.clone()).await;
    let b = serve(dev.other_base()).await;
    let resolver = Arc::new(MovesOnRestart::new(&dev, &a, &b));
    let calls = resolver.calls.clone();
    let token = RigToken::minting(
        minter.base_url(),
        "op",
        a.base_url(),
        None,
        Dialect::Legacy,
        false,
        None,
    )
    .with_base_resolver(resolver);

    assert_eq!(token.token("hsm").await.expect("minted on A"), "tok-boot-1");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a live base is not re-resolved"
    );

    // The node restarts: A goes away, B answers with the rotated boot.
    dev.node_boot.fetch_add(1, Ordering::SeqCst);
    dev.restarted.store(true, Ordering::SeqCst);
    assert_eq!(
        token.token("hsm").await.expect("re-resolved to B"),
        "tok-boot-2"
    );
    assert_eq!(
        token.token("hsm").await.expect("B remembered"),
        "tok-boot-2"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "re-resolved once, then the remembered base is read directly"
    );
}

#[tokio::test]
async fn probing_resolver_answers_with_the_live_base_or_nowhere() {
    let a = serve(Device::new(None)).await;
    let live = ProbingBaseResolver::new(&a.base_url(), Dialect::Legacy, false, None);
    assert_eq!(live.resolve().await, Some(a.base_url()));

    // Nothing listens on port 1 on either scheme.
    let dead = ProbingBaseResolver::new("http://127.0.0.1:1", Dialect::Legacy, false, None);
    assert_eq!(dead.resolve().await, None);
}

#[tokio::test]
async fn probing_resolver_swaps_the_scheme() {
    let a = serve(Device::new(None)).await;
    let https = a.base_url().replacen("http://", "https://", 1);
    let swapped = ProbingBaseResolver::new(&https, Dialect::Legacy, false, None);
    assert_eq!(swapped.resolve().await, Some(a.base_url()));
}
