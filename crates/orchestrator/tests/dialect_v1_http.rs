//! The orchestrator's device reads on the ISO `/v1` tree: a node server (members
//! under `/v1/components/{node}/subcomponents`, node-level resources under
//! `/v1/components/{node}`) and a flat `/v1` server, played by in-process fakes on
//! 127.0.0.1 that record every request. On `/v1` nothing falls back — not to the
//! legacy tree, not to old-server resource names.
#![cfg(feature = "dialect-v1")]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use orchestrator::{
    campaign_execute, flash_commit_trials, flash_rollback_trials_with, node_update_state,
    unit_identity, unit_restart, unit_wait, BaseResolver, ChannelTarget, Dialect, Error,
    ProbingBaseResolver, RigToken, UpdateTarget,
};
use serde_json::{json, Value};
use sovd_client::testing::TestServer;
use sumo_sovd_flash_engine::TokenSource;

/// Every request a fake received, as `METHOD path`.
type Seen = Arc<Mutex<Vec<String>>>;

async fn record(State(seen): State<Seen>, req: Request, next: Next) -> Response {
    seen.lock()
        .unwrap()
        .push(format!("{} {}", req.method(), req.uri().path()));
    next.run(req).await
}

/// Serve `routes` (anything else answers 404), recording every request.
async fn serve(routes: Router) -> (TestServer, Seen) {
    let seen = Seen::default();
    let router = routes.layer(middleware::from_fn_with_state(seen.clone(), record));
    (
        TestServer::start(router).await.expect("SOVD test server"),
        seen,
    )
}

/// The `/v1` node server's discovery: one top-level component, the node `hpc`,
/// whose subcomponents resource exists.
fn node_server() -> Router {
    Router::new()
        .route(
            "/v1/components",
            get(|| async {
                Json(json!({"items": [
                    {"id": "hpc", "name": "HPC", "href": "/v1/components/hpc"}
                ]}))
            }),
        )
        .route(
            "/v1/components/hpc/subcomponents",
            get(|| async { Json(json!({"items": [{"id": "hsm", "name": "HSM"}]})) }),
        )
}

/// A flat `/v1` server's discovery: several top-level components, so no node
/// (decided without a further request).
fn flat_server() -> Router {
    Router::new().route(
        "/v1/components",
        get(|| async {
            Json(json!({"items": [
                {"id": "hsm", "name": "HSM"},
                {"id": "vm1", "name": "VM 1"}
            ]}))
        }),
    )
}

/// The ISO 17978-3 `ReadValue` of the node update state.
async fn update_state() -> Json<Value> {
    Json(json!({
        "id": "x-update-state",
        "data": {"phase": "Trial", "components": ["vm1"], "node_boot_id": "b-7"}
    }))
}

fn seen(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().clone()
}

fn no_legacy_request(seen: &[String]) {
    assert!(
        seen.iter().all(|r| !r.contains("/vehicle/v1")),
        "a legacy-tree request on /v1: {seen:?}"
    );
}

#[tokio::test]
async fn node_update_state_on_a_node_server_unwraps_the_read_value() {
    let (server, requests) =
        serve(node_server().route("/v1/components/hpc/data/x-update-state", get(update_state)))
            .await;

    let state = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect("node update state");

    assert_eq!(state.phase, "Trial");
    assert_eq!(state.components, ["vm1"]);
    assert_eq!(state.node_boot_id.as_deref(), Some("b-7"));
    assert!(state.is_unresolved());
    assert_eq!(
        seen(&requests),
        [
            "GET /v1/components",
            "GET /v1/components/hpc/subcomponents",
            "GET /v1/components/hpc/data/x-update-state",
        ]
    );
}

#[tokio::test]
async fn node_update_state_on_a_flat_server_reads_the_tree_root() {
    let (server, requests) =
        serve(flat_server().route("/v1/data/x-update-state", get(update_state))).await;

    let state = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect("node update state");

    assert_eq!(state.phase, "Trial");
    assert_eq!(
        seen(&requests),
        ["GET /v1/components", "GET /v1/data/x-update-state"]
    );
}

#[tokio::test]
async fn node_update_state_404_on_v1_is_an_error_not_idle() {
    // Neither x-update-state nor the old-server x-ota-update-state is served.
    let (server, requests) = serve(node_server()).await;

    let err = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect_err("a 404 on /v1 is the answer, not Idle");

    assert!(matches!(err, Error::NodeState(_)), "{err}");
    assert!(err.to_string().contains("404"), "{err}");
    let requests = seen(&requests);
    let reads: Vec<&String> = requests.iter().filter(|r| r.contains("/data/")).collect();
    assert_eq!(
        reads,
        ["GET /v1/components/hpc/data/x-update-state"],
        "exactly one read, no x-ota-update-state retry"
    );
    no_legacy_request(&requests);
}

#[tokio::test]
async fn failed_node_discovery_is_an_error_and_never_a_legacy_fallback() {
    // A device that serves only the legacy tree.
    let (server, requests) = serve(Router::new().route(
        "/vehicle/v1/data/x-update-state",
        get(|| async { Json(json!({"phase": "Idle"})) }),
    ))
    .await;

    let err = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect_err("no /v1 tree, no discovery");

    assert!(matches!(err, Error::Discovery(_)), "{err}");
    assert_eq!(seen(&requests), ["GET /v1/components"]);
}

#[tokio::test]
async fn probing_resolver_probes_the_v1_listing() {
    // No discovery first: the top-level listing is served on both /v1 shapes.
    let (server, requests) = serve(node_server()).await;

    let resolver = ProbingBaseResolver::new(&server.base_url(), Dialect::V1, false, None);

    assert_eq!(resolver.resolve().await, Some(server.base_url()));
    assert_eq!(seen(&requests), ["GET /v1/components"]);
}

/// A minter whose token names the audience and boot it was minted for.
async fn minter() -> TestServer {
    let router = Router::new().route(
        "/mint",
        post(|Json(req): Json<Value>| async move {
            let aud = req["device_id"].as_str().unwrap_or_default().to_string();
            let boot = req["boot_id"].as_str().unwrap_or_default().to_string();
            Json(json!({"token": format!("tok-{aud}-{boot}"), "expires_at": "never"}))
        }),
    );
    TestServer::start(router).await.expect("minter")
}

async fn boot_id() -> &'static str {
    "\"boot-1\""
}

async fn ecu_id() -> &'static str {
    "ecu-thumbprint"
}

#[tokio::test]
async fn minting_token_reads_the_node_form_on_a_node_server() {
    let minter = minter().await;
    let (server, requests) = serve(
        node_server()
            .route("/v1/components/hpc/status/x-boot-id", get(boot_id))
            .route("/v1/components/hpc/subcomponents/hsm/x-ecu-id", get(ecu_id)),
    )
    .await;
    let token = RigToken::minting(
        minter.base_url(),
        "op",
        server.base_url(),
        None,
        Dialect::V1,
        false,
        None,
    );

    assert_eq!(
        token.token("hsm").await.unwrap(),
        "tok-ecu-thumbprint-boot-1"
    );
    assert_eq!(
        token.token("vm1").await.unwrap(),
        "tok-ecu-thumbprint-boot-1"
    );

    assert_eq!(
        seen(&requests),
        [
            // Discovered once, on the first read.
            "GET /v1/components",
            "GET /v1/components/hpc/subcomponents",
            "GET /v1/components/hpc/status/x-boot-id",
            "GET /v1/components/hpc/subcomponents/hsm/x-ecu-id",
            // The second token: the boot is re-read, the cached mint reused.
            "GET /v1/components/hpc/status/x-boot-id",
        ]
    );
}

#[tokio::test]
async fn minting_token_reads_the_flat_form_on_a_flat_server() {
    let minter = minter().await;
    let (server, requests) = serve(
        flat_server()
            .route("/v1/status/x-boot-id", get(boot_id))
            .route("/v1/components/hsm/x-ecu-id", get(ecu_id)),
    )
    .await;
    let token = RigToken::minting(
        minter.base_url(),
        "op",
        server.base_url(),
        None,
        Dialect::V1,
        false,
        None,
    );

    assert_eq!(
        token.token("hsm").await.unwrap(),
        "tok-ecu-thumbprint-boot-1"
    );

    assert_eq!(
        seen(&requests),
        [
            "GET /v1/components",
            "GET /v1/status/x-boot-id",
            "GET /v1/components/hsm/x-ecu-id",
        ]
    );
}

#[tokio::test]
async fn engine_built_by_the_orchestrator_speaks_the_node_form() {
    // The node verdict is not served here, so the commit fails; what matters is
    // where the engine sent it.
    let (server, requests) = serve(node_server()).await;

    flash_commit_trials(
        &server.base_url(),
        RigToken::fixed(String::new()),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect_err("no verdict operation served");

    let requests = seen(&requests);
    assert!(
        requests
            .iter()
            .any(|r| r == "POST /v1/components/hpc/operations/x-update-commit/executions"),
        "{requests:?}"
    );
    no_legacy_request(&requests);
}

// --- the unit's own facts --------------------------------------------------

/// The node document, carrying `x-identification` when `id` is given.
fn node_document(id: Option<&'static str>) -> Router {
    Router::new().route(
        "/v1/components/hpc",
        get(move || async move {
            let mut doc = json!({"id": "hpc", "name": "HPC"});
            if let Some(id) = id {
                doc["x-identification"] = json!(id);
            }
            Json(doc)
        }),
    )
}

async fn update_target() -> Json<Value> {
    Json(json!({
        "id": "x-ota-update-target",
        "data": {"architecture": "arm64", "device": "Dev Kit 2"}
    }))
}

#[tokio::test]
async fn unit_identity_reads_both_facts_verbatim() {
    let (server, requests) = serve(node_server().merge(node_document(Some("unit-7"))).route(
        "/v1/components/hpc/data/x-ota-update-target",
        get(update_target),
    ))
    .await;

    let id = unit_identity(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect("unit identity");

    assert_eq!(id.identification.as_deref(), Some("unit-7"));
    assert_eq!(
        id.update_target,
        Some(UpdateTarget {
            device: "Dev Kit 2".into(),
            architecture: "arm64".into(),
        })
    );
    assert_eq!(
        seen(&requests),
        [
            "GET /v1/components",
            "GET /v1/components/hpc/subcomponents",
            "GET /v1/components/hpc",
            "GET /v1/components/hpc/data/x-ota-update-target",
        ]
    );
}

#[tokio::test]
async fn unit_identity_without_a_target_is_none() {
    let (server, _) = serve(node_server().merge(node_document(Some("unit-7")))).await;

    let id = unit_identity(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect("a 404 target is no target, not an error");

    assert_eq!(id.identification.as_deref(), Some("unit-7"));
    assert_eq!(id.update_target, None);
}

#[tokio::test]
async fn unit_identity_without_the_member_is_none() {
    let (server, _) = serve(node_server().merge(node_document(None)).route(
        "/v1/components/hpc/data/x-ota-update-target",
        get(update_target),
    ))
    .await;

    let id = unit_identity(&server.base_url(), Dialect::V1, false, None)
        .await
        .expect("unit identity");

    assert_eq!(id.identification, None);
    assert!(id.update_target.is_some());
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn unit_identity_on_the_legacy_tree_asks_nothing() {
    let (server, requests) = serve(node_server()).await;

    let id = unit_identity(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("unit identity");

    assert_eq!(id.identification, None);
    assert_eq!(id.update_target, None);
    assert!(seen(&requests).is_empty());
}

/// A node update state `data`, as its `ReadValue`.
fn state_route(data: Value) -> Router {
    Router::new().route(
        "/v1/components/hpc/data/x-update-state",
        get(move || {
            let data = data.clone();
            async move { Json(json!({"id": "x-update-state", "data": data})) }
        }),
    )
}

#[tokio::test]
async fn node_update_state_reads_the_reboot_reason_and_its_absence() {
    let (server, _) = serve(node_server().merge(state_route(json!({
        "phase": "RebootPending", "reboot_reason": "rollback", "components": ["vm1"]
    }))))
    .await;
    let state = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .unwrap();
    assert_eq!(state.reboot_reason.as_deref(), Some("rollback"));

    let (server, _) =
        serve(node_server().route("/v1/components/hpc/data/x-update-state", get(update_state)))
            .await;
    let state = node_update_state(&server.base_url(), Dialect::V1, false, None)
        .await
        .unwrap();
    assert_eq!(state.reboot_reason, None);
}

// --- the open-update refusal -------------------------------------------------

/// Run a campaign on a unit whose update state is `data`; the towers are never
/// reached. The error and every request the unit saw.
async fn campaign_on(data: Value) -> (Error, Vec<String>) {
    let (server, requests) = serve(node_server().merge(state_route(data))).await;
    let err = campaign_execute(
        &server.base_url(),
        "http://127.0.0.1:1",
        "http://127.0.0.1:1",
        &ChannelTarget::channel("stable"),
        "unit-7",
        false,
        RigToken::fixed(String::new()),
        Dialect::V1,
        false,
        None,
        None,
    )
    .await
    .expect_err("refused");
    (err, seen(&requests))
}

#[tokio::test]
async fn campaign_is_refused_on_an_open_trial() {
    let (err, requests) =
        campaign_on(json!({"phase": "Trial", "components": ["vm1", "vm2"]})).await;

    assert!(matches!(err, Error::UpdateOpen { .. }), "{err}");
    let msg = err.to_string();
    assert!(
        msg.contains("phase Trial, members [\"vm1\", \"vm2\"]"),
        "{msg}"
    );
    assert!(
        msg.contains("committed, rolled back or the node restarted"),
        "{msg}"
    );
    assert!(
        requests.iter().all(|r| r.starts_with("GET ")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn campaign_is_refused_on_an_owed_restart() {
    let (err, requests) = campaign_on(json!({
        "phase": "RebootPending", "reboot_reason": "rollback", "components": ["vm1"]
    }))
    .await;

    assert!(matches!(err, Error::UpdateOpen { .. }), "{err}");
    let msg = err.to_string();
    assert!(
        msg.contains("phase RebootPending (restart reason: rollback), members [\"vm1\"]"),
        "{msg}"
    );
    assert!(
        requests.iter().all(|r| r.starts_with("GET ")),
        "{requests:?}"
    );
}

// --- rollback and the restart it owes ----------------------------------------

/// A node in trial for `vm1` that rolls back owing a restart, restarts on
/// `PUT …/status/restart` and comes back on a new boot (node boot id and the
/// member's `x-runtime.node_boot_id`), its update state then `Idle`.
fn rolling_back_node(restarted: Arc<AtomicBool>) -> Router {
    let boot = |r: &AtomicBool| {
        if r.load(Ordering::SeqCst) {
            "boot-2"
        } else {
            "boot-1"
        }
    };
    let (r1, r2, r3, r4) = (
        restarted.clone(),
        restarted.clone(),
        restarted.clone(),
        restarted,
    );
    node_server()
        .route(
            "/v1/components/hpc/operations/x-update-rollback/executions",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "execution_id": "exec-1",
                    "operation_id": "x-update-rollback",
                    "status": "completed",
                    "result": {"rolled_back": ["vm1"], "skipped": []},
                    "started_at": "2026-12-06T00:00:00Z",
                    "completed_at": "2026-12-06T00:00:00Z",
                    "nonce": body["nonce"],
                }))
            }),
        )
        .route(
            "/v1/components/hpc/data/x-update-state",
            get(move || async move {
                let data = if r1.load(Ordering::SeqCst) {
                    json!({"phase": "Idle", "components": []})
                } else {
                    json!({"phase": "RebootPending", "reboot_reason": "rollback", "components": ["vm1"]})
                };
                Json(json!({"id": "x-update-state", "data": data}))
            }),
        )
        .route(
            "/v1/components/hpc/status/restart",
            put(move || async move {
                r2.store(true, Ordering::SeqCst);
                StatusCode::ACCEPTED
            }),
        )
        .route(
            "/v1/components/hpc/status/x-boot-id",
            get(move || async move { format!("\"{}\"", boot(&r3)) }),
        )
        .route(
            "/v1/components/hpc/subcomponents/vm1/status",
            get(move || async move {
                Json(json!({"status": "ready", "x-runtime": {"node_boot_id": boot(&r4)}}))
            }),
        )
}

fn restarts(requests: &[String]) -> usize {
    requests
        .iter()
        .filter(|r| r.as_str() == "PUT /v1/components/hpc/status/restart")
        .count()
}

#[tokio::test]
async fn rollback_without_restart_reports_it_owed() {
    let (server, requests) = serve(rolling_back_node(Arc::default())).await;

    let outcome = flash_rollback_trials_with(
        &server.base_url(),
        RigToken::fixed(String::new()),
        false,
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect("rolled back");

    assert!(outcome.restart_owed);
    assert!(!outcome.restarted);
    assert_eq!(restarts(&seen(&requests)), 0);
}

#[tokio::test]
async fn rollback_with_restart_restarts_the_node_once() {
    let (server, requests) = serve(rolling_back_node(Arc::default())).await;

    let outcome = flash_rollback_trials_with(
        &server.base_url(),
        RigToken::fixed(String::new()),
        true,
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect("rolled back and restarted");

    assert!(!outcome.restart_owed);
    assert!(outcome.restarted);
    assert_eq!(restarts(&seen(&requests)), 1);
}

// --- node restart ------------------------------------------------------------

/// A node whose boot id moves once `restart` (the restart route's answer) has
/// been called.
fn restarting_node<F, R>(restart: F) -> Router
where
    F: Fn() -> R + Clone + Send + Sync + 'static,
    R: IntoResponse,
{
    let restarted = Arc::new(AtomicBool::new(false));
    let (r1, r2) = (restarted.clone(), restarted);
    node_server()
        .route(
            "/v1/components/hpc/status/restart",
            put(move || {
                let restart = restart.clone();
                let r = r1.clone();
                async move {
                    r.store(true, Ordering::SeqCst);
                    restart()
                }
            }),
        )
        .route(
            "/v1/components/hpc/status/x-boot-id",
            get(move || async move {
                if r2.load(Ordering::SeqCst) {
                    "\"boot-2\""
                } else {
                    "\"boot-1\""
                }
            }),
        )
}

#[tokio::test]
async fn unit_restart_returns_both_boot_ids() {
    let (server, requests) = serve(restarting_node(|| StatusCode::ACCEPTED)).await;

    let r = unit_restart(
        &server.base_url(),
        RigToken::fixed(String::new()),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect("restarted");

    assert_eq!(r.boot_id_before, "boot-1");
    assert_eq!(r.boot_id_after, "boot-2");
    assert_eq!(restarts(&seen(&requests)), 1);
}

/// The node goes down mid-answer: the connection drops without a response.
fn drop_connection() -> StatusCode {
    std::panic::resume_unwind(Box::new("connection dropped"))
}

#[tokio::test]
async fn unit_restart_counts_a_dropped_connection_as_sent() {
    let (server, requests) = serve(restarting_node(drop_connection)).await;

    let r = unit_restart(
        &server.base_url(),
        RigToken::fixed(String::new()),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect("restarted");

    assert_eq!(r.boot_id_after, "boot-2");
    assert_eq!(restarts(&seen(&requests)), 1);
}

#[tokio::test]
async fn unit_restart_refusal_carries_the_units_message() {
    let (server, requests) = serve(restarting_node(|| {
        (
            StatusCode::CONFLICT,
            Json(json!({"error_code": "conflict", "message": "trial open: settle it first"})),
        )
    }))
    .await;

    let err = unit_restart(
        &server.base_url(),
        RigToken::fixed(String::new()),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect_err("refused");

    match &err {
        Error::RestartRefused { status, message } => {
            assert_eq!(*status, 409);
            assert_eq!(message, "trial open: settle it first");
        }
        other => panic!("{other}"),
    }
    assert_eq!(
        err.to_string(),
        "restart refused by the unit: HTTP 409: trial open: settle it first"
    );
    // Never retried.
    assert_eq!(restarts(&seen(&requests)), 1);
}

/// A minter that counts its calls.
async fn counting_minter(calls: Arc<AtomicUsize>) -> TestServer {
    let router = Router::new().route(
        "/mint",
        post(move || async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Json(json!({"token": "tok", "expires_at": "never"}))
        }),
    );
    TestServer::start(router).await.expect("minter")
}

/// A minting token for the unit at `url`; the minter's call count.
async fn minting_token(url: &str) -> (RigToken, Arc<AtomicUsize>, TestServer) {
    let calls = Arc::new(AtomicUsize::new(0));
    let minter = counting_minter(calls.clone()).await;
    let token = RigToken::minting(minter.base_url(), "op", url, None, Dialect::V1, false, None);
    (token, calls, minter)
}

#[tokio::test]
async fn unit_restart_over_plain_http_sends_no_token() {
    let authorized = Arc::new(AtomicBool::new(false));
    let seen_auth = authorized.clone();
    let (server, requests) = serve(restarting_node(|| StatusCode::ACCEPTED).layer(
        middleware::from_fn(move |req: Request, next: Next| {
            let seen_auth = seen_auth.clone();
            async move {
                if req.headers().contains_key("authorization") {
                    seen_auth.store(true, Ordering::SeqCst);
                }
                next.run(req).await
            }
        }),
    ))
    .await;
    let (token, mints, _minter) = minting_token(&server.base_url()).await;

    let r = unit_restart(&server.base_url(), token, Dialect::V1, false, None)
        .await
        .expect("restarted");

    assert_eq!(r.boot_id_after, "boot-2");
    assert_eq!(restarts(&seen(&requests)), 1);
    assert!(
        !authorized.load(Ordering::SeqCst),
        "a bearer over plain HTTP"
    );
    assert_eq!(mints.load(Ordering::SeqCst), 0, "the minter was called");
}

#[tokio::test]
async fn unit_restart_tokenless_401_is_the_refusal() {
    let (server, requests) = serve(restarting_node(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error_code": "unauthorized", "message": "bearer required"})),
        )
    }))
    .await;
    let (token, mints, _minter) = minting_token(&server.base_url()).await;

    let err = unit_restart(&server.base_url(), token, Dialect::V1, false, None)
        .await
        .expect_err("refused");

    assert_eq!(
        err.to_string(),
        "restart refused by the unit: HTTP 401: bearer required"
    );
    assert_eq!(restarts(&seen(&requests)), 1);
    assert_eq!(mints.load(Ordering::SeqCst), 0);
}

// --- wait --------------------------------------------------------------------

#[tokio::test]
async fn unit_wait_returns_once_the_unit_answers() {
    let polls = Arc::new(AtomicUsize::new(0));
    let (server, _) = serve(node_server().route(
        "/v1/components/hpc/data/x-update-state",
        get(move || async move {
            if polls.fetch_add(1, Ordering::SeqCst) < 2 {
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            } else {
                update_state().await.into_response()
            }
        }),
    ))
    .await;

    let state = unit_wait(
        &server.base_url(),
        Some(Duration::from_secs(30)),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect("the unit answers");

    assert_eq!(state.phase, "Trial");
}

#[tokio::test]
async fn unit_wait_times_out_with_the_last_answer() {
    let (server, _) = serve(node_server()).await;

    let err = unit_wait(
        &server.base_url(),
        Some(Duration::from_millis(300)),
        Dialect::V1,
        false,
        None,
    )
    .await
    .expect_err("never answers its state");

    assert!(matches!(err, Error::WaitTimedOut { .. }), "{err}");
    let msg = err.to_string();
    assert!(
        msg.starts_with("timed out after 300ms waiting for the unit's update state"),
        "{msg}"
    );
    assert!(msg.contains("404"), "{msg}");
}
