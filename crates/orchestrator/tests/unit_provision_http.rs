//! `unit_provision` against in-process fakes on 127.0.0.1 that record every
//! request into one log: a `/v1` node-form unit (node `node`, member `hsm`)
//! that states its identification and whether it is provisioned, Tower 1 and
//! Tower 2. Nothing is written anywhere before every refusal is decided.
#![cfg(feature = "dialect-v1")]

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header::LOCATION, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use orchestrator::{unit_provision, Dialect, Error, RigToken};
use serde_json::{json, Value};
use sovd_client::testing::TestServer;

/// Every request the fakes received, in order, as `WHO METHOD path`.
type Seen = Arc<Mutex<Vec<String>>>;

/// The unit's CSR as it answers `x-csr` (base64 of DER), longer than one
/// 64-column PEM line.
const CSR_B64: &str =
    "MIIBMDCB1gIBADAkMSIwIAYDVQQDDBlyZWZlcmVuY2UtZWMwNzYwYjRiY2EwMjE3MzBZMBMGByqGSM49";

#[derive(Clone)]
struct Unit {
    identification: Option<&'static str>,
    /// `None`: the unit serves no `keys` data item.
    provisioned: Option<Arc<AtomicBool>>,
    /// Whether a node restart after the key store install provisions the unit.
    restart_provisions: bool,
    installed: Arc<AtomicBool>,
    /// The `/updates` phase the last lifecycle verb reached.
    phase: Arc<Mutex<&'static str>>,
    boot: Arc<AtomicU32>,
    /// The requests that carried an `Authorization` header.
    authorized: Arc<AtomicUsize>,
    seen: Seen,
}

impl Unit {
    fn fresh(seen: &Seen) -> Self {
        Self {
            identification: Some("unit-7"),
            provisioned: Some(Arc::new(AtomicBool::new(false))),
            restart_provisions: true,
            installed: Arc::new(AtomicBool::new(false)),
            phase: Arc::new(Mutex::new("prepare")),
            boot: Arc::new(AtomicU32::new(1)),
            authorized: Arc::new(AtomicUsize::new(0)),
            seen: seen.clone(),
        }
    }
}

/// Record a tower's request as `who METHOD path`.
async fn record(
    State((who, seen)): State<(&'static str, Seen)>,
    req: Request,
    next: Next,
) -> Response {
    seen.lock()
        .unwrap()
        .push(format!("{who} {} {}", req.method(), req.uri().path()));
    next.run(req).await
}

async fn record_unit(State(u): State<Unit>, req: Request, next: Next) -> Response {
    if req.headers().contains_key("authorization") {
        u.authorized.fetch_add(1, Ordering::SeqCst);
    }
    u.seen
        .lock()
        .unwrap()
        .push(format!("unit {} {}", req.method(), req.uri().path()));
    next.run(req).await
}

const HSM: &str = "/v1/components/node/subcomponents/hsm";

async fn serve_unit(u: Unit) -> TestServer {
    let router = Router::new()
        .route(
            "/v1/components",
            get(|| async { Json(json!({"items": [{"id": "node", "name": "node"}]})) }),
        )
        .route(
            "/v1/components/node/subcomponents",
            get(|| async { Json(json!({"items": [{"id": "hsm", "name": "HSM"}]})) }),
        )
        .route(
            "/v1/components/node",
            get(|State(u): State<Unit>| async move {
                let mut doc = json!({"id": "node", "name": "node"});
                if let Some(id) = u.identification {
                    doc["x-identification"] = json!(id);
                }
                Json(doc)
            }),
        )
        .route(
            &format!("{HSM}/data/keys"),
            get(|State(u): State<Unit>| async move {
                match &u.provisioned {
                    Some(p) => Json(json!({
                        "id": "keys",
                        "data": {"provisioned": p.load(Ordering::SeqCst), "items": []},
                    }))
                    .into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            &format!("{HSM}/operations/x-csr/executions"),
            post(|Json(req): Json<Value>| async move {
                assert_eq!(req, json!({"key_id": "device-decrypt"}));
                Json(json!({
                    "id": "e1",
                    "status": "completed",
                    "result": {"key_id": "device-decrypt", "csr_der_base64": CSR_B64},
                }))
            }),
        )
        .route(
            "/v1/components/node/status/x-boot-id",
            get(|State(u): State<Unit>| async move {
                format!("\"boot-{}\"", u.boot.load(Ordering::SeqCst))
            }),
        )
        .route(
            "/v1/components/node/status/restart",
            put(|State(u): State<Unit>| async move {
                if u.installed.load(Ordering::SeqCst) && u.restart_provisions {
                    if let Some(p) = &u.provisioned {
                        p.store(true, Ordering::SeqCst);
                    }
                }
                u.boot.fetch_add(1, Ordering::SeqCst);
                StatusCode::ACCEPTED
            }),
        )
        // The engine's singleshot install of the key store on `hsm`.
        .route(
            &format!("{HSM}/data/x-ota-update-mode"),
            get(|| async {
                Json(json!({"id": "x-ota-update-mode", "data": {
                    "update_mode": "singleshot",
                    "supports_rollback": false,
                    "reset_kind": "requires_ecu_reset",
                }}))
            }),
        )
        .route(
            &format!("{HSM}/updates"),
            post(|| async {
                let base = format!("{HSM}/updates/u1");
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "update_id": "u1",
                        "href": base,
                        "bulk_data_href": format!("{base}/bulk-data"),
                        "executions_href": format!("{base}/executions"),
                    })),
                )
            }),
        )
        .route(
            &format!("{HSM}/updates/{{id}}/bulk-data"),
            post(|| async {
                (
                    StatusCode::CREATED,
                    [(LOCATION, format!("{HSM}/updates/u1/bulk-data/manifest"))],
                    Json(json!({"id": "manifest"})),
                )
            }),
        )
        .route(
            &format!("{HSM}/updates/{{id}}/prepare"),
            put(|State(u): State<Unit>| async move {
                *u.phase.lock().unwrap() = "prepare";
                StatusCode::ACCEPTED
            }),
        )
        .route(
            &format!("{HSM}/updates/{{id}}/execute"),
            put(|State(u): State<Unit>| async move {
                *u.phase.lock().unwrap() = "execute";
                u.installed.store(true, Ordering::SeqCst);
                StatusCode::ACCEPTED
            }),
        )
        .route(
            &format!("{HSM}/updates/{{id}}/status"),
            get(|State(u): State<Unit>| async move {
                Json(json!({"phase": *u.phase.lock().unwrap(), "status": "completed"}))
            }),
        )
        .route(
            &format!("{HSM}/status"),
            get(|State(u): State<Unit>| async move {
                let boot = u.boot.load(Ordering::SeqCst);
                Json(json!({
                    "status": "ready",
                    "x-runtime": {"boot_id": boot, "node_boot_id": format!("boot-{boot}")},
                }))
            }),
        );
    let router = router
        .layer(middleware::from_fn_with_state(u.clone(), record_unit))
        .with_state(u);
    TestServer::start(router).await.expect("unit")
}

/// Tower 1: register, enroll (the body kept), mint.
async fn serve_ca(seen: &Seen, enrolled: Arc<Mutex<Vec<u8>>>, fail_enroll: bool) -> TestServer {
    let router = Router::new()
        .route(
            "/admin/devices",
            post(|Json(req): Json<Value>| async move {
                Json(json!({"id": req["id"], "status": "registered"}))
            }),
        )
        .route(
            "/admin/devices/{id}/enroll",
            post(move |body: Bytes| {
                let enrolled = enrolled.clone();
                async move {
                    if fail_enroll {
                        return (StatusCode::BAD_REQUEST, "CSR rejected").into_response();
                    }
                    *enrolled.lock().unwrap() = body.to_vec();
                    Json(json!({"id": "unit-7", "key_id": "device-decrypt"})).into_response()
                }
            }),
        )
        .route(
            "/admin/devices/{id}/keystore",
            post(|| async { b"opaque keystore suit".to_vec() }),
        )
        .layer(middleware::from_fn_with_state(("ca", seen.clone()), record));
    TestServer::start(router).await.expect("ca")
}

/// The engine only needs a well-formed COSE_Key; the opaque keystore never
/// validates against it.
fn dummy_trust_anchor() -> Vec<u8> {
    let mut key = vec![0xA3, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
    key.extend_from_slice(&[0u8; 32]);
    key
}

/// Tower 2: the signer pubkey.
async fn serve_hub(seen: &Seen) -> TestServer {
    let router = Router::new()
        .route(
            "/admin/signer/pubkey",
            get(|| async { dummy_trust_anchor() }),
        )
        .layer(middleware::from_fn_with_state(
            ("hub", seen.clone()),
            record,
        ));
    TestServer::start(router).await.expect("hub")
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

struct Run {
    result: Result<orchestrator::ProvisionOutcome, Error>,
    seen: Vec<String>,
    enrolled: Vec<u8>,
    mints: usize,
    authorized: usize,
}

/// Provision `unit` with a minting token (counted), against fresh towers.
async fn provision(unit: Unit, fail_enroll: bool) -> Run {
    let seen = unit.seen.clone();
    let authorized = unit.authorized.clone();
    let enrolled = Arc::new(Mutex::new(Vec::new()));
    let unit = serve_unit(unit).await;
    let ca = serve_ca(&seen, enrolled.clone(), fail_enroll).await;
    let hub = serve_hub(&seen).await;
    let mints = Arc::new(AtomicUsize::new(0));
    let minter = counting_minter(mints.clone()).await;
    let token = RigToken::minting(
        minter.base_url(),
        "op",
        unit.base_url(),
        None,
        Dialect::V1,
        false,
        None,
    );
    let result = unit_provision(
        &unit.base_url(),
        &ca.base_url(),
        &hub.base_url(),
        token,
        Dialect::V1,
        false,
        None,
    )
    .await;
    let seen = seen.lock().unwrap().clone();
    let enrolled = enrolled.lock().unwrap().clone();
    Run {
        result,
        seen,
        enrolled,
        mints: mints.load(Ordering::SeqCst),
        authorized: authorized.load(Ordering::SeqCst),
    }
}

/// The reads every run starts with: identification, then the provisioned state.
const REFUSAL_READS: [&str; 6] = [
    "unit GET /v1/components",
    "unit GET /v1/components/node/subcomponents",
    "unit GET /v1/components/node",
    "unit GET /v1/components/node/data/x-ota-update-target",
    "unit GET /v1/components",
    "unit GET /v1/components/node/subcomponents",
];

fn only_unit_reads(seen: &[String]) {
    assert!(
        seen.iter().all(|r| r.starts_with("unit GET ")),
        "a write or a tower request: {seen:?}"
    );
}

fn writes(seen: &[String]) -> Vec<&str> {
    seen.iter()
        .map(String::as_str)
        .filter(|r| !r.starts_with("unit GET "))
        .collect()
}

#[tokio::test]
async fn provisions_a_fresh_unit_and_returns_both_boot_ids() {
    let seen = Seen::default();
    let run = provision(Unit::fresh(&seen), false).await;

    let outcome = run.result.expect("provisioned");
    assert_eq!(outcome.identification, "unit-7");
    assert_eq!(outcome.boot_id_before, "boot-1");
    assert_eq!(outcome.boot_id_after, "boot-2");

    // The refusal reads, the provisioned read and the boot id come first.
    assert_eq!(run.seen[..6], REFUSAL_READS);
    assert_eq!(
        run.seen[6..8],
        [
            format!("unit GET {HSM}/data/keys"),
            "unit GET /v1/components/node/status/x-boot-id".to_string(),
        ]
    );
    // Every write and tower request, in order: the CSR, Tower 1 and 2, the
    // install, the one node restart.
    assert_eq!(
        writes(&run.seen),
        [
            "unit POST /v1/components/node/subcomponents/hsm/operations/x-csr/executions",
            "ca POST /admin/devices",
            "ca POST /admin/devices/unit-7/enroll",
            "hub GET /admin/signer/pubkey",
            "ca POST /admin/devices/unit-7/keystore",
            "unit POST /v1/components/node/subcomponents/hsm/updates",
            "unit POST /v1/components/node/subcomponents/hsm/updates/u1/bulk-data",
            "unit PUT /v1/components/node/subcomponents/hsm/updates/u1/prepare",
            "unit PUT /v1/components/node/subcomponents/hsm/updates/u1/execute",
            "unit PUT /v1/components/node/status/restart",
        ]
    );
    // After the restart: the new boot, then the unit states itself provisioned.
    let after_restart: Vec<&str> = run
        .seen
        .iter()
        .map(String::as_str)
        .skip_while(|r| *r != "unit PUT /v1/components/node/status/restart")
        .collect();
    assert_eq!(
        after_restart.last(),
        Some(&"unit GET /v1/components/node/subcomponents/hsm/data/keys")
    );

    // Tower 1 got the unit's CSR verbatim, as PEM.
    let pem = String::from_utf8(run.enrolled).unwrap();
    assert_eq!(
        pem,
        format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n{}\n-----END CERTIFICATE REQUEST-----\n",
            &CSR_B64[..64],
            &CSR_B64[64..]
        )
    );
}

#[tokio::test]
async fn over_plain_http_no_token_is_sent_and_no_minter_called() {
    let seen = Seen::default();
    let run = provision(Unit::fresh(&seen), false).await;

    run.result.expect("provisioned");
    assert_eq!(run.authorized, 0, "a bearer over plain HTTP");
    assert_eq!(run.mints, 0, "the minter was called");
}

#[tokio::test]
async fn an_already_provisioned_unit_is_refused_with_reads_only() {
    let seen = Seen::default();
    let unit = Unit::fresh(&seen);
    unit.provisioned
        .as_ref()
        .unwrap()
        .store(true, Ordering::SeqCst);
    let run = provision(unit, false).await;

    let err = run.result.expect_err("refused");
    assert!(
        matches!(&err, Error::AlreadyProvisioned { identification } if identification == "unit-7"),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        "unit 'unit-7' is already provisioned; nothing was changed. There is no way back \
         without a factory reset"
    );
    only_unit_reads(&run.seen);
    assert_eq!(
        run.seen.last().unwrap(),
        &format!("unit GET {HSM}/data/keys")
    );
    assert_eq!(run.mints, 0);
}

#[tokio::test]
async fn a_unit_without_identification_is_refused_with_reads_only() {
    let seen = Seen::default();
    let run = provision(
        Unit {
            identification: None,
            ..Unit::fresh(&seen)
        },
        false,
    )
    .await;

    let err = run.result.expect_err("refused");
    assert!(matches!(err, Error::NoIdentification), "{err}");
    only_unit_reads(&run.seen);
    assert_eq!(run.seen, REFUSAL_READS[..4]);
}

#[tokio::test]
async fn a_unit_that_does_not_state_its_provisioning_is_refused_with_reads_only() {
    let seen = Seen::default();
    let run = provision(
        Unit {
            provisioned: None,
            ..Unit::fresh(&seen)
        },
        false,
    )
    .await;

    let err = run.result.expect_err("refused");
    assert!(matches!(err, Error::ProvisionedUnstated), "{err}");
    only_unit_reads(&run.seen);
}

#[tokio::test]
async fn a_failed_ca_step_installs_nothing() {
    let seen = Seen::default();
    let run = provision(Unit::fresh(&seen), true).await;

    let err = run.result.expect_err("enroll refused");
    assert!(matches!(err, Error::Client(_)), "{err}");
    assert_eq!(
        writes(&run.seen),
        [
            "unit POST /v1/components/node/subcomponents/hsm/operations/x-csr/executions",
            "ca POST /admin/devices",
            "ca POST /admin/devices/unit-7/enroll",
        ]
    );
}

#[tokio::test]
async fn a_unit_not_provisioned_after_the_restart_is_an_error() {
    let seen = Seen::default();
    let run = provision(
        Unit {
            restart_provisions: false,
            ..Unit::fresh(&seen)
        },
        false,
    )
    .await;

    let err = run.result.expect_err("still unprovisioned");
    assert!(
        matches!(&err, Error::NotProvisionedAfterInstall { identification } if identification == "unit-7"),
        "{err}"
    );
    assert!(run
        .seen
        .iter()
        .any(|r| r == "unit PUT /v1/components/node/status/restart"));
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn on_the_legacy_tree_nothing_is_asked() {
    let seen = Seen::default();
    let unit = serve_unit(Unit::fresh(&seen)).await;

    let err = unit_provision(
        &unit.base_url(),
        "http://127.0.0.1:9",
        "http://127.0.0.1:9",
        RigToken::fixed(String::new()),
        Dialect::Legacy,
        false,
        None,
    )
    .await
    .expect_err("the legacy tree states no identification");

    assert!(matches!(err, Error::NoIdentification), "{err}");
    assert!(seen.lock().unwrap().is_empty());
}
