//! The orchestrator's device reads on the ISO `/v1` tree: a node server (members
//! under `/v1/components/{node}/subcomponents`, node-level resources under
//! `/v1/components/{node}`) and a flat `/v1` server, played by in-process fakes on
//! 127.0.0.1 that record every request. On `/v1` nothing falls back — not to the
//! legacy tree, not to old-server resource names.
#![cfg(feature = "dialect-v1")]

use std::sync::{Arc, Mutex};

use axum::{
    extract::{Request, State},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use orchestrator::{
    flash_commit_trials, node_update_state, BaseResolver, Dialect, Error, ProbingBaseResolver,
    RigToken,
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
