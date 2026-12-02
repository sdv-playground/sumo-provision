//! The orchestrator's raw device reads on the legacy `/vehicle/v1` tree: the
//! paths, and the old-server fallbacks that exist on this tree only. Played by
//! in-process fakes on 127.0.0.1 that record every request.
#![cfg(feature = "dialect-legacy")]

use std::sync::{Arc, Mutex};

use axum::{
    extract::{Request, State},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use orchestrator::{node_update_state, BaseResolver, Dialect, ProbingBaseResolver, RigToken};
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

fn seen(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().clone()
}

/// The legacy tree's bare node update state.
async fn update_state() -> Json<Value> {
    Json(json!({"phase": "RebootPending", "components": ["host"]}))
}

#[tokio::test]
async fn node_update_state_reads_the_tree_root() {
    let (server, requests) =
        serve(Router::new().route("/vehicle/v1/data/x-update-state", get(update_state))).await;

    let state = node_update_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("node update state");

    assert_eq!(state.phase, "RebootPending");
    assert_eq!(state.components, ["host"]);
    assert_eq!(seen(&requests), ["GET /vehicle/v1/data/x-update-state"]);
}

#[tokio::test]
async fn node_update_state_falls_back_to_the_old_resource_name() {
    let (server, requests) =
        serve(Router::new().route("/vehicle/v1/data/x-ota-update-state", get(update_state))).await;

    let state = node_update_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("node update state from the old resource");

    assert_eq!(state.phase, "RebootPending");
    assert_eq!(
        seen(&requests),
        [
            "GET /vehicle/v1/data/x-update-state",
            "GET /vehicle/v1/data/x-ota-update-state",
        ]
    );
}

#[tokio::test]
async fn node_update_state_served_nowhere_is_idle() {
    let (server, requests) = serve(Router::new()).await;

    let state = node_update_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("an older device reads as Idle");

    assert_eq!(state.phase, "Idle");
    assert!(!state.is_unresolved());
    assert_eq!(
        seen(&requests),
        [
            "GET /vehicle/v1/data/x-update-state",
            "GET /vehicle/v1/data/x-ota-update-state",
        ]
    );
}

#[tokio::test]
async fn probing_resolver_probes_the_legacy_listing() {
    let (server, requests) = serve(Router::new()).await;

    let resolver = ProbingBaseResolver::new(&server.base_url(), Dialect::Legacy, false, None);

    // A 404 still proves the base is live.
    assert_eq!(resolver.resolve().await, Some(server.base_url()));
    assert_eq!(seen(&requests), ["GET /vehicle/v1/components"]);
}

#[tokio::test]
async fn minting_token_reads_the_legacy_paths_without_discovery() {
    let minter = TestServer::start(Router::new().route(
        "/mint",
        post(|Json(req): Json<Value>| async move {
            let aud = req["device_id"].as_str().unwrap_or_default().to_string();
            let boot = req["boot_id"].as_str().unwrap_or_default().to_string();
            Json(json!({"token": format!("tok-{aud}-{boot}"), "expires_at": "never"}))
        }),
    ))
    .await
    .expect("minter");
    let (server, requests) = serve(
        Router::new()
            .route(
                "/vehicle/v1/status/x-boot-id",
                get(|| async { "\"boot-1\"" }),
            )
            .route(
                "/vehicle/v1/components/hsm/x-ecu-id",
                get(|| async { "ecu-thumbprint" }),
            ),
    )
    .await;
    let token = RigToken::minting(
        minter.base_url(),
        "op",
        server.base_url(),
        None,
        Dialect::Legacy,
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
            "GET /vehicle/v1/status/x-boot-id",
            "GET /vehicle/v1/components/hsm/x-ecu-id",
        ]
    );
}
