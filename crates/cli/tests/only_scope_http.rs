//! `--only` against a unit that cannot answer for one component of the release: the
//! verbs, run as the binary against in-process fakes of the unit (`/v1`) and the hub.
#![cfg(feature = "dialect-v1")]

use axum::{extract::Path, http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use wire::ContentHash;

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    url
}

/// The node `hpc`: `vm1` holds what the release names, `vm2` answers 503.
fn unit() -> Router {
    let data = |Path((component, param)): Path<(String, String)>| async move {
        if component == "vm2" {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error_code": "vendor-specific", "message": "starting"})),
            );
        }
        if param != "x-ota-installed-manifest" {
            return (StatusCode::NOT_FOUND, Json(json!({})));
        }
        let files = json!([{"path": "image", "sha256": ContentHash::of(b"v2").to_prefixed()}]);
        (
            StatusCode::OK,
            Json(json!({"id": param, "data": {"files": files}})),
        )
    };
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
            "/v1/components/hpc",
            get(|| async {
                Json(json!({"id": "hpc", "name": "HPC", "x-identification": "unit-7"}))
            }),
        )
        .route(
            "/v1/components/hpc/data/x-ota-update-target",
            get(|| async {
                Json(json!({
                    "id": "x-ota-update-target",
                    "data": {"architecture": "arm64", "device": "rig"}
                }))
            }),
        )
        .route(
            "/v1/components/hpc/subcomponents",
            get(|| async {
                Json(json!({"items": [
                    {"id": "vm1", "name": "VM 1"},
                    {"id": "vm2", "name": "VM 2"}
                ]}))
            }),
        )
        .route(
            "/v1/components/hpc/subcomponents/{component}/data/{param}",
            get(data),
        )
        .route(
            "/v1/components/hpc/subcomponents/{component}/status",
            get(|| async { Json(json!({"status": "ready"})) }),
        )
}

/// A hub whose release names `vm1` and `vm2`.
fn hub() -> Router {
    let entity = |content: &[u8]| -> Value {
        json!({
            "kind": "vm",
            "parts": [{"kind": "file", "id": "image", "content": ContentHash::of(content)}]
        })
    };
    let tree = json!({"entities": {"vm1": entity(b"v2"), "vm2": entity(b"v2")}});
    Router::new().route(
        "/channel-targets/tree",
        get(move || async move { Json(tree) }),
    )
}

/// Run the binary; whether it succeeded, and its output.
async fn run(args: Vec<String>) -> (bool, String) {
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_sumo-provision"))
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn args(line: &str) -> Vec<String> {
    line.split_whitespace().map(String::from).collect()
}

#[tokio::test]
async fn rig_campaign_needs_an_answer_only_for_the_component_it_names() {
    let (unit, hub) = (serve(unit()).await, serve(hub()).await);
    let campaign = |only: &str| {
        args(&format!(
            "--dialect v1 rig --url {unit} campaign --channel stable --device rig \
             --architecture arm64 --hub-url {hub} --device-id unit-7 {only}"
        ))
    };

    let (ok, out) = run(campaign("--only vm1")).await;
    assert!(ok && out.contains("up to date"), "{out}");

    for only in ["--only vm2", ""] {
        let (ok, out) = run(campaign(only)).await;
        assert!(!ok && out.contains("component 'vm2'"), "{only}: {out}");
    }
}

#[tokio::test]
async fn unit_update_needs_an_answer_only_for_the_component_it_names() {
    let (unit, hub) = (serve(unit()).await, serve(hub()).await);
    let update = |only: &str| {
        args(&format!(
            "unit --url {unit} update stable --hub-url {hub} {only}"
        ))
    };

    let (ok, out) = run(update("--only vm1")).await;
    assert!(ok && out.contains("nothing to do"), "{out}");

    for only in ["--only vm2", ""] {
        let (ok, out) = run(update(only)).await;
        assert!(!ok && out.contains("component 'vm2'"), "{only}: {out}");
    }
}
