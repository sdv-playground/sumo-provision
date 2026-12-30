//! Exercise the rig-state projection through the same SOVD HTTP client used in production.
//! The fixture serves the legacy tree.
#![cfg(feature = "dialect-legacy")]

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use orchestrator::{read_rig_state, Dialect};
use serde_json::{json, Value};
use sovd_client::testing::TestServer;

#[derive(Clone, Copy)]
enum AdminObservation {
    Disabled,
    Enabled,
    Missing,
    Malformed,
    Failure(StatusCode),
}

#[derive(Clone, Copy)]
struct Fixture {
    admin: AdminObservation,
    include_vm2: bool,
}

async fn components(State(fixture): State<Fixture>) -> Json<Value> {
    let mut items = vec![json!({"id": "vm1", "name": "VM 1", "type": "vm"})];
    if fixture.include_vm2 {
        items.push(json!({"id": "vm2", "name": "VM 2", "type": "vm"}));
    }
    Json(json!({"items": items}))
}

async fn data(Path((component, param)): Path<(String, String)>) -> (StatusCode, Json<Value>) {
    match (component.as_str(), param.as_str()) {
        ("vm1", "x-ota-installed-manifest") => (
            StatusCode::OK,
            Json(json!({"did": null, "value": {
                "identity": {"name": "guest", "version": "1.2"},
                "files": [{"path": "/app.bin", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
            }})),
        ),
        ("vm2", "x-ota-update-mode") => (
            StatusCode::OK,
            Json(json!({"did": null, "value": {
                "update_mode": "banked", "supports_rollback": true,
                "dual_bank": true, "reset_kind": "requires_ecu_reset",
                "rename_in_place": true
            }})),
        ),
        _ => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
    }
}

async fn status(
    State(fixture): State<Fixture>,
    Path(component): Path<String>,
) -> (StatusCode, Json<Value>) {
    if component == "vm2" {
        return (StatusCode::OK, Json(json!({"status": "ready"})));
    }
    match fixture.admin {
        AdminObservation::Disabled => (
            StatusCode::OK,
            Json(json!({"status": "ready", "x-runtime": {"admin_state": "disabled"}})),
        ),
        AdminObservation::Enabled => (
            StatusCode::OK,
            Json(json!({"status": "ready", "x-runtime": {"admin_state": "enabled"}})),
        ),
        AdminObservation::Missing => (StatusCode::OK, Json(json!({"status": "ready"}))),
        AdminObservation::Malformed => (
            StatusCode::OK,
            Json(json!({"status": "ready", "x-runtime": {"admin_state": 42}})),
        ),
        AdminObservation::Failure(status) => (
            status,
            Json(json!({"error_code": "vendor-specific", "message": "observation unavailable"})),
        ),
    }
}

async fn server(observation: AdminObservation) -> TestServer {
    server_with_fixture(Fixture {
        admin: observation,
        include_vm2: false,
    })
    .await
}

async fn server_with_fixture(fixture: Fixture) -> TestServer {
    let router = Router::new()
        .route("/vehicle/v1/components", get(components))
        .route("/vehicle/v1/components/{component}/data/{param}", get(data))
        .route("/vehicle/v1/components/{component}/status", get(status))
        .with_state(fixture);
    TestServer::start(router).await.expect("SOVD test server")
}

#[tokio::test]
async fn rig_state_keeps_advertised_component_without_installed_manifest() {
    let server = server_with_fixture(Fixture {
        admin: AdminObservation::Disabled,
        include_vm2: true,
    })
    .await;
    let tree = read_rig_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("read both components");
    assert_eq!(tree.entities.len(), 2);
    assert_eq!(tree.entities["vm1"].admin_disabled, Some(true));
    assert_eq!(tree.entities["vm1"].parts.len(), 1);
    let vm2 = &tree.entities["vm2"];
    assert!(vm2.parts.is_empty());
    assert!(vm2.version.is_none());
    assert!(vm2.installed_label.is_none());
    assert_eq!(vm2.admin_disabled, None); // non-disableable component
    let mode = vm2.update_mode.as_ref().expect("reported capability");
    assert_eq!(mode.mode, "banked");
    assert!(mode.supports_rollback);
    assert!(mode.rename_in_place);
}

#[tokio::test]
async fn rig_state_preserves_installed_content_and_admin_state() {
    for (observation, expected_disabled) in [
        (AdminObservation::Disabled, Some(true)),
        (AdminObservation::Enabled, Some(false)),
        (AdminObservation::Missing, None),
    ] {
        let server = server(observation).await;
        let tree = read_rig_state(&server.base_url(), Dialect::Legacy, false, None)
            .await
            .expect("read rig state");
        let vm = &tree.entities["vm1"];
        assert_eq!(vm.kind, "vm");
        assert_eq!(vm.version.as_deref(), Some("guest 1.2"));
        assert_eq!(vm.installed_label.as_deref(), Some("1.2"));
        assert_eq!(vm.admin_disabled, expected_disabled);
        assert_eq!(vm.parts.len(), 1);
        assert_eq!(vm.parts[0].id, "/app.bin");
        assert_eq!(
            vm.parts[0].content.to_string(),
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(vm.update_mode.is_none());
    }
}

#[tokio::test]
async fn malformed_or_failed_admin_observation_is_not_a_successful_read() {
    for observation in [
        AdminObservation::Malformed,
        AdminObservation::Failure(StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let server = server(observation).await;
        let error = read_rig_state(&server.base_url(), Dialect::Legacy, false, None)
            .await
            .expect_err("invalid administrative observation must fail");
        let message = error.to_string();
        assert!(
            message.contains("admin_state") || message.contains("500"),
            "unexpected error: {message}"
        );
    }
}

/// A 503 on one read marks that component unreadable — with none of what its other
/// reads said — and leaves the rest of the state readable.
#[tokio::test]
async fn unavailable_component_is_unreadable_and_the_others_are_read() {
    let server = server_with_fixture(Fixture {
        admin: AdminObservation::Failure(StatusCode::SERVICE_UNAVAILABLE),
        include_vm2: true,
    })
    .await;
    let tree = read_rig_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("one unavailable component does not fail the read");
    let vm1 = &tree.entities["vm1"];
    let reason = vm1.unreadable.as_deref().expect("marked unreadable");
    assert!(
        reason.contains("503") && reason.contains("observation unavailable"),
        "{reason}"
    );
    assert_eq!(vm1.kind, "vm");
    assert!(vm1.parts.is_empty() && vm1.version.is_none() && vm1.admin_disabled.is_none());
    let vm2 = &tree.entities["vm2"];
    assert!(vm2.unreadable.is_none());
    assert!(vm2.update_mode.is_some());
}

/// A component that reports its own content and could not be asked: the installed
/// manifest is served (200) with `content: "unavailable"` and no `files`. That is
/// not an empty bank; with `content: "component"` the `files` are its content.
#[tokio::test]
async fn manifest_of_unavailable_content_is_unreadable_not_empty() {
    let manifest = |Path((component, param)): Path<(String, String)>| async move {
        let value = match (component.as_str(), param.as_str()) {
            ("sub1", "x-ota-installed-manifest") => json!({
                "identity": {"name": "sub1", "version": "2.0"},
                "files": [],
                "content": "unavailable"
            }),
            ("sub2", "x-ota-installed-manifest") => json!({
                "identity": {"name": "sub2", "version": "2.0"},
                "files": [{"path": "app", "sha256": "a".repeat(64)}],
                "content": "component",
                "manifest": "signed"
            }),
            _ => return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
        };
        (StatusCode::OK, Json(json!({"did": null, "value": value})))
    };
    let router = Router::new()
        .route(
            "/vehicle/v1/components",
            get(|| async {
                Json(json!({"items": [
                    {"id": "sub1", "name": "Sub 1", "type": "unit"},
                    {"id": "sub2", "name": "Sub 2", "type": "unit"}
                ]}))
            }),
        )
        .route(
            "/vehicle/v1/components/{component}/data/{param}",
            get(manifest),
        )
        .route(
            "/vehicle/v1/components/{component}/status",
            get(|| async { Json(json!({"status": "ready"})) }),
        );
    let server = TestServer::start(router).await.expect("SOVD test server");
    let tree = read_rig_state(&server.base_url(), Dialect::Legacy, false, None)
        .await
        .expect("read rig state");
    let sub1 = &tree.entities["sub1"];
    assert!(sub1.unreadable.is_some(), "{sub1:?}");
    assert_eq!(sub1.kind, "unit");
    assert!(sub1.parts.is_empty() && sub1.version.is_none());
    let sub2 = &tree.entities["sub2"];
    assert!(sub2.unreadable.is_none());
    assert_eq!(sub2.parts.len(), 1);
}

#[tokio::test]
async fn rig_state_probes_http_after_https_transport_failure() {
    let server = server(AdminObservation::Disabled).await;
    let https_url = server.base_url().replacen("http://", "https://", 1);
    let tree = read_rig_state(&https_url, Dialect::Legacy, false, None)
        .await
        .expect("fall back to the live HTTP scheme");
    assert_eq!(tree.entities["vm1"].admin_disabled, Some(true));
}
