//! Publishing dummy releases over the hub's admin HTTP.

use serde_json::{json, Value};

pub struct Hub {
    base: String,
    http: reqwest::blocking::Client,
}

impl Hub {
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            http: reqwest::blocking::Client::new(),
        }
    }

    fn send(&self, req: reqwest::blocking::RequestBuilder, what: &str) -> Value {
        let resp = req.send().unwrap_or_else(|e| panic!("{what}: {e}"));
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        assert!(status.is_success(), "{what}: {status} {body}");
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("{what}: {e}: {body}"))
    }

    /// `POST /admin/artifacts`: publish `content`; returns its `sha256:…` digest.
    pub fn publish_artifact(&self, content: &[u8]) -> String {
        let v = self.send(
            self.http
                .post(format!("{}/admin/artifacts", self.base))
                .body(content.to_vec()),
            "publish artifact",
        );
        v["inner"].as_str().expect("inner digest").to_string()
    }

    /// `POST /admin/component-releases`: `parts` are (part id, `sha256:…`).
    /// Returns the component release id.
    pub fn component_release(&self, entity: &str, label: &str, parts: &[(String, String)]) -> i64 {
        let parts: Vec<Value> = parts
            .iter()
            .map(|(id, content)| json!({ "id": id, "kind": "file", "content": content }))
            .collect();
        let v = self.send(
            self.http
                .post(format!("{}/admin/component-releases", self.base))
                .json(&json!({
                    "entity_path": entity,
                    "entity_kind": "bank",
                    "version": label,
                    "parts": parts,
                })),
            "component release",
        );
        v["id"].as_i64().expect("component release id")
    }

    /// `POST /admin/vehicle-releases`; returns its id.
    pub fn vehicle_release(&self, tag: &str, version: &str, members: &[i64]) -> i64 {
        let v = self.send(
            self.http
                .post(format!("{}/admin/vehicle-releases", self.base))
                .json(&json!({ "tag": tag, "version": version, "members": members })),
            "vehicle release",
        );
        v["id"].as_i64().expect("vehicle release id")
    }

    /// `PUT /admin/channel-targets`: point `(channel, device, architecture)` at a
    /// vehicle release.
    pub fn channel_target(&self, channel: &str, device: &str, architecture: &str, release: i64) {
        self.send(
            self.http
                .put(format!("{}/admin/channel-targets", self.base))
                .json(&json!({
                    "channel": channel,
                    "device": device,
                    "architecture": architecture,
                    "vehicle_release_id": release,
                })),
            "channel target",
        );
    }
}
