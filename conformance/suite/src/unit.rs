//! The suite's own reads of a unit: the witnesses of `update-behaviour.md` §9.
//! Every function here is a GET; none changes the unit.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::Value;

/// How long a unit may take to answer again after a restart or power loss.
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(25);

/// What a member has installed: its installed manifest's version (the label,
/// verbatim) and its files (part name → sha256 hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub label: String,
    pub parts: BTreeMap<String, String>,
}

/// The node's update state (`x-update-state`): phase, members and restart reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateState {
    pub phase: String,
    /// Sorted.
    pub members: Vec<String>,
    pub reboot_reason: Option<String>,
    /// The whole answer, for comparisons and reports.
    pub raw: Value,
}

/// Everything the suite reads of a unit at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub boot_id: String,
    pub provisioned: bool,
    pub update_state: Value,
    /// Per member: its installed manifest, or `None` when it serves none.
    pub manifests: BTreeMap<String, Option<Value>>,
}

/// A unit's SOVD `/v1` endpoint, read by the suite itself.
pub struct Unit {
    base: String,
    /// `/v1/components/<node>`.
    node: String,
    http: reqwest::blocking::Client,
}

impl Unit {
    /// Connect to the unit at `url`, discovering its node: the one component
    /// `/v1/components` lists.
    pub fn connect(url: &str) -> Self {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let base = url.trim_end_matches('/').to_string();
        let components: Value = http
            .get(format!("{base}/v1/components"))
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.json())
            .unwrap_or_else(|e| panic!("GET {base}/v1/components: {e}"));
        let items = components["items"].as_array().cloned().unwrap_or_default();
        assert_eq!(items.len(), 1, "one node expected: {components}");
        let id = items[0]["id"].as_str().expect("node id").to_string();
        Self {
            node: format!("/v1/components/{id}"),
            base,
            http,
        }
    }

    fn get_json(&self, path: &str) -> Value {
        let url = format!("{}{}{path}", self.base, self.node);
        let resp = self
            .http
            .get(&url)
            .send()
            .unwrap_or_else(|e| panic!("GET {url}: {e}"));
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        assert!(status.is_success(), "GET {url}: {status} {body}");
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("GET {url}: {e}: {body}"))
    }

    /// The node's boot id (`/status/x-boot-id`), or `None` while it does not
    /// answer.
    pub fn try_boot_id(&self) -> Option<String> {
        let resp = self
            .http
            .get(format!("{}{}/status/x-boot-id", self.base, self.node))
            .timeout(Duration::from_secs(2))
            .send()
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.text().ok()
    }

    pub fn boot_id(&self) -> String {
        self.try_boot_id().expect("the unit answers its boot id")
    }

    /// Wait until the unit answers with a boot id other than `previous`.
    pub fn await_boot(&self, previous: Option<&str>) -> String {
        let deadline = Instant::now() + BOOT_TIMEOUT;
        loop {
            if let Some(id) = self.try_boot_id() {
                if Some(id.as_str()) != previous {
                    return id;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the unit did not answer with a new boot within {BOOT_TIMEOUT:?}"
            );
            std::thread::sleep(POLL);
        }
    }

    /// The node document's `x-identification`.
    pub fn identification(&self) -> String {
        let doc = self.get_json("");
        doc["x-identification"]
            .as_str()
            .unwrap_or_else(|| panic!("no x-identification: {doc}"))
            .to_string()
    }

    /// Whether the unit states itself provisioned: the `hsm` member's `keys`
    /// data item, `provisioned`.
    pub fn provisioned(&self) -> bool {
        let v = self.get_json("/subcomponents/hsm/data/keys")["data"].clone();
        v["provisioned"]
            .as_bool()
            .unwrap_or_else(|| panic!("keys without provisioned: {v}"))
    }

    /// The node's `x-ota-update-target`: (device, architecture), verbatim.
    pub fn update_target(&self) -> (String, String) {
        let v = self.get_json("/data/x-ota-update-target")["data"].clone();
        let field = |k: &str| {
            v[k].as_str()
                .unwrap_or_else(|| panic!("x-ota-update-target without {k}: {v}"))
                .to_string()
        };
        (field("device"), field("architecture"))
    }

    /// The node's update state (`/data/x-update-state`).
    pub fn update_state(&self) -> UpdateState {
        let raw = self.get_json("/data/x-update-state")["data"].clone();
        let mut members: Vec<String> = raw["components"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|m| m.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        members.sort();
        UpdateState {
            phase: raw["phase"].as_str().unwrap_or_default().to_string(),
            members,
            reboot_reason: raw["reboot_reason"].as_str().map(str::to_string),
            raw,
        }
    }

    /// The node's members (its subcomponents), sorted.
    pub fn members(&self) -> Vec<String> {
        let v = self.get_json("/subcomponents");
        let mut ids: Vec<String> = v["items"]
            .as_array()
            .unwrap_or_else(|| panic!("no subcomponents: {v}"))
            .iter()
            .filter_map(|c| c["id"].as_str().map(str::to_string))
            .collect();
        ids.sort();
        ids
    }

    /// A member's installed manifest, or `None` when it serves none.
    fn manifest(&self, member: &str) -> Option<Value> {
        let url = format!(
            "{}{}/subcomponents/{member}/data/x-ota-installed-manifest",
            self.base, self.node
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .unwrap_or_else(|e| panic!("GET {url}: {e}"));
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return None;
        }
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        assert!(status.is_success(), "GET {url}: {status} {body}");
        let v: Value = serde_json::from_str(&body).unwrap_or_else(|e| panic!("{url}: {e}"));
        Some(v["data"].clone())
    }

    /// What `member` has installed: label and part digests.
    pub fn installed(&self, member: &str) -> Installed {
        let m = self
            .manifest(member)
            .unwrap_or_else(|| panic!("{member} serves no installed manifest"));
        installed_of(&m)
    }

    /// Every witness at once: boot id, provisioned statement, update state,
    /// all installed manifests.
    pub fn snapshot(&self) -> Snapshot {
        let boot_id = self.boot_id();
        let provisioned = self.provisioned();
        let update_state = self.update_state().raw;
        let manifests = self
            .members()
            .into_iter()
            .map(|m| {
                let v = self.manifest(&m);
                (m, v)
            })
            .collect();
        Snapshot {
            boot_id,
            provisioned,
            update_state,
            manifests,
        }
    }
}

fn installed_of(m: &Value) -> Installed {
    Installed {
        label: m["identity"]["version"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        parts: m["files"]
            .as_array()
            .map(|files| {
                files
                    .iter()
                    .map(|f| {
                        (
                            f["path"].as_str().unwrap_or_default().to_string(),
                            f["sha256"].as_str().unwrap_or_default().to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}
