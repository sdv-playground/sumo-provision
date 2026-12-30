//! sumo-provision orchestrator core.
//!
//! The orchestrator is the only component that talks to both the towers and a
//! rig. It observes a rig over SOVD as a [`wire::Tree`] ([`read_rig_state`]),
//! which [`wire::diff`] / [`wire::flash_plan`] compare against a desired tree (a
//! channel) for the read-only preview ([`apply_plan`]). The push itself relays
//! Tower 2's signed **L1 campaign** for the device ([`build_flash_plan`] /
//! [`campaign_execute`]): Tower 2 does the diff + per-device assembly and signs
//! the result, so the orchestrator fans the L1 out into per-component L2 images
//! and drives the SOVD `/updates` flash over the shared engine — never rebuilding
//! the plan itself. It fetches each part's ciphertext from the blob store to push
//! alongside the manifest, except for a whole component the vehicle already carries
//! (diffed against its self-report): that one pushes the manifest alone and the
//! device copy-forwards the content from its own active bank, digest-verified.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use client::{ClientError, IdentityClient, MinterClient, SoftwareClient};
use serde::{Deserialize, Serialize};
pub use sovd_client::Dialect;
use sovd_client::{Paths, SovdClient, SovdClientError};
use sumo_codec::decode::decode_envelope;
use sumo_onboard::Manifest;
pub use sumo_sovd_flash_engine::BaseResolver;
use sumo_sovd_flash_engine::{
    CameUp, CampaignStep, EcuState, EcuStatus, EngineError, EngineTimeouts, FlashEngine, FlashJob,
    FlashPlan, NoAuth, Payload, PayloadSource, TokenSource, UpdateType,
};
use tokio::sync::Mutex;
use wire::{ContentHash, Entity, Part, Tree, UpdateMode};

/// SOVD data resource carrying each VM's signed installed inventory.
const INSTALLED_MANIFEST: &str = "x-ota-installed-manifest";
/// SOVD data resource carrying each component's update capability.
const UPDATE_MODE: &str = "x-ota-update-mode";

/// Error from the orchestrator.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("sovd error: {0}")]
    Sovd(#[from] SovdClientError),
    #[error("tower client error: {0}")]
    Client(#[from] ClientError),
    #[error("flash engine error: {0}")]
    Engine(#[from] EngineError),
    #[error("Tower 2 has no blob {outer} for a shipped part")]
    PayloadMissing { outer: String },
    #[error("channel '{channel}' not found on Tower 2")]
    ChannelNotFound { channel: String },
    #[error("component filter [{only}] matched no component in this channel/device's L1 plan (use bare component ids, e.g. 'host')")]
    OnlyMatchedNothing { only: String },
    #[error("device '{id}' not registered in Tower 1")]
    DeviceNotFound { id: String },
    #[error("device '{id}' has no public key registered")]
    DeviceNoPubkey { id: String },
    #[error(
        "campaign mixes rollbackable {rollbackable:?} with irreversible {irreversible:?} — a \
         rollback would leave the device undefined; flash the irreversible component (e.g. the \
         HSM keystore) as its own campaign"
    )]
    MixedUpdateModes {
        rollbackable: Vec<String>,
        irreversible: Vec<String>,
    },
    #[error("could not parse installed manifest for {component}: {source}")]
    Manifest {
        component: String,
        source: serde_json::Error,
    },
    #[error("the target names component '{component}', which the rig cannot answer for: {reason}")]
    ComponentUnreadable { component: String, reason: String },
    #[error("reading node update-state from the rig: {0}")]
    NodeState(String),
    #[error("SOVD node discovery on the rig: {0}")]
    Discovery(SovdClientError),
    #[error("decoding the signed L1 campaign from Tower 2: {0}")]
    DecodeL1(String),
    #[error("the L1 image for component '{component}' is malformed: {reason}")]
    BadL2 { component: String, reason: String },
    #[error(
        "the L1 push needs an explicit device and architecture — channel '{channel}' resolves a \
         (channel, device, architecture) target"
    )]
    L1NeedsSelector { channel: String },
    #[error("encoding the vehicle state for the L1 request: {0}")]
    StateEncode(String),
    #[cfg(feature = "dialect-v1")]
    #[error(
        "the device refused the restart without a token on plain HTTP ({0}); on /v1 no token is \
         sent over plain HTTP"
    )]
    TokenlessRestartRefused(EngineError),
    #[error("{}", open_update_message(.phase, .components, .reboot_reason.as_deref()))]
    UpdateOpen {
        phase: String,
        components: Vec<String>,
        reboot_reason: Option<String>,
    },
    #[error("reading the unit: {0}")]
    UnitRead(String),
    #[error("restart refused by the unit: HTTP {status}: {message}")]
    RestartRefused { status: u16, message: String },
    #[error("timed out after {after:?} waiting for {what}")]
    WaitTimedOut {
        after: std::time::Duration,
        what: String,
    },
    #[error("the unit states no identification (node document `x-identification`)")]
    NoIdentification,
    #[error("the unit does not state whether it is provisioned (hsm data item `keys`)")]
    ProvisionedUnstated,
    #[error(
        "unit '{identification}' is already provisioned; nothing was changed. There is no way \
         back without a factory reset"
    )]
    AlreadyProvisioned { identification: String },
    #[error("asking the unit for a certificate request: {0}")]
    UnitCsr(String),
    #[error(
        "unit '{identification}' does not state itself provisioned after the key store install \
         and restart"
    )]
    NotProvisionedAfterInstall { identification: String },
}

/// The [`Error::UpdateOpen`] text: what is open, and how it ends.
fn open_update_message(phase: &str, components: &[String], reboot_reason: Option<&str>) -> String {
    let reason = match (phase, reboot_reason) {
        ("RebootPending", Some(r)) => format!(" (restart reason: {r})"),
        _ => String::new(),
    };
    format!(
        "the unit has an open update: phase {phase}{reason}, members {components:?} — it must be \
         committed, rolled back or the node restarted before a new campaign"
    )
}

/// The node's update-transaction state, read from the device's
/// `x-update-state` vendor resource.
/// The orchestrator polls this to detect an unresolved prior transaction (a node
/// reboot owed, or a trial awaiting its verdict) before starting a campaign step.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct NodeUpdateState {
    pub phase: String,
    #[serde(default)]
    pub components: Vec<String>,
    /// The node's current boot id, when the device reports one. Lets the
    /// orchestrator tell a fresh boot from a stale poll; not acted on yet.
    #[serde(default)]
    pub node_boot_id: Option<String>,
    /// Why a `RebootPending` node owes its restart: `activation` or `rollback`,
    /// verbatim. Absent on older units.
    #[serde(default)]
    pub reboot_reason: Option<String>,
}

impl NodeUpdateState {
    /// True when a prior update transaction is unresolved — the node owes an
    /// activation reboot or a trial awaits its verdict — so a new campaign step
    /// must not start (it would compound the pending transaction).
    pub fn is_unresolved(&self) -> bool {
        matches!(self.phase.as_str(), "RebootPending" | "Trial")
    }
}

/// A reqwest client for the device's SOVD endpoint. `ca_cert_pem`, when set, pins
/// that CA root (PEM) — the tower identity root — and verifies the device's
/// `tls-identity` leaf against it (dialling `<id>.local`). When `None`, falls back
/// to the `insecure` toggle: the `curl -k` equivalent — skip TLS cert verification
/// (the device's leaf has a SAN that won't match a `127.0.0.1` dial; dev/interim
/// until the device's `.local` SAN + mDNS land). `None` + `insecure == false` is
/// full verification, identical to the previous bare `reqwest::get`. Scoped to the
/// device — the towers (Tower 1/2, the minter) are plain HTTP and keep full
/// verification by construction. The same CA-trust seam as the SovdClient /
/// FlashClient builders.
fn device_http_client(
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::Client::builder();
    let builder = match ca_cert_pem {
        Some(pem) => builder.add_root_certificate(reqwest::Certificate::from_pem(pem)?),
        None => builder.danger_accept_invalid_certs(insecure),
    };
    builder.build()
}

/// Read the device's node update-transaction state over SOVD: the node-level
/// `GET {node}/data/x-update-state` of `dialect`'s tree ([`Paths::node_level`]).
/// On `/v1` the node is discovered first, and the answer is an ISO 17978-3
/// `ReadValue` whose `data` is the state; any non-2xx (404 included) is an error.
/// Transitional, legacy tree only: a device from before the x-update aliases
/// answers 404 there and is asked at the legacy `x-ota-update-state` instead
/// (remove with the x-ota retirement); a device with neither route (an older
/// image still) returns 404 → reported as `Idle`, so a fresh rig just proceeds.
pub async fn node_update_state(
    rig_url: &str,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<NodeUpdateState, Error> {
    let client =
        device_http_client(insecure, ca_cert_pem).map_err(|e| Error::NodeState(e.to_string()))?;
    let paths = match dialect {
        #[cfg(feature = "dialect-legacy")]
        Dialect::Legacy => Paths::legacy(),
        #[cfg(feature = "dialect-v1")]
        Dialect::V1 => Paths::v1(
            discover_node(rig_url, insecure, ca_cert_pem)
                .await
                .map_err(Error::Discovery)?,
        ),
    };
    let base = rig_url.trim_end_matches('/');
    let url = |resource: &str| format!("{base}{}", paths.node_level(&format!("/data/{resource}")));
    let resp = client
        .get(url("x-update-state"))
        .send()
        .await
        .map_err(|e| Error::NodeState(e.to_string()))?;
    #[cfg(feature = "dialect-legacy")]
    let resp = if !paths.is_v1() && resp.status() == reqwest::StatusCode::NOT_FOUND {
        let resp = client
            .get(url("x-ota-update-state"))
            .send()
            .await
            .map_err(|e| Error::NodeState(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(NodeUpdateState {
                phase: "Idle".to_string(),
                components: Vec::new(),
                node_boot_id: None,
                reboot_reason: None,
            });
        }
        resp
    } else {
        resp
    };
    let resp = resp
        .error_for_status()
        .map_err(|e| Error::NodeState(e.to_string()))?;
    if paths.is_v1() {
        resp.json::<ReadValue<NodeUpdateState>>()
            .await
            .map(|v| v.data)
    } else {
        resp.json::<NodeUpdateState>().await
    }
    .map_err(|e| Error::NodeState(e.to_string()))
}

/// An ISO 17978-3 `ReadValue` (Table 85) — a `/v1` data read: the value is `data`.
#[derive(Deserialize)]
struct ReadValue<T> {
    data: T,
}

/// Discover the node a `/v1` device at `rig_url` presents (`None`: it serves
/// `/v1` flat) — see `SovdClient::discover_node`. Tokenless, like the other
/// orchestrator-side device reads. Never a fallback: a failure is the error.
#[cfg(feature = "dialect-v1")]
async fn discover_node(
    rig_url: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Option<String>, SovdClientError> {
    SovdClient::new_verifying(rig_url, insecure, ca_cert_pem)?
        .discover_node()
        .await
}

/// Connect a [`SovdClient`] to the rig, scheme-probing: try `sovd_url` as given,
/// and if that fails with a transport/TLS error (the classic symptom of speaking
/// HTTPS to an unprovisioned device that serves plain HTTP — or vice versa),
/// retry with the scheme swapped. A device flips between HTTP (unprovisioned, no
/// leaf cert yet) and HTTPS (provisioned) across factory-reset/provision, so we
/// must not assume — mirrors the autoloader's `live_base` probe, but here so every
/// `read_rig_state` caller (drift view, provision CLI) tolerates both states.
///
/// The client speaks `dialect`: on `/v1` it first discovers the node (once per
/// candidate; a transport error there is the wrong scheme like below, any other
/// failure is [`Error::Discovery`]); on the legacy tree no request is added.
///
/// The probe uses `list_components()` — which `read_rig_state` needs anyway, so
/// the components fetched here are RETURNED to avoid a second round trip. A
/// transport error (`HttpError`) means "wrong scheme for the device's current
/// state" → try the next candidate; any HTTP-level outcome (including a server
/// error) means the scheme is live, so that result is returned as-is.
async fn connect_sovd(
    sovd_url: &str,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(SovdClient, Vec<sovd_client::Component>), Error> {
    let mut last_err: Option<SovdClientError> = None;
    for url in &scheme_candidates(sovd_url) {
        let client = match SovdClient::new_verifying(url, insecure, ca_cert_pem)?
            .with_dialect(dialect)
            .await
        {
            Ok(client) => client,
            Err(e @ SovdClientError::HttpError(_)) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(Error::Discovery(e)),
        };
        match client.list_components().await {
            // Reached the device on this scheme — hand back the components too.
            Ok(components) => return Ok((client, components)),
            // Live scheme but a server-level error: don't try the other scheme
            // (the device answered) — surface it.
            Err(e @ SovdClientError::ServerError { .. }) => return Err(Error::Sovd(e)),
            // Transport/TLS error → wrong scheme; try the next candidate.
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .map(Error::Sovd)
        .unwrap_or_else(|| Error::NodeState(format!("no reachable SOVD scheme for {sovd_url}"))))
}

/// The bases a device configured at `sovd_url` may answer on: the URL as given,
/// then the same host with the scheme swapped (http while unprovisioned, https
/// once provisioned — see [`connect_sovd`]).
fn scheme_candidates(sovd_url: &str) -> Vec<String> {
    let base = sovd_url.trim_end_matches('/');
    match base.split_once("://") {
        Some(("https", rest)) => vec![base.to_string(), format!("http://{rest}")],
        Some(("http", rest)) => vec![base.to_string(), format!("https://{rest}")],
        // No recognizable scheme → nothing to swap; use as-is.
        _ => vec![base.to_string()],
    }
}

/// The default [`BaseResolver`]: where a device configured at one URL answers
/// SOVD right now — the configured URL, then the same host with the scheme
/// swapped ([`scheme_candidates`], the candidates [`connect_sovd`] tries). The
/// first candidate that gives ANY HTTP response on `GET {base}/components` of
/// `dialect`'s tree (`/vehicle/v1` or `/v1`; served on both `/v1` shapes, so no
/// node discovery comes first) wins (a 4xx/5xx still proves the scheme is live);
/// none answering → `None`. Honours `insecure` / `ca_cert_pem` like every other
/// device read, so an https candidate the TLS config rejects does not count as
/// answering.
pub struct ProbingBaseResolver {
    candidates: Vec<String>,
    /// The probed path: the tree's top-level component listing.
    listing: String,
    insecure: bool,
    ca_cert_pem: Option<Vec<u8>>,
}

impl ProbingBaseResolver {
    pub fn new(
        sovd_url: &str,
        dialect: Dialect,
        insecure: bool,
        ca_cert_pem: Option<&[u8]>,
    ) -> Self {
        let tree = match dialect {
            #[cfg(feature = "dialect-legacy")]
            Dialect::Legacy => Paths::legacy(),
            #[cfg(feature = "dialect-v1")]
            Dialect::V1 => Paths::v1(None),
        };
        Self {
            candidates: scheme_candidates(sovd_url),
            listing: tree.components(),
            insecure,
            ca_cert_pem: ca_cert_pem.map(|c| c.to_vec()),
        }
    }
}

#[async_trait]
impl BaseResolver for ProbingBaseResolver {
    async fn resolve(&self) -> Option<String> {
        let client = device_http_client(self.insecure, self.ca_cert_pem.as_deref()).ok()?;
        for url in &self.candidates {
            // Bounded: a rebooting host can black-hole the connect, and the
            // engine's witness wait calls this between polls.
            let probe = client
                .get(format!("{url}{}", self.listing))
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await;
            if probe.is_ok() {
                return Some(url.clone());
            }
        }
        None
    }
}

/// Read a rig's observed state over SOVD as a [`wire::Tree`]: each component is
/// an entity, and the files in its signed installed manifest are its parts
/// (`kind = "file"`, `id = path`, `content = sha256`). Components with no signed
/// manifest come back as entities with no parts. A component the rig advertises
/// but cannot answer for right now (HTTP 503 on any of its reads, or an installed
/// manifest with `content: "unavailable"`) comes back marked
/// [`Entity::unreadable`] with the reason, so it does not hide the others; any
/// other failure is the error. Spoken in `dialect` (on `/v1` the node is
/// discovered once, see [`connect_sovd`]).
pub async fn read_rig_state(
    sovd_url: &str,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Tree, Error> {
    let (client, components) = connect_sovd(sovd_url, dialect, insecure, ca_cert_pem).await?;
    let mut tree = Tree::default();
    for c in components {
        let mut entity = match read_component(&client, sovd_url, &c.id).await {
            Ok(entity) => entity,
            Err(Error::Sovd(e @ SovdClientError::ServerError { status: 503, .. })) => Entity {
                unreadable: Some(e.to_string()),
                ..Default::default()
            },
            Err(e) => return Err(e),
        };
        entity.kind = c.component_type.unwrap_or_default();
        tree.entities.insert(c.id, entity);
    }
    Ok(tree)
}

/// One component's reads for [`read_rig_state`]; `kind` is the listing's.
async fn read_component(
    client: &SovdClient,
    sovd_url: &str,
    component: &str,
) -> Result<Entity, Error> {
    let mut entity = Entity::default();
    if let Some(m) = read_installed(client, component).await? {
        if m.content.as_deref() == Some("unavailable") {
            entity.unreadable = Some(format!(
                "{INSTALLED_MANIFEST}: the component could not be asked for its content"
            ));
            return Ok(entity);
        }
        let label = format!("{} {}", m.identity.name, m.identity.version);
        entity.version = Some(label.trim().to_string());
        if !m.identity.version.is_empty() {
            entity.installed_label = Some(m.identity.version);
        }
        entity.parts = installed_files_to_parts(sovd_url, component, m.files);
    }
    entity.update_mode = read_update_mode(client, component).await?;
    entity.admin_disabled = read_admin_disabled(client, component).await?;
    Ok(entity)
}

/// The error for a component a plan needs but the rig could not answer for:
/// unknown content must not read as "nothing installed".
pub fn ensure_readable(observed: &Tree, component: &str) -> Result<(), Error> {
    match observed
        .entities
        .get(component)
        .and_then(|e| e.unreadable.as_ref())
    {
        Some(reason) => Err(Error::ComponentUnreadable {
            component: component.to_string(),
            reason: reason.clone(),
        }),
        None => Ok(()),
    }
}

/// Read flattened `/status` `x-runtime.admin_state`. Components that omit
/// it are non-disableable, represented as unknown rather than implicitly enabled.
async fn read_admin_disabled(client: &SovdClient, component: &str) -> Result<Option<bool>, Error> {
    let status = client.read_status(component).await?;
    parse_admin_disabled(
        status
            .extensions
            .get("x-runtime")
            .and_then(|v| v.get("admin_state")),
    )
}

fn parse_admin_disabled(value: Option<&serde_json::Value>) -> Result<Option<bool>, Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value.as_str() {
        Some("enabled") => Ok(Some(false)),
        Some("disabled") => Ok(Some(true)),
        Some(other) => Err(Error::NodeState(format!(
            "unknown x-runtime.admin_state '{other}'"
        ))),
        None => Err(Error::NodeState(
            "x-runtime.admin_state must be a string".into(),
        )),
    }
}

/// Project a component's installed-manifest files into content-hashed [`Part`]s.
///
/// Observed (device-reported) state, so a file whose `sha256` doesn't parse is
/// **dropped** rather than fatal: the omitted part reads as drift and forces a
/// push (fail-safe). It is never silent, though — a malformed sha means the device
/// reported corruption, logged loudly so it isn't mistaken for ordinary drift.
fn installed_files_to_parts(device: &str, component: &str, files: Vec<InstalledFile>) -> Vec<Part> {
    let mut parts = Vec::with_capacity(files.len());
    for f in files {
        match f.sha256.parse::<ContentHash>() {
            Ok(content) => parts.push(Part {
                kind: "file".to_string(),
                id: f.path,
                content,
            }),
            Err(_) => tracing::error!(
                device,
                component,
                part = %f.path,
                sha = %f.sha256,
                "device reported malformed part sha — treating as drifted"
            ),
        }
    }
    parts
}

/// Read one component's `x-ota-update-mode` capability; `None` when the device
/// doesn't serve it (older firmware) or the value doesn't parse. Always-available
/// on current devices — not gated on a committed manifest.
async fn read_update_mode(
    client: &SovdClient,
    component: &str,
) -> Result<Option<UpdateMode>, Error> {
    match client.read_data(component, UPDATE_MODE).await {
        Ok(resp) => Ok(serde_json::from_value(resp.value).ok()),
        Err(SovdClientError::ServerError {
            status: 404 | 501, ..
        }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Read one component's installed manifest; `None` when the component doesn't
/// expose it (404) or the rig doesn't implement that read (501).
async fn read_installed(
    client: &SovdClient,
    component: &str,
) -> Result<Option<InstalledManifest>, Error> {
    match client.read_data(component, INSTALLED_MANIFEST).await {
        Ok(resp) => {
            let manifest =
                serde_json::from_value(resp.value).map_err(|source| Error::Manifest {
                    component: component.to_string(),
                    source,
                })?;
            Ok(Some(manifest))
        }
        Err(SovdClientError::ServerError {
            status: 404 | 501, ..
        }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The installed manifest's JSON shape — the fields we project into the tree.
#[derive(Debug, Deserialize)]
struct InstalledManifest {
    #[serde(default)]
    identity: Identity,
    #[serde(default)]
    files: Vec<InstalledFile>,
    /// Only for a component that reports its own content: `component`, or
    /// `unavailable` when it could not be asked — `files` is then empty because
    /// the content is unknown, not because there is none.
    #[serde(default)]
    content: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Identity {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize)]
struct InstalledFile {
    path: String,
    sha256: String,
}

// --- apply plan ------------------------------------------------------------

/// Where a part's content lives in Tower 2 — the ciphertext blob to fetch.
#[derive(Debug, Clone, Serialize)]
pub struct BlobRef {
    pub outer: ContentHash,
    pub size: u64,
}

/// One part to ship to a component, resolved against Tower 2. `blob` is `None`
/// when the channel references content Tower 2 does not have (the build/publish
/// step is out of sync) — such a part cannot be flashed.
#[derive(Debug, Clone, Serialize)]
pub struct ShipPart {
    pub part: String,
    pub kind: String,
    pub content: ContentHash,
    pub blob: Option<BlobRef>,
}

/// One component's slice of the apply plan: what ships, and how many parts the
/// device reuses from its own active bank.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentApply {
    pub entity: String,
    pub version: Option<String>,
    pub ship: Vec<ShipPart>,
    pub reuse: usize,
    /// The component's rollback capability, from the twin's `x-ota-update-mode`:
    /// `Some(true)` = banked (reversible trial), `Some(false)` = singleshot
    /// (irreversible), `None` = not reported. Drives the campaign's step grouping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_rollback: Option<bool>,
    /// The release name the unit shows when this component needs a rename
    /// ([`wire::needs_rename`]): same content, different name — a manifest-only
    /// push, so it is work even when nothing ships.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<String>,
}

/// Total bytes a component would ship (sum of its resolved blob sizes).
impl ComponentApply {
    pub fn ship_bytes(&self) -> u64 {
        self.ship
            .iter()
            .filter_map(|s| s.blob.as_ref().map(|b| b.size))
            .sum()
    }
}

/// The executable plan to bring a rig to a channel's desired state: per
/// component, the ship-set resolved against Tower 2 (everything else the device
/// seeds from its own active bank). Built by [`apply_plan`]; the flash itself
/// (drive the SOVD `/updates` wire per component) executes this.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ApplyPlan {
    pub channel: String,
    pub components: Vec<ComponentApply>,
    pub assessment: wire::ConvergenceAssessment,
}

impl ApplyPlan {
    /// Total bytes that must cross the wire — the sum of resolved ship blobs.
    pub fn ship_bytes(&self) -> u64 {
        self.components
            .iter()
            .flat_map(|c| &c.ship)
            .filter_map(|s| s.blob.as_ref().map(|b| b.size))
            .sum()
    }

    /// Ship parts Tower 2 cannot serve — `(entity, part)` for each.
    pub fn missing(&self) -> Vec<(&str, &str)> {
        self.components
            .iter()
            .flat_map(|c| {
                c.ship
                    .iter()
                    .filter(|s| s.blob.is_none())
                    .map(move |s| (c.entity.as_str(), s.part.as_str()))
            })
            .collect()
    }

    /// True when nothing ships and nothing needs a rename — the rig already
    /// matches the channel.
    pub fn is_noop(&self) -> bool {
        self.components
            .iter()
            .all(|c| c.ship.is_empty() && c.renamed_from.is_none())
    }
}

/// Which channel target to resolve: a `channel`, optionally narrowed to one
/// `(device, architecture)` when that channel serves several targets — the
/// resolution selector (software-tower migration `0007`). Both `None` resolves
/// the channel's single target, the common case.
#[derive(Debug, Clone)]
pub struct ChannelTarget {
    pub channel: String,
    pub device: Option<String>,
    pub architecture: Option<String>,
    pub vehicle_release_id: Option<i64>,
    pub tree_hash: Option<String>,
}

impl ChannelTarget {
    /// A channel with no `(device, architecture)` narrowing — its single target.
    pub fn channel(channel: impl Into<String>) -> Self {
        Self {
            channel: channel.into(),
            device: None,
            architecture: None,
            vehicle_release_id: None,
            tree_hash: None,
        }
    }

    /// An immutable vehicle release, optionally guarded by its canonical tree hash.
    pub fn pinned(
        vehicle_release_id: i64,
        tree_hash: Option<String>,
        device: impl Into<String>,
        architecture: impl Into<String>,
    ) -> Self {
        Self {
            channel: format!("vehicle-release:{vehicle_release_id}"),
            device: Some(device.into()),
            architecture: Some(architecture.into()),
            vehicle_release_id: Some(vehicle_release_id),
            tree_hash,
        }
    }

    /// Human label for diagnostics: the channel, plus any narrowing in parens.
    fn label(&self) -> String {
        if let Some(id) = self.vehicle_release_id {
            return format!("vehicle release {id}");
        }
        match (&self.device, &self.architecture) {
            (None, None) => self.channel.clone(),
            (dev, arch) => format!(
                "{} (device={}, architecture={})",
                self.channel,
                dev.as_deref().unwrap_or("*"),
                arch.as_deref().unwrap_or("*"),
            ),
        }
    }
}

/// The desired tree Tower 2 resolves for `target`.
async fn desired_tree(hub: &SoftwareClient, target: &ChannelTarget) -> Result<Tree, Error> {
    match target.vehicle_release_id {
        Some(id) => {
            hub.vehicle_release_tree(id, target.tree_hash.as_deref())
                .await?
        }
        None => {
            hub.channel_target_tree(
                &target.channel,
                target.device.as_deref(),
                target.architecture.as_deref(),
            )
            .await?
        }
    }
    .ok_or_else(|| Error::ChannelNotFound {
        channel: target.label(),
    })
}

/// Plan how to bring the rig at `rig_url` to the desired state on `target`
/// (resolved from Tower 2 at `hub_url`). Reads the rig over SOVD, resolves the
/// target's desired tree, computes the per-component [`wire::flash_plan`], and
/// resolves each shipped part against Tower 2's index — confirming Tower 2 can
/// actually serve it and totalling the transfer. This is the **read-only preview**
/// (and the `rig campaign` "anything to do?" gate); the push itself no longer
/// diffs client-side — it relays Tower 2's signed L1 (see [`build_flash_plan`]).
pub async fn apply_plan(
    rig_url: &str,
    hub_url: &str,
    target: &ChannelTarget,
    only: Option<&[&str]>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<ApplyPlan, Error> {
    let observed = read_rig_state(rig_url, dialect, insecure, ca_cert_pem).await?;
    let hub = SoftwareClient::new(hub_url);
    let desired = desired_tree(&hub, target).await?;
    let plan = wire::flash_plan(&observed, &desired);
    let assessment = wire::assess_tree(&observed, &desired);

    let mut components = Vec::new();
    for (path, entity) in &desired.entities {
        if let Some(allow) = only {
            if !allow.contains(&path.as_str()) {
                continue;
            }
        }
        ensure_readable(&observed, path)?;
        let mut ship = Vec::new();
        let mut reuse = 0;
        for p in plan.parts.iter().filter(|p| p.entity == *path) {
            match p.plan {
                wire::PartPlan::Reuse => reuse += 1,
                wire::PartPlan::Ship => {
                    let blob = hub.artifact_exists(&p.content).await?.map(|a| BlobRef {
                        outer: a.outer,
                        size: a.size,
                    });
                    ship.push(ShipPart {
                        part: p.part.clone(),
                        kind: p.kind.clone(),
                        content: p.content,
                        blob,
                    });
                }
            }
        }
        if !ship.is_empty() || reuse > 0 {
            let seen = observed.entities.get(path);
            components.push(ComponentApply {
                entity: path.clone(),
                version: entity.version.clone(),
                ship,
                reuse,
                supports_rollback: seen
                    .and_then(|e| e.update_mode.as_ref())
                    .map(|m| m.supports_rollback),
                renamed_from: seen
                    .filter(|e| wire::needs_rename(entity, e))
                    .and_then(|e| e.installed_label.clone()),
            });
        }
    }
    Ok(ApplyPlan {
        channel: target.channel.clone(),
        components,
        assessment,
    })
}

// --- flash bundle (dry) ----------------------------------------------------

/// A payload to upload alongside the envelope — referenced by SUIT `#uri`, the
/// ciphertext fetched from Tower 2's blob store by `outer`.
#[derive(Debug, Clone, Serialize)]
pub struct PayloadRef {
    pub uri: String,
    pub outer: ContentHash,
    pub size: u64,
}

/// One component's flash bundle: the signed envelope + its payload references.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentFlash {
    pub entity: String,
    pub envelope_bytes: usize,
    pub payloads: Vec<PayloadRef>,
}

/// The per-device flash bundle for a channel — exactly what would be uploaded
/// over SOVD, assembled without touching the rig (the dry half of the flash).
#[derive(Debug, Clone, Serialize, Default)]
pub struct FlashBundle {
    pub channel: String,
    pub device: String,
    pub components: Vec<ComponentFlash>,
}

/// Assemble the per-device flash bundle to bring the rig to `target`'s desired
/// state: the ship-set ([`apply_plan`]), then a signed SUIT envelope per
/// component (built by Tower 2, with the CEK re-wrapped to the device's Tower 1
/// key) plus its payload references — exactly what the flash would upload over
/// SOVD, assembled without touching the rig.
#[allow(clippy::too_many_arguments)] // rig + two tower URLs, selector, flags — all distinct
pub async fn flash_bundle(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    only: Option<&[&str]>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<FlashBundle, Error> {
    let plan = apply_plan(
        rig_url,
        hub_url,
        target,
        only,
        dialect,
        insecure,
        ca_cert_pem,
    )
    .await?;
    let pubkey = device_pubkey(ca_url, device_id).await?;

    let hub = SoftwareClient::new(hub_url);
    let mut components = Vec::new();
    for c in &plan.components {
        if c.ship.is_empty() {
            continue;
        }
        let parts: Vec<(String, ContentHash)> =
            c.ship.iter().map(|s| (s.part.clone(), s.content)).collect();
        let envelope = hub
            .build_envelope(&pubkey, device_id, &c.entity, &parts, 1)
            .await?;
        let payloads = c
            .ship
            .iter()
            .filter_map(|s| {
                s.blob.as_ref().map(|b| PayloadRef {
                    uri: format!("#{}", s.part),
                    outer: b.outer,
                    size: b.size,
                })
            })
            .collect();
        components.push(ComponentFlash {
            entity: c.entity.clone(),
            envelope_bytes: envelope.len(),
            payloads,
        });
    }
    Ok(FlashBundle {
        channel: target.channel.clone(),
        device: device_id.to_string(),
        components,
    })
}

// --- flash execute (wet) ---------------------------------------------------

/// Bearer-token source for the flash engine's SOVD calls — replaces the old
/// `api_key`-as-Bearer hack. Either a token the operator supplied directly, or a
/// per-device JWT minted from `sovd-token-helper` (device-scoped `*`, covering
/// every component plus the engine's entity-root restart). The minted token is
/// **bound to the device's boot** (`boot_id`, which the boot-bound reset route
/// verifies), so it is cached **per boot**: a multi-step campaign that reboots
/// more than once re-mints once the live `boot_id` moves — only a cheap
/// `x-boot-id` GET is per-call; the mint itself happens once per boot.
#[allow(clippy::large_enum_variant)] // one per flash, never in a collection — size is moot
pub enum RigToken {
    /// A pre-supplied bearer JWT, used verbatim for every component.
    Static(String),
    /// Mint a per-device JWT, re-minting when the device's boot changes. The
    /// token's audience is the rig's ecu_id — its HSM device-key thumbprint, read
    /// from `x-ecu-id` — which is what the device verifies, NOT its roster name.
    Mint {
        minter: MinterClient,
        /// The device's SOVD base the `boot_id`/`aud` reads go to. Moves when it
        /// stops answering and `resolver` places the device elsewhere (e.g. http →
        /// https after the restart that applies provisioning).
        rig_url: std::sync::RwLock<String>,
        /// Asked where the device answers once `rig_url` fails at the connect level.
        resolver: Arc<dyn BaseResolver>,
        /// The SOVD tree the `boot_id`/`aud` reads speak.
        dialect: Dialect,
        /// `dialect`'s path map for those reads, resolved on the first read
        /// (legacy: without a request; `/v1`: a tokenless node discovery) and kept
        /// across a base change — the device, and so its node, stays the same.
        paths: tokio::sync::OnceCell<Paths>,
        ttl_secs: Option<u64>,
        /// Skip TLS cert verification when reading the device's `boot_id`/`aud`
        /// to mint against (the `curl -k` equivalent; mirrors the CLI `--insecure`).
        /// `false` = full verification.
        insecure: bool,
        /// Pin this CA root (PEM) when reading the device's `boot_id`/`aud` — the
        /// verifying alternative to `insecure` (mirrors the CLI `--cacert`). `None`
        /// = the `insecure` behaviour.
        ca_cert_pem: Option<Vec<u8>>,
        /// `(boot_id, token)` — the token minted for that boot. Re-minted when the
        /// live boot_id differs (a reboot rotated it).
        cached: Mutex<Option<(String, String)>>,
    },
}

impl RigToken {
    /// Use a fixed operator-supplied bearer token.
    pub fn fixed(jwt: impl Into<String>) -> Self {
        RigToken::Static(jwt.into())
    }

    /// Mint per-device JWTs from `minter_url` (operator-authenticated to `/mint`).
    /// `rig_url` is the device's SOVD base — the audience is resolved from its
    /// `x-ecu-id` (the ecu_id) at mint time, never supplied as a name. `insecure`
    /// (the CLI `--insecure`) skips cert verification on those device reads only;
    /// `ca_cert_pem` (the CLI `--cacert`) instead pins a CA root to verify them.
    /// The reads speak `dialect` (the CLI `--dialect`). The minter itself is
    /// reached over plain HTTP regardless. Follows the device across a base change
    /// via a [`ProbingBaseResolver`] over `rig_url`; swap it with
    /// [`with_base_resolver`](Self::with_base_resolver).
    pub fn minting(
        minter_url: impl Into<String>,
        operator_token: impl Into<String>,
        rig_url: impl Into<String>,
        ttl_secs: Option<u64>,
        dialect: Dialect,
        insecure: bool,
        ca_cert_pem: Option<Vec<u8>>,
    ) -> Self {
        let rig_url = rig_url.into();
        RigToken::Mint {
            minter: MinterClient::new(minter_url, operator_token),
            resolver: Arc::new(ProbingBaseResolver::new(
                &rig_url,
                dialect,
                insecure,
                ca_cert_pem.as_deref(),
            )),
            rig_url: std::sync::RwLock::new(rig_url),
            dialect,
            paths: tokio::sync::OnceCell::new(),
            ttl_secs,
            insecure,
            ca_cert_pem,
            cached: Mutex::new(None),
        }
    }

    /// Re-resolve a minting token's device base with `resolver` instead of the
    /// default [`ProbingBaseResolver`]. No-op for [`fixed`](Self::fixed).
    pub fn with_base_resolver(mut self, resolver: Arc<dyn BaseResolver>) -> Self {
        if let RigToken::Mint { resolver: r, .. } = &mut self {
            *r = resolver;
        }
        self
    }
}

/// Why a [`fetch_rig_id`] read failed. `Unreachable`: no HTTP response at all
/// (connect-level — the base is down or speaks the other scheme), the one failure
/// re-resolving the base can fix. `Failed`: anything the device answered.
enum RigIdError {
    Unreachable(EngineError),
    Failed(EngineError),
}

impl From<RigIdError> for EngineError {
    fn from(e: RigIdError) -> Self {
        match e {
            RigIdError::Unreachable(e) | RigIdError::Failed(e) => e,
        }
    }
}

/// GET a small vendor id from the rig, trimmed + unquoted. The `aud` (ecu_id)
/// and `boot_id` a destructive token must carry are read here — the same ids
/// `factory-reset.sh` reads, never the roster name and never a stale boot.
async fn fetch_rig_id(
    rig_url: &str,
    path: &str,
    what: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, RigIdError> {
    let failed = |m: String| RigIdError::Failed(EngineError::Internal(m));
    let url = format!("{}{path}", rig_url.trim_end_matches('/'));
    let resp = device_http_client(insecure, ca_cert_pem)
        .map_err(|e| failed(format!("build http client: {e}")))?
        .get(&url)
        .send()
        .await
        .map_err(|e| {
            RigIdError::Unreachable(EngineError::Internal(format!(
                "read {what} from {url}: {e}"
            )))
        })?;
    if !resp.status().is_success() {
        return Err(failed(format!(
            "read {what}: {url} returned HTTP {}",
            resp.status()
        )));
    }
    let id = resp
        .text()
        .await
        .map_err(|e| failed(format!("read {what} body: {e}")))?;
    let id = id.trim().trim_matches('"').to_string();
    if id.is_empty() {
        return Err(failed(format!("{url} returned an empty {what}")));
    }
    Ok(id)
}

/// The rig's ecu_id (its HSM device-key thumbprint) — the token `aud`: the `hsm`
/// member's `x-ecu-id`.
async fn fetch_rig_ecu_id(
    rig_url: &str,
    paths: &Paths,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, RigIdError> {
    fetch_rig_id(
        rig_url,
        &paths.member_res("hsm", "/x-ecu-id"),
        "ecu id",
        insecure,
        ca_cert_pem,
    )
    .await
}

/// The rig's live boot nonce — the §7.1 freshness `boot_id` a destructive token
/// binds to (read fresh, right before minting): the node-level `/status/x-boot-id`.
async fn fetch_rig_boot_id(
    rig_url: &str,
    paths: &Paths,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, RigIdError> {
    fetch_rig_id(
        rig_url,
        &paths.node_level("/status/x-boot-id"),
        "boot id",
        insecure,
        ca_cert_pem,
    )
    .await
}

/// [`fetch_rig_boot_id`] on the minting token's path map, resolving it on the
/// first read: legacy without a request, `/v1` by a tokenless node discovery
/// at `rig_url` (a connect-level failure there is `Unreachable`, like the read).
/// Returns the map for the `aud` read that follows.
async fn read_rig_boot_id(
    paths: &tokio::sync::OnceCell<Paths>,
    dialect: Dialect,
    rig_url: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(Paths, String), RigIdError> {
    let paths = paths
        .get_or_try_init(|| async {
            match dialect {
                #[cfg(feature = "dialect-legacy")]
                Dialect::Legacy => Ok(Paths::legacy()),
                #[cfg(feature = "dialect-v1")]
                Dialect::V1 => match discover_node(rig_url, insecure, ca_cert_pem).await {
                    Ok(node) => Ok(Paths::v1(node)),
                    Err(e) => {
                        let unreachable = matches!(e, SovdClientError::HttpError(_));
                        let e = EngineError::Internal(format!("node discovery at {rig_url}: {e}"));
                        Err(if unreachable {
                            RigIdError::Unreachable(e)
                        } else {
                            RigIdError::Failed(e)
                        })
                    }
                },
            }
        })
        .await?
        .clone();
    let boot_id = fetch_rig_boot_id(rig_url, &paths, insecure, ca_cert_pem).await?;
    Ok((paths, boot_id))
}

#[async_trait]
impl TokenSource for RigToken {
    async fn token(&self, _component_id: &str) -> Result<String, EngineError> {
        match self {
            RigToken::Static(jwt) => Ok(jwt.clone()),
            RigToken::Mint {
                minter,
                rig_url,
                resolver,
                dialect,
                paths,
                ttl_secs,
                insecure,
                ca_cert_pem,
                cached,
            } => {
                // The minted token's `boot_id` is bound at the device by the
                // boot-bound reset route, so it is only valid for the current boot.
                // Read the live boot_id first; reuse the cached token only while the
                // boot hasn't moved, and re-mint when it has (a campaign step that
                // rebooted). This makes a multi-reboot campaign work with one
                // `RigToken` — only this GET is per-call, the mint is once per boot.
                //
                // A base that died at the connect level (the device moved, e.g. to
                // https after a restart) is re-resolved once and the read retried
                // there; the new base is remembered for every later call.
                let base = rig_url.read().unwrap().clone();
                let (base, (paths, boot_id)) = match read_rig_boot_id(
                    paths,
                    *dialect,
                    &base,
                    *insecure,
                    ca_cert_pem.as_deref(),
                )
                .await
                {
                    Ok(read) => (base, read),
                    Err(RigIdError::Unreachable(e)) => match resolver.resolve().await {
                        Some(new) if new != base => {
                            tracing::info!(old = %base, new = %new, "rig base changed — following it");
                            *rig_url.write().unwrap() = new.clone();
                            let read = read_rig_boot_id(
                                paths,
                                *dialect,
                                &new,
                                *insecure,
                                ca_cert_pem.as_deref(),
                            )
                            .await?;
                            (new, read)
                        }
                        _ => return Err(e),
                    },
                    Err(e) => return Err(e.into()),
                };
                let mut guard = cached.lock().await;
                if let Some((cached_boot, tok)) = guard.as_ref() {
                    if cached_boot == &boot_id {
                        return Ok(tok.clone());
                    }
                }
                // The token's `aud` is the rig's ecu_id (its HSM device-key
                // thumbprint), resolved from the device (NOT the roster name), and
                // its `boot_id` is the live boot just read above.
                let ecu_id =
                    fetch_rig_ecu_id(&base, &paths, *insecure, ca_cert_pem.as_deref()).await?;
                let minted = minter
                    .mint(&ecu_id, &["*".to_string()], Some(&boot_id), *ttl_secs)
                    .await
                    .map_err(|e| EngineError::Internal(format!("mint token: {e}")))?;
                *guard = Some((boot_id, minted.token.clone()));
                Ok(minted.token)
            }
        }
    }
}

/// One component's flash result.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentFlashResult {
    pub entity: String,
    /// The `/updates` package id — pass to `commit`/`rollback` for the verdict.
    pub update_id: Option<String>,
    pub state: String,
}

/// The result of a flash across a channel's components.
#[derive(Debug, Clone, Serialize, Default)]
pub struct FlashResult {
    pub channel: String,
    pub device: String,
    pub components: Vec<ComponentFlashResult>,
    /// The device base the flash ended on — the rig URL it started on, or where a
    /// [`BaseResolver`] followed the device after a node restart (e.g. http →
    /// https once the keystore install applied provisioning). Address the device
    /// here from now on.
    pub base_url: String,
}

// --- L1 fan-out (the signed plan source) -----------------------------------

/// One part of a component's L2 image, decoded from the L1: the part id (the SUIT
/// component id's second segment), the ciphertext content-address parsed from the
/// L2's `sha256:<hex>` payload uri (the blob to push), and the expected **plaintext
/// image digest** (the SUIT `suit-parameter-image-digest`). That digest is the same
/// currency the vehicle self-reports per installed file (the decrypted, decompressed
/// image's SHA-256), so it drives the copy-forward diff ([`component_unchanged`]).
/// `None` when the L2 carries no image digest for the part (then the component is
/// always pushed full — the safe default).
struct L1Part {
    part: String,
    outer: ContentHash,
    inner: Option<ContentHash>,
}

/// One component's slice of a decoded L1 campaign: the L2 manifest bytes (the
/// engine job's `envelope`) and its parts **in SUIT component order**. The device
/// pairs pushed payloads to manifest components positionally, so that order is
/// load-bearing — preserved here from the manifest's component index.
struct L1Component {
    component: String,
    envelope: Vec<u8>,
    parts: Vec<L1Part>,
}

/// Fan a signed Tower-2 **L1 campaign** out into its per-component L2 slices.
///
/// The L1 wraps one integrated L2 image per component, keyed `#<component>`
/// (`sumo_offboard::CampaignBuilder::add_integrated_image`); each L2 is itself a
/// signed SUIT envelope whose components carry a content-address `sha256:<hex>`
/// payload uri (firmware ciphertext stays in Tower 2's blob store). Decoding is
/// opaque — no device key and no signature check here: the flash engine validates
/// each L2 against the sw-authority anchor at stage time and the device
/// re-validates on-target. Pure (no network), so it unit-tests directly.
fn fanout_l1(l1: &[u8]) -> Result<Vec<L1Component>, Error> {
    let campaign = decode_envelope(l1).map_err(|e| Error::DecodeL1(e.to_string()))?;
    // BTreeMap → deterministic (sorted) component order. Each L2 is an independent
    // job, so cross-component order is immaterial — only within-L2 part order is.
    let mut components = Vec::with_capacity(campaign.integrated_payloads.len());
    for (key, l2) in &campaign.integrated_payloads {
        let component = key.strip_prefix('#').unwrap_or(key).to_string();
        let manifest = Manifest {
            envelope: decode_envelope(l2).map_err(|e| Error::BadL2 {
                component: component.clone(),
                reason: format!("L2 envelope did not decode: {e}"),
            })?,
        };
        // A **disable-shaped** L2 (`Signer::build_disable_envelope`) carries a
        // `suit-directive-disable` and no firmware payload: its component id is the
        // bare `[component]` — no part segment, and nothing to push. Recognized on
        // the same `disable_target()` directive the flash engine classifies
        // `UpdateType::Removal` on, narrowed by "carries no image payload" so the
        // relaxation can never swallow a manifest that does have parts to ship. It
        // fans out with zero parts, which `l1_jobs` turns into the envelope-only job
        // the engine's removal path takes. Firmware L2s keep the strict demand below.
        let part_count = if manifest.disable_target().is_some() && !manifest.has_firmware() {
            tracing::info!(
                component = %component,
                "L1 disable: signed deactivation manifest — fanning out with no parts to push"
            );
            0
        } else {
            manifest.component_count()
        };
        let mut parts = Vec::with_capacity(part_count);
        for i in 0..part_count {
            // The SUIT component id is `[component, part]`; the part id is segment 1.
            let part = manifest
                .component_id(i)
                .and_then(|segs| segs.get(1))
                .map(|seg| String::from_utf8_lossy(seg).into_owned())
                .ok_or_else(|| Error::BadL2 {
                    component: component.clone(),
                    reason: format!("component {i} has no part-id segment"),
                })?;
            // The payload uri is the ciphertext content-address (`sha256:<hex>`).
            let uri = manifest.uri(i).ok_or_else(|| Error::BadL2 {
                component: component.clone(),
                reason: format!("part '{part}' has no payload uri"),
            })?;
            let outer = uri.parse::<ContentHash>().map_err(|_| Error::BadL2 {
                component: component.clone(),
                reason: format!("part '{part}' uri '{uri}' is not a content address"),
            })?;
            // The expected plaintext image digest (SUIT image-digest, always
            // SHA-256 here). A non-32-byte or absent digest → `None`, and the
            // component is pushed full (never copy-forwarded on a guess).
            let inner = match manifest.image_digest(i) {
                Some((d,)) => match <[u8; 32]>::try_from(d.bytes.as_slice()) {
                    Ok(bytes) => Some(ContentHash::from_bytes(bytes)),
                    // Present but not 32 bytes: still safe (the component is pushed
                    // full), but a malformed digest must not pass silently.
                    Err(_) => {
                        tracing::warn!(
                            component = %component,
                            part = %part,
                            len = d.bytes.len(),
                            "SUIT image-digest is not 32 bytes — forcing full push for this part"
                        );
                        None
                    }
                },
                None => None,
            };
            parts.push(L1Part { part, outer, inner });
        }
        components.push(L1Component {
            component,
            envelope: l2.clone(),
            parts,
        });
    }
    Ok(components)
}

/// Where a job's part ciphertext comes from — Tower 2's blob store in production,
/// a fake in tests. A seam so the copy-forward diff (below) can be unit-tested
/// without a live blob store: the manifest-only path fetches nothing at all.
#[async_trait]
trait BlobSource {
    /// Fetch a part's ciphertext by its content-address (`outer`), erroring when
    /// the source has no such blob (a build/publish step out of sync).
    async fn fetch_ciphertext(&self, outer: &ContentHash) -> Result<Vec<u8>, Error>;
}

#[async_trait]
impl BlobSource for SoftwareClient {
    async fn fetch_ciphertext(&self, outer: &ContentHash) -> Result<Vec<u8>, Error> {
        self.get_blob(outer)
            .await?
            .ok_or_else(|| Error::PayloadMissing {
                outer: outer.to_prefixed(),
            })
    }
}

/// Whether the vehicle's active bank already holds **every** part this component's
/// L2 declares — so the push can be manifest-only and the device copy-forwards the
/// content from its own active bank (digest-verified) instead of us re-shipping it.
///
/// Correlation is by the **plaintext image digest**, the content identity itself —
/// verified to be the same currency on both sides: the L2's
/// `suit-parameter-image-digest` and the vehicle's per-file `sha256` are each the
/// SHA-256 of the decrypted, decompressed image. We deliberately do **not** match
/// by part name: the vehicle reports each file under its on-disk *bank filename*, a
/// device-side layout remap of the part-id (e.g. `firmware → rootfs.img`), so a
/// name join would silently never fire for multi-file banks. A digest join is both
/// robust to that remap and exact (equal digest ⇔ equal content).
///
/// UNCHANGED (⇒ manifest-only) iff the vehicle reports this component and every
/// declared part's expected digest is present among the vehicle's current digests
/// for it. Any of: component unknown to the vehicle, a declared part whose content
/// the vehicle lacks, or a part with no expected digest ⇒ CHANGED (push full — the
/// safe default). The device re-derives each copy-forward's target file and
/// re-checks it against the manifest digest on-target, so a copy it cannot satisfy
/// fails safe there rather than installing the wrong bytes.
fn component_unchanged(c: &L1Component, observed: &Tree) -> bool {
    let Some(entity) = observed.entities.get(&c.component) else {
        return false;
    };
    !c.parts.is_empty()
        && c.parts.iter().all(|p| match p.inner {
            Some(inner) => entity.parts.iter().any(|op| op.content == inner),
            None => false,
        })
}

/// Turn decoded L1 components into engine [`FlashJob`]s, diffing each against the
/// vehicle's `observed` state to decide **copy-forward vs full push**:
///
/// - **Unchanged** ([`component_unchanged`]) → a manifest-only job (empty
///   `payloads`, no blob fetched): the device copy-forwards every part from its own
///   active bank, digest-verified against the L2.
/// - **Changed / unknown** → today's behavior: fetch every part's ciphertext from
///   the blob store and push it alongside the manifest.
///
/// The decision is component-level, all-or-nothing: the L2's part order is
/// tower-signed and the device pairs pushed payloads positionally, so we cannot
/// push an arbitrary subset of a component's parts (intra-component part-diff is a
/// follow-up). `only` is a component allowlist (`None` = the whole L1) — the
/// caller restricts the campaign to a drifted subset, e.g. a single singleshot in
/// its own transaction, or the drifted-and-advertised set for a convergence pass.
/// For a full push, payload order mirrors the manifest's
/// component order and each payload keeps the `#<part>` uri the push wire uses.
/// Every decision is logged so a copy-forward is never a silent skip.
async fn l1_jobs(
    blobs: &impl BlobSource,
    components: Vec<L1Component>,
    observed: &Tree,
    only: Option<&[&str]>,
) -> Result<Vec<FlashJob>, Error> {
    let mut jobs = Vec::new();
    for c in components {
        if only.is_some_and(|allow| !allow.contains(&c.component.as_str())) {
            continue;
        }
        ensure_readable(observed, &c.component)?;
        // CAPABILITY GATE: skip a component the device doesn't currently ADVERTISE
        // (`observed` = the device's live component list over SOVD). This is what
        // makes phased provisioning automatic: an unprovisioned device runs only
        // the Tier-1 MM (advertises host+hsm+rt, NOT vm1/vm2), so the channel's
        // desired VMs are DEFERRED — flashed on a later campaign pass, after the
        // host bank is flashed + the device reboots into the full MM that DOES
        // advertise them. Without this the campaign would try to flash VMs the
        // device can't run and fail mid-campaign. `observed.entities` is keyed by
        // the bare component id — the same id space as `c.component` (see the
        // component-naming contract). Logged, never a silent drop.
        if !observed.entities.contains_key(&c.component) {
            tracing::info!(
                component = %c.component,
                "capability-defer: device does not advertise this component yet — \
                 skipping (a later campaign pass picks it up once advertised)"
            );
            continue;
        }
        let payloads = if component_unchanged(&c, observed) {
            tracing::info!(
                component = %c.component,
                parts = c.parts.len(),
                "copy-forward: vehicle already carries this component — pushing manifest only (no payloads)"
            );
            Vec::new()
        } else {
            tracing::info!(
                component = %c.component,
                parts = c.parts.len(),
                "push-full: component changed or unknown on the vehicle — shipping all payloads"
            );
            let mut payloads = Vec::with_capacity(c.parts.len());
            for p in &c.parts {
                payloads.push(Payload {
                    uri: format!("#{}", p.part),
                    source: PayloadSource::Bytes(blobs.fetch_ciphertext(&p.outer).await?),
                });
            }
            payloads
        };
        jobs.push(FlashJob {
            component_id: c.component,
            gateway_id: None,
            envelope: c.envelope,
            payloads,
        });
    }
    Ok(jobs)
}

/// The L1 selector: the L1 endpoint resolves a `(channel, device, architecture)`
/// target, so both the device and architecture must be explicit (unlike the
/// single-target channel tree the read-only preview resolves).
fn l1_selector(target: &ChannelTarget) -> Result<(&str, &str), Error> {
    match (target.device.as_deref(), target.architecture.as_deref()) {
        (Some(device), Some(architecture)) => Ok((device, architecture)),
        _ => Err(Error::L1NeedsSelector {
            channel: target.channel.clone(),
        }),
    }
}

/// How long a component the push needs may stay unreadable before it fails.
const UNREADABLE_WAIT: Duration = Duration::from_secs(120);

/// `observed`, or while it has one of `needed` marked unreadable, what `read` gives
/// 2 s later, for up to `wait`; then [`Error::ComponentUnreadable`].
async fn wait_readable<F>(
    mut observed: Tree,
    needed: &[&str],
    read: impl Fn() -> F,
    wait: Duration,
) -> Result<Tree, Error>
where
    F: std::future::Future<Output = Result<Tree, Error>>,
{
    let deadline = tokio::time::Instant::now() + wait;
    let mut waiting = false;
    loop {
        let unreadable = needed
            .iter()
            .find_map(|component| ensure_readable(&observed, component).err());
        let Some(error) = unreadable else {
            return Ok(observed);
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(error);
        }
        if !waiting {
            waiting = true;
            tracing::warn!(limit_secs = wait.as_secs(), %error, "waiting for the component to answer");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        observed = read().await?;
    }
}

/// The shared plan source for the push: read the rig (waiting up to
/// [`UNREADABLE_WAIT`] for a component of the push it cannot answer for: the push
/// could not reach it either), ask Tower 2 for the signed
/// L1 for this device (relaying the Tower-1 `device_pubkey` and the vehicle's
/// current state), and fan it out into engine [`FlashJob`]s + the sw-authority
/// trust anchor. Also returns the observed tree — the campaign partitions its jobs
/// by the device's per-component update-mode, read here.
#[allow(clippy::too_many_arguments)] // rig + two tower URLs, selector, flag — all distinct
async fn l1_flash_plan(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    only: Option<&[&str]>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(Vec<FlashJob>, Vec<u8>, Tree), Error> {
    let read = || read_rig_state(rig_url, dialect, insecure, ca_cert_pem);
    let hub = SoftwareClient::new(hub_url);
    let mut observed = read().await?;
    if observed.entities.values().any(|e| e.unreadable.is_some()) {
        let desired = desired_tree(&hub, target).await?;
        let needed: Vec<&str> = desired
            .entities
            .keys()
            .map(String::as_str)
            .filter(|id| only.is_none_or(|allow| allow.contains(id)))
            .collect();
        observed = wait_readable(observed, &needed, read, UNREADABLE_WAIT).await?;
    }
    // The vehicle's self-report flows up as the source of truth (the tower records
    // it; reconciliation stays on the vehicle).
    let current_state =
        serde_json::to_value(&observed).map_err(|e| Error::StateEncode(e.to_string()))?;
    // The relayed Tower-1 identity — the orchestrator hands identity, never a secret.
    let pubkey = device_pubkey(ca_url, device_id).await?;
    let (device, architecture) = l1_selector(target)?;
    // The signed L1 IS the plan: Tower 2 does the diff + per-device assembly and
    // signs the result; the orchestrator relays it, never rebuilds it.
    let l1 = match target.vehicle_release_id {
        Some(id) => {
            hub.vehicle_release_l1(
                id,
                target.tree_hash.as_deref(),
                device,
                architecture,
                &pubkey,
                device_id,
                Some(&current_state),
                1,
            )
            .await?
        }
        None => {
            hub.channel_target_l1(
                &target.channel,
                device,
                architecture,
                &pubkey,
                device_id,
                Some(&current_state),
                1,
            )
            .await?
        }
    };
    // An empty body (Tower 2 returns 204 No Content) means every component was
    // skipped — the vehicle is already at target. A clean no-op: return no jobs so
    // campaign_execute / flash_execute short-circuit (both gate on jobs.is_empty()).
    // `fanout_l1` would otherwise fail to decode the empty body.
    if l1.is_empty() {
        return Ok((Vec::new(), Vec::new(), observed));
    }
    // Diff each fanned-out component against the vehicle's self-report: unchanged
    // components push manifest-only (device copy-forwards), the rest push full.
    let jobs = l1_jobs(&hub, fanout_l1(&l1)?, &observed, only).await?;
    let trust_anchor = hub.signer_pubkey().await?;
    Ok((jobs, trust_anchor, observed))
}

/// Build the engine [`FlashPlan`] to bring the rig to `target`'s desired state,
/// plus the SUIT trust anchor the engine validates manifests against. Sourced
/// from Tower 2's signed **L1 campaign** for this device ([`l1_flash_plan`]): one
/// signed L2 envelope per component (CEK re-wrapped to the device), whose firmware
/// ciphertext is fetched from Tower 2's blob store and pushed alongside it.
/// Payloads are buffered (`PayloadSource::Bytes`) — fine for the offboard
/// orchestrator; the onboard adapter streams instead.
#[allow(clippy::too_many_arguments)] // rig + two tower URLs, selector, flag — all distinct
pub async fn build_flash_plan(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    only: Option<&[&str]>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(FlashPlan, Vec<u8>), Error> {
    let (jobs, trust_anchor, _observed) = l1_flash_plan(
        rig_url,
        hub_url,
        ca_url,
        target,
        device_id,
        only,
        dialect,
        insecure,
        ca_cert_pem,
    )
    .await?;
    Ok((FlashPlan { jobs }, trust_anchor))
}

/// Drive the rig to `target`'s desired state over SOVD via the shared flash
/// engine: build the plan, stage every shipping component, then reset. The engine
/// reads each component's `reset_kind` off the wire and coalesces a
/// `RequiresEcuReset` (RT / host-OS) into a single node reboot — so the new
/// firmware actually boots, in a reversible trial. The verdict — `commit` or
/// `rollback` — is a separate step taken once the rig is confirmed healthy.
/// **Destructive: mutates the rig.**
#[allow(clippy::too_many_arguments)] // rig + two tower URLs, selectors, flags — all distinct
pub async fn flash_execute(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    only: Option<&[&str]>,
    reboot_to_activate: bool,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<FlashResult, Error> {
    let (plan, trust_anchor) = build_flash_plan(
        rig_url,
        hub_url,
        ca_url,
        target,
        device_id,
        only,
        dialect,
        insecure,
        ca_cert_pem,
    )
    .await?;
    // Nothing to flash — the vehicle is already at target (Tower 2 skipped every
    // component). A clean no-op: don't spin up the engine or reset the rig.
    if plan.jobs.is_empty() {
        return Ok(FlashResult {
            channel: target.channel.clone(),
            device: device_id.to_string(),
            components: Vec::new(),
            base_url: rig_url.to_string(),
        });
    }
    // `reboot_to_activate` (the workshop campaign) activates the whole step via one
    // node reboot — both banks boot their new images together, no racy per-VM
    // relaunch. The onboard/field path leaves it false (no orchestrator reboot;
    // activation waits for the next power cycle).
    let engine = FlashEngine::new(
        rig_url,
        Arc::new(token),
        trust_anchor,
        EngineTimeouts::default(),
        insecure,
        ca_cert_pem.map(|c| c.to_vec()),
    )
    .with_dialect(dialect)
    .with_force_ecu_reset(reboot_to_activate)
    .with_base_resolver(Arc::new(ProbingBaseResolver::new(
        rig_url,
        dialect,
        insecure,
        ca_cert_pem,
    )));
    // No-mix guard, scoped to this (possibly `only`-filtered) plan: reject a
    // mix of rollbackable + irreversible components, reading each job's
    // x-ota-update-mode off the device. The `only` allowlist is how a singleshot
    // component (e.g. rt) flashes in its own transaction.
    engine.guard(&plan).await?;
    let mut ecus = engine.stage_all(&plan).await?;
    engine.reset_all(&mut ecus).await?;
    Ok(FlashResult {
        channel: target.channel.clone(),
        device: device_id.to_string(),
        components: ecus.iter().map(component_result).collect(),
        base_url: engine.server_url(),
    })
}

/// Run the rig campaign over the shared engine: fan out Tower 2's signed L1 for
/// the device, group its per-component jobs into ordered steps by update mode
/// (each singleshot alone, the banked group together), and drive
/// [`FlashEngine::run_campaign`] — per step
/// `guard → stage → reset → health (CameUp) → commit | rollback + abort`, on one
/// committed baseline. An unhealthy step rolls back its trial and aborts the chain.
/// `no_commit` leaves healthy banked steps in trial for a manual verdict. Returns
/// each component's final state; an empty result means the L1 carried no
/// components. **Destructive: mutates the rig.**
#[allow(clippy::too_many_arguments)] // rig + two tower URLs, selector, flag, token — all distinct
pub async fn campaign_execute(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    no_commit: bool,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    // Restrict the campaign to a set of components (BARE ids, e.g. ["host"]) —
    // the phased-convergence primitive: the autoloader passes the
    // drifted-and-advertised subset for each pass (a singleshot alone, or the
    // banked group), so a component the drift says is in-sync (e.g. rt after its
    // one write) is never re-flashed, and an irreversible singleshot never rides
    // in the same invocation as a banked flash. `None` = flash the whole L1.
    // See tasks/two-tier-mm-recovery.md.
    only: Option<&[&str]>,
) -> Result<Vec<ComponentFlashResult>, Error> {
    campaign_execute_with_resolver(
        rig_url,
        hub_url,
        ca_url,
        target,
        device_id,
        no_commit,
        token,
        dialect,
        insecure,
        ca_cert_pem,
        only,
        Arc::new(ProbingBaseResolver::new(
            rig_url,
            dialect,
            insecure,
            ca_cert_pem,
        )),
    )
    .await
}

/// [`campaign_execute`], following the device across a node restart with
/// `base_resolver` instead of the default [`ProbingBaseResolver`] over `rig_url`.
#[allow(clippy::too_many_arguments)] // campaign_execute's arguments + the resolver
pub async fn campaign_execute_with_resolver(
    rig_url: &str,
    hub_url: &str,
    ca_url: &str,
    target: &ChannelTarget,
    device_id: &str,
    no_commit: bool,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    only: Option<&[&str]>,
    base_resolver: Arc<dyn BaseResolver>,
) -> Result<Vec<ComponentFlashResult>, Error> {
    // Never start on an open update — a restart owed or a trial awaiting its
    // verdict: a new campaign would compound it. Settling it is the caller's.
    let state = node_update_state(rig_url, dialect, insecure, ca_cert_pem).await?;
    if state.is_unresolved() {
        return Err(Error::UpdateOpen {
            phase: state.phase,
            components: state.components,
            reboot_reason: state.reboot_reason,
        });
    }
    // The signed L1 IS the plan: fan it out into per-component jobs once. The
    // observed tree carries each component's update mode — the same source the
    // engine's no-mix guard reads off the device — used to group the jobs.
    let (jobs, trust_anchor, observed) = l1_flash_plan(
        rig_url,
        hub_url,
        ca_url,
        target,
        device_id,
        only,
        dialect,
        insecure,
        ca_cert_pem,
    )
    .await?;
    if jobs.is_empty() {
        // A `--only` that matched no L1 component is a caller mistake (bare id
        // typo, or the component isn't in this channel/device's plan) — the
        // exact-match filter silently drops everything, so surface it rather
        // than "succeed" having flashed nothing. Without `only`, empty jobs
        // legitimately means "already converged".
        if let Some(allow) = only {
            return Err(Error::OnlyMatchedNothing {
                only: allow.join(", "),
            });
        }
        return Ok(Vec::new());
    }

    // Partition by update mode: singleshot (irreversible, write-through) vs banked
    // (reversible trial). A component the device doesn't classify defaults to
    // banked — the reversible, safe assumption.
    let is_singleshot = |component: &str| {
        observed
            .entities
            .get(component)
            .and_then(|e| e.update_mode.as_ref())
            .map(|m| m.supports_rollback)
            == Some(false)
    };
    let (singleshot, banked): (Vec<FlashJob>, Vec<FlashJob>) = jobs
        .into_iter()
        .partition(|job| is_singleshot(&job.component_id));

    // Ordered steps: each singleshot alone (its own transaction), first — its node
    // reboot must not interrupt a banked trial; then the banked group in ONE step
    // (`force_ecu_reset`: a single coalesced node reboot activates them together).
    let mut steps: Vec<CampaignStep> = singleshot
        .into_iter()
        .map(|job| CampaignStep {
            jobs: vec![job],
            force_ecu_reset: false,
        })
        .collect();
    if !banked.is_empty() {
        steps.push(CampaignStep {
            jobs: banked,
            force_ecu_reset: true,
        });
    }

    // Surface the step plan through tracing, not just the CLI's banner: embedders
    // (the autoloader GUI streams these events) must let the operator SEE the
    // no-mix discipline — irreversible singleshots as their own steps ahead of
    // the banked trial — without reading engine internals.
    let singleshot_count =
        steps.len() - usize::from(steps.last().is_some_and(|s| s.force_ecu_reset));
    tracing::info!(
        steps = steps.len(),
        singleshot = singleshot_count,
        "campaign plan: singleshot (irreversible, write-through) steps first, then the banked group as one trial step"
    );
    for (n, step) in steps.iter().enumerate() {
        let components: Vec<&str> = step.jobs.iter().map(|j| j.component_id.as_str()).collect();
        let mode = if step.force_ecu_reset {
            "banked, trial (flash → reboot → trial → commit)"
        } else {
            "singleshot, irreversible (write-through; NO rollback)"
        };
        tracing::info!(step = n + 1, ?components, mode, "campaign step");
    }

    // One engine + the rig's (boot-aware) minting token; `run_campaign` varies
    // `force_ecu_reset` per step internally, and the token re-mints across the
    // reboots. `CameUp` is the shared default health gate — the rig's former
    // `step_came_up`, now in the engine.
    let engine = FlashEngine::new(
        rig_url,
        Arc::new(token),
        trust_anchor,
        EngineTimeouts::default(),
        insecure,
        ca_cert_pem.map(|c| c.to_vec()),
    )
    .with_dialect(dialect)
    .with_base_resolver(base_resolver);
    let report = engine.run_campaign(steps, &CameUp, no_commit).await?;
    Ok(report.ecus.iter().map(component_result).collect())
}

/// Install a pre-built, factory-signed HSM keystore SUIT on the rig's `hsm`
/// component (the device's trust anchors — minted by Tower 1 from the device
/// CSR). The SUIT is NOT a Tower-2 envelope: it carries an integrated
/// `#hsm-keys` payload, so the job has no detached payloads. `trust_anchor` is
/// the firmware signer pubkey (Tower 2's): the keystore is factory-signed, so it
/// fails validation against that anchor and the engine treats it as opaque,
/// uploading the manifest only — the device re-validates against the well-known
/// factory key (mirrors `sumo-campaign flash hsm --trust-anchor`). The anchor
/// must be a valid COSE_Key (an empty one panics the validator). `hsm` is
/// singleshot, so staging commits it (no trial); then the engine's `reset_all`
/// applies the component's declared `reset_kind`: `requires_ecu_reset` issues
/// the node restart that activates the keystore (e.g. the device switching to
/// https) and waits for the reboot witness, following the device to its new base
/// via a [`ProbingBaseResolver`] over `rig_url` — reported as
/// [`FlashResult::base_url`]; `local` restarts `hsm` alone; none declared → no
/// restart; `x-ota-update-mode` unreadable → the node restart (the engine fails
/// closed on a committed singleshot). Flash this ALONE — never mixed with banked
/// components.
/// **Destructive: mutates the rig.**
pub async fn flash_keystore(
    rig_url: &str,
    hsm_suit: Vec<u8>,
    trust_anchor: Vec<u8>,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<FlashResult, Error> {
    flash_keystore_with_resolver(
        rig_url,
        hsm_suit,
        trust_anchor,
        token,
        dialect,
        insecure,
        ca_cert_pem,
        Arc::new(ProbingBaseResolver::new(
            rig_url,
            dialect,
            insecure,
            ca_cert_pem,
        )),
    )
    .await
}

/// [`flash_keystore`], following the device across the node restart with
/// `base_resolver` instead of the default [`ProbingBaseResolver`] over `rig_url`.
#[allow(clippy::too_many_arguments)] // flash_keystore's arguments + the resolver
pub async fn flash_keystore_with_resolver(
    rig_url: &str,
    hsm_suit: Vec<u8>,
    trust_anchor: Vec<u8>,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    base_resolver: Arc<dyn BaseResolver>,
) -> Result<FlashResult, Error> {
    let token: Arc<dyn TokenSource> = Arc::new(token);
    flash_keystore_with_tokens(
        rig_url,
        hsm_suit,
        trust_anchor,
        token.clone(),
        token,
        dialect,
        insecure,
        ca_cert_pem,
        base_resolver,
    )
    .await
}

/// [`flash_keystore_with_resolver`], issuing the activation restart with
/// `activation_token` instead of `install_token`. An unprovisioned device takes
/// the install unauthenticated, but once the keystore is installed it has a
/// trust anchor and demands a bearer — so the `reset_all` after it needs a token
/// that anchor verifies (e.g. a [`RigToken::minting`] one, which reads the
/// device only when first asked, i.e. after the install).
///
/// No token is sent or minted while the device base is plain HTTP: the
/// restart goes out tokenless there. On the legacy tree `activation_token` is
/// used over plain HTTP only when the device refuses that restart with 401/403
/// (a device that still demands a bearer before it serves https); on `/v1` that
/// refusal is the error, and no token is ever sent over plain HTTP.
#[allow(clippy::too_many_arguments)]
pub async fn flash_keystore_activated(
    rig_url: &str,
    hsm_suit: Vec<u8>,
    trust_anchor: Vec<u8>,
    install_token: RigToken,
    activation_token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    base_resolver: Arc<dyn BaseResolver>,
) -> Result<FlashResult, Error> {
    flash_keystore_with_tokens(
        rig_url,
        hsm_suit,
        trust_anchor,
        Arc::new(install_token),
        Arc::new(activation_token),
        dialect,
        insecure,
        ca_cert_pem,
        base_resolver,
    )
    .await
}

/// Stage the keystore with an engine on `install_token`, then `reset_all` the
/// staged `ecus` with a second engine on `activation_token` — same base, resolver
/// and TLS settings. `reset_all` needs nothing from the staging engine but `ecus`.
/// On a plain `http://` base the activation engine runs on [`NoAuth`] instead,
/// so no token is sent or minted. When the device refuses that tokenless
/// restart with 401/403, the legacy tree reruns the activation on
/// `activation_token` over plain HTTP, for devices that still demand one; on
/// `/v1` the refusal is `Error::TokenlessRestartRefused` and no token is
/// minted or sent.
#[allow(clippy::too_many_arguments)]
async fn flash_keystore_with_tokens(
    rig_url: &str,
    hsm_suit: Vec<u8>,
    trust_anchor: Vec<u8>,
    install_token: Arc<dyn TokenSource>,
    activation_token: Arc<dyn TokenSource>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    base_resolver: Arc<dyn BaseResolver>,
) -> Result<FlashResult, Error> {
    let plan = FlashPlan {
        jobs: vec![FlashJob {
            component_id: "hsm".to_string(),
            gateway_id: None,
            envelope: hsm_suit,
            payloads: Vec::new(),
        }],
    };
    let installer = FlashEngine::new(
        rig_url,
        install_token,
        trust_anchor.clone(),
        EngineTimeouts::default(),
        insecure,
        ca_cert_pem.map(|c| c.to_vec()),
    )
    .with_dialect(dialect)
    .with_base_resolver(base_resolver.clone());
    let mut ecus = installer.stage_all(&plan).await?;
    let base = installer.server_url();
    let activator = |token: Arc<dyn TokenSource>| {
        FlashEngine::new(
            &base,
            token,
            trust_anchor.clone(),
            EngineTimeouts::default(),
            insecure,
            ca_cert_pem.map(|c| c.to_vec()),
        )
        .with_dialect(dialect)
        .with_base_resolver(base_resolver.clone())
    };
    if base.starts_with("http://") {
        // A bearer over plain HTTP is readable on the wire, so the restart goes
        // out without one; the activation token is neither minted nor sent.
        let tokenless = activator(Arc::new(NoAuth));
        let mut tokenless_ecus = ecus.clone();
        match tokenless.reset_all(&mut tokenless_ecus).await {
            Ok(()) => {
                return Ok(FlashResult {
                    channel: "(keystore)".to_string(),
                    device: String::new(),
                    components: tokenless_ecus.iter().map(component_result).collect(),
                    base_url: tokenless.server_url(),
                })
            }
            Err(e) if is_restart_refused_for_authorization(&e) => match dialect {
                #[cfg(feature = "dialect-legacy")]
                Dialect::Legacy => tracing::warn!(
                    base = %base,
                    error = %e,
                    "device refused a tokenless restart on plain HTTP (older device) — \
                     sending the activation token over plain HTTP"
                ),
                #[cfg(feature = "dialect-v1")]
                Dialect::V1 => return Err(Error::TokenlessRestartRefused(e)),
            },
            Err(e) => return Err(e.into()),
        }
    }
    let activator = activator(activation_token);
    activator.reset_all(&mut ecus).await?;
    Ok(FlashResult {
        channel: "(keystore)".to_string(),
        device: String::new(),
        components: ecus.iter().map(component_result).collect(),
        base_url: activator.server_url(),
    })
}

/// Whether `reset_all` failed because the device answered a restart with 401 or
/// 403. The engine reports both restart paths as `FlashFailed` with the client
/// error text behind a prefix: the node restart as `ECU restart: ` followed by
/// `Server error 401: …` (401) or `Security access denied: …` (403); the
/// per-component restart as `reset: ` followed by `Server error (401): …` or
/// `Server error (403): …`.
fn is_restart_refused_for_authorization(err: &EngineError) -> bool {
    match err {
        EngineError::FlashFailed { message, .. } => [
            "ECU restart: Server error 401:",
            "ECU restart: Security access denied:",
            "reset: Server error (401):",
            "reset: Server error (403):",
        ]
        .iter()
        .any(|refusal| message.starts_with(refusal)),
        _ => false,
    }
}

// --- verdict (reset / commit / rollback) -----------------------------------

/// Reset a staged component so it boots the trial bank — via the engine, which
/// reads the component's `reset_kind` and either restarts it locally or reboots
/// the parent ECU/node (`RequiresEcuReset`), then polls it to `Activated`.
/// Normally `flash_execute` already does this; exposed as a manual escape hatch.
pub async fn flash_reset(
    rig_url: &str,
    component: &str,
    update_id: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, Error> {
    let engine = verdict_engine(rig_url, token, false, dialect, insecure, ca_cert_pem);
    let mut ecus = [ecu_status(component, update_id, EcuState::Staged)];
    engine.reset_all(&mut ecus).await?;
    Ok(format!("{:?}", ecus[0].state))
}

/// Commit a staged update once its trial boot is healthy: re-attach and commit.
/// On `/v1` the verdict is the node's (`x-update-commit`): it settles the node's
/// whole open trial, not only `component`'s update.
pub async fn flash_commit(
    rig_url: &str,
    component: &str,
    update_id: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, Error> {
    let engine = verdict_engine(rig_url, token, false, dialect, insecure, ca_cert_pem);
    let mut ecus = [ecu_status(component, update_id, EcuState::Activated)];
    engine.commit_all(&mut ecus).await?;
    Ok(format!("{:?}", ecus[0].state))
}

/// Roll a staged update back: re-attach and revert to the prior bank.
/// On `/v1` the verdict is the node's (`x-update-rollback`): it settles the
/// node's whole open trial, not only `component`'s update.
pub async fn flash_rollback(
    rig_url: &str,
    component: &str,
    update_id: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, Error> {
    let engine = verdict_engine(rig_url, token, false, dialect, insecure, ca_cert_pem);
    let mut ecus = [ecu_status(component, update_id, EcuState::Activated)];
    engine.rollback_all(&mut ecus).await?;
    Ok(format!("{:?}", ecus[0].state))
}

/// Commit a whole step's banked components in ONE verdict: the trial is a
/// step-level transaction, so the engine's `commit_all` runs once over the set
/// rather than once per component. `updates` is `(component, update_id)` pairs;
/// returns each `(component, final state)`.
pub async fn flash_commit_all(
    rig_url: &str,
    updates: &[(String, String)],
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Vec<(String, String)>, Error> {
    let engine = verdict_engine(rig_url, token, true, dialect, insecure, ca_cert_pem);
    let mut ecus: Vec<EcuStatus> = updates
        .iter()
        .map(|(c, id)| ecu_status(c, id, EcuState::Activated))
        .collect();
    engine.commit_all(&mut ecus).await?;
    Ok(ecus
        .iter()
        .map(|e| (e.component_id.clone(), format!("{:?}", e.state)))
        .collect())
}

/// Roll a whole step's banked components back in ONE verdict — see [`flash_commit_all`].
pub async fn flash_rollback_all(
    rig_url: &str,
    updates: &[(String, String)],
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Vec<(String, String)>, Error> {
    let engine = verdict_engine(rig_url, token, true, dialect, insecure, ca_cert_pem);
    let mut ecus: Vec<EcuStatus> = updates
        .iter()
        .map(|(c, id)| ecu_status(c, id, EcuState::Activated))
        .collect();
    engine.rollback_all(&mut ecus).await?;
    Ok(ecus
        .iter()
        .map(|e| (e.component_id.clone(), format!("{:?}", e.state)))
        .collect())
}

/// Commit the whole node's in-trial set in ONE verdict, without enumerating
/// components — the device resolves the in-trial set from NV. This is the
/// manual `commit-trials` verb (and what `commit.sh` runs after a node-reboot
/// update): the update *session* is the commit unit, never a single component.
pub async fn flash_commit_trials(
    rig_url: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), Error> {
    verdict_engine(rig_url, token, true, dialect, insecure, ca_cert_pem)
        .commit_node_trials()
        .await?;
    Ok(())
}

/// Roll the whole node's in-trial set back in ONE verdict — see [`flash_commit_trials`].
pub async fn flash_rollback_trials(
    rig_url: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), Error> {
    flash_rollback_trials_with(rig_url, token, true, dialect, insecure, ca_cert_pem).await?;
    Ok(())
}

/// What a node rollback left behind.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RollbackOutcome {
    /// The node still owes the restart the rollback asked for (`restart` was
    /// false): the rolled-back members keep running until it boots again.
    pub restart_owed: bool,
    /// The node booted again during the call (its boot id changed): the engine
    /// gave the restart the rollback owed.
    pub restarted: bool,
}

/// [`flash_rollback_trials`], choosing who gives the restart a `/v1` rollback
/// owes: `restart` = the engine, right away (as [`flash_rollback_trials`]
/// does); `false` = the caller, and the outcome says whether one is owed.
pub async fn flash_rollback_trials_with(
    rig_url: &str,
    token: RigToken,
    restart: bool,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<RollbackOutcome, Error> {
    let engine = verdict_engine(rig_url, token, true, dialect, insecure, ca_cert_pem)
        .with_rollback_restart(restart);
    if !restart {
        engine.rollback_node_trials().await?;
        return Ok(RollbackOutcome {
            restart_owed: engine.rollback_restart_owed().await?,
            restarted: false,
        });
    }
    // The node's boot id before and after tells whether the engine restarted it.
    let paths = tokio::sync::OnceCell::new();
    let before = read_rig_boot_id(&paths, dialect, rig_url, insecure, ca_cert_pem)
        .await
        .ok()
        .map(|(_, b)| b);
    engine.rollback_node_trials().await?;
    let after = read_rig_boot_id(&paths, dialect, &engine.server_url(), insecure, ca_cert_pem)
        .await
        .ok()
        .map(|(_, b)| b);
    Ok(RollbackOutcome {
        restart_owed: false,
        restarted: matches!((before, after), (Some(b), Some(a)) if a != b),
    })
}

// --- the unit's own facts, node restart, wait ------------------------------

/// What the unit states about itself on `/v1`, verbatim — never interpreted.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UnitIdentity {
    /// The node document's `x-identification`: the unit's roster id.
    pub identification: Option<String>,
    /// The node's `x-ota-update-target` data item.
    pub update_target: Option<UpdateTarget>,
}

/// The `(device, architecture)` a unit updates to, as it states them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTarget {
    pub device: String,
    pub architecture: String,
}

/// Read what the unit states about itself ([`UnitIdentity`]): the node
/// document's `x-identification` and the node's `x-ota-update-target` data item.
/// An absent member or a 404 is `None`; a `/v1` server without a node has no
/// node document, so no identification. `/v1` only: on the legacy tree both are
/// `None`, without a request.
#[cfg_attr(not(feature = "dialect-v1"), allow(unused_variables))]
pub async fn unit_identity(
    rig_url: &str,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<UnitIdentity, Error> {
    match dialect {
        #[cfg(feature = "dialect-legacy")]
        Dialect::Legacy => Ok(UnitIdentity::default()),
        #[cfg(feature = "dialect-v1")]
        Dialect::V1 => v1_unit_identity(rig_url, insecure, ca_cert_pem).await,
    }
}

#[cfg(feature = "dialect-v1")]
async fn v1_unit_identity(
    rig_url: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<UnitIdentity, Error> {
    let node = discover_node(rig_url, insecure, ca_cert_pem)
        .await
        .map_err(Error::Discovery)?;
    let paths = Paths::v1(node.clone());
    let client =
        device_http_client(insecure, ca_cert_pem).map_err(|e| Error::UnitRead(e.to_string()))?;
    let base = rig_url.trim_end_matches('/');
    let identification = match node {
        Some(_) => {
            read_unit::<serde_json::Value>(&client, &format!("{base}{}", paths.node_level("")))
                .await?
                .and_then(|doc| {
                    doc.get("x-identification")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
        }
        None => None,
    };
    let update_target = read_unit::<ReadValue<UpdateTarget>>(
        &client,
        &format!("{base}{}", paths.node_level("/data/x-ota-update-target")),
    )
    .await?
    .map(|v| v.data);
    Ok(UnitIdentity {
        identification,
        update_target,
    })
}

/// GET `url` as JSON; `None` on 404, any other non-2xx is the error.
#[cfg(feature = "dialect-v1")]
async fn read_unit<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> Result<Option<T>, Error> {
    let read = |e: reqwest::Error| Error::UnitRead(format!("{url}: {e}"));
    let resp = client.get(url).send().await.map_err(read)?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    resp.error_for_status()
        .map_err(read)?
        .json()
        .await
        .map(Some)
        .map_err(read)
}

/// The node's boot id before and after [`unit_restart`].
#[derive(Debug, Clone, Serialize)]
pub struct RestartOutcome {
    pub boot_id_before: String,
    pub boot_id_after: String,
}

/// Restart the node and wait until it answers on a new boot: find the base the
/// unit answers on ([`ProbingBaseResolver`]; `rig_url` when none answers), read
/// the node boot id there (`/status/x-boot-id`), send the node restart
/// (`PUT {node}/status/restart`, `hard`) there, then poll — following the
/// device's scheme — until the boot id differs, within the engine's node-reset
/// budget. No token is minted or sent over plain HTTP: on an `http://` base the
/// restart goes out tokenless, and a 401/403 to it is the refusal; over https
/// `token` is the bearer. A connection lost after sending counts as sent (the
/// node went down mid-answer). A refusal the unit answers is
/// [`Error::RestartRefused`] with the unit's own message. Never forced, never
/// retried.
pub async fn unit_restart(
    rig_url: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<RestartOutcome, Error> {
    let resolver = ProbingBaseResolver::new(rig_url, dialect, insecure, ca_cert_pem);
    let base = resolver
        .resolve()
        .await
        .unwrap_or_else(|| rig_url.to_string());
    let paths = tokio::sync::OnceCell::new();
    let (paths, before) = read_rig_boot_id(&paths, dialect, &base, insecure, ca_cert_pem)
        .await
        .map_err(EngineError::from)?;
    // A bearer over plain HTTP is readable on the wire: none is minted or sent.
    let bearer = if base.starts_with("http://") {
        String::new()
    } else {
        token.token("").await?
    };
    let client = if bearer.is_empty() {
        SovdClient::new_verifying(&base, insecure, ca_cert_pem)?
    } else {
        SovdClient::with_bearer_token_verifying(&base, &bearer, insecure, ca_cert_pem)?
    }
    .with_paths(paths.clone());
    match client.system_restart(None, "hard").await {
        Ok(()) => {}
        Err(e) if is_connect_level(&e) => {
            tracing::info!(error = %e, "restart request did not return — the node went down mid-answer");
        }
        Err(e) => return Err(restart_refused(e)),
    }
    let (_, after) = await_new_boot(&resolver, &paths, &before, insecure, ca_cert_pem).await?;
    Ok(RestartOutcome {
        boot_id_before: before,
        boot_id_after: after,
    })
}

/// Poll — following the device's scheme with `resolver` — until the node boot
/// id (`/status/x-boot-id` at `paths`) differs from `before`, within the
/// engine's node-reset budget. Returns the base that answered and the new boot id.
async fn await_new_boot(
    resolver: &dyn BaseResolver,
    paths: &Paths,
    before: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(String, String), Error> {
    let after = Duration::from_secs(EngineTimeouts::default().ecu_reset_activation_secs);
    let deadline = tokio::time::Instant::now() + after;
    loop {
        if let Some(base) = resolver.resolve().await {
            let read = fetch_rig_boot_id(&base, paths, insecure, ca_cert_pem);
            if let Ok(Ok(now)) = tokio::time::timeout(Duration::from_secs(5), read).await {
                if now != before {
                    return Ok((base, now));
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::WaitTimedOut {
                after,
                what: format!("the node to answer on a new boot (boot id before: {before})"),
            });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A request that got no answer: sent, but the connection was lost.
fn is_connect_level(e: &SovdClientError) -> bool {
    matches!(
        e,
        SovdClientError::HttpError(_)
            | SovdClientError::ConnectionFailed(_)
            | SovdClientError::IoError(_)
            | SovdClientError::Timeout
    )
}

/// The unit's answer to a restart it did not take, with its message verbatim.
fn restart_refused(e: SovdClientError) -> Error {
    match e {
        SovdClientError::ServerError { status, message } => {
            Error::RestartRefused { status, message }
        }
        SovdClientError::SecurityAccessDenied(message) => Error::RestartRefused {
            status: 403,
            message,
        },
        SovdClientError::ComponentNotFound(message)
        | SovdClientError::ParameterNotFound(message) => Error::RestartRefused {
            status: 404,
            message,
        },
        e => Error::Sovd(e),
    }
}

/// Poll until the unit answers its node update state ([`node_update_state`],
/// following the device's scheme with a [`ProbingBaseResolver`]) and return it.
/// `timeout` `None` = the engine's node-reset budget.
pub async fn unit_wait(
    rig_url: &str,
    timeout: Option<Duration>,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<NodeUpdateState, Error> {
    let after = timeout.unwrap_or(Duration::from_secs(
        EngineTimeouts::default().ecu_reset_activation_secs,
    ));
    let resolver = ProbingBaseResolver::new(rig_url, dialect, insecure, ca_cert_pem);
    let deadline = tokio::time::Instant::now() + after;
    let mut last = "no answer".to_string();
    loop {
        if let Some(base) = resolver.resolve().await {
            match node_update_state(&base, dialect, insecure, ca_cert_pem).await {
                Ok(state) => return Ok(state),
                Err(e) => last = e.to_string(),
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(Error::WaitTimedOut {
                after,
                what: format!("the unit's update state (last: {last})"),
            });
        }
        tokio::time::sleep((deadline - now).min(Duration::from_secs(1))).await;
    }
}

// --- provisioning ------------------------------------------------------------

/// What [`unit_provision`] did: the unit it provisioned, as it states its
/// identification, and the node boot id before and after the activating restart.
#[derive(Debug, Clone, Serialize)]
pub struct ProvisionOutcome {
    pub identification: String,
    pub boot_id_before: String,
    pub boot_id_after: String,
}

/// Provision a factory-fresh unit so it accepts software signed by Tower 2:
/// read its identification and whether it states itself provisioned (the hsm
/// member's `keys` data item, `provisioned`), and refuse — before anything is
/// written to the CA or the unit — when it states no identification
/// ([`Error::NoIdentification`]), does not state its provisioning
/// ([`Error::ProvisionedUnstated`]) or is already provisioned
/// ([`Error::AlreadyProvisioned`]). Then: the unit's certificate request for
/// its `device-decrypt` key (`x-csr`), register the identification at Tower 1
/// and enroll that key there, mint the key store (sw-authority = Tower 2's
/// signer), install it ([`flash_keystore_activated`]: the install
/// unauthenticated, the activating node restart tokenless over plain HTTP and
/// with `token` over https), wait for the node's new boot and read the unit
/// again: it must now state itself provisioned
/// ([`Error::NotProvisionedAfterInstall`] otherwise). Tower 1's register and
/// enroll are repeatable, so a run that stopped half-way on a still
/// unprovisioned unit can be run again. `/v1` only: the legacy tree states no
/// identification. **Destructive: provisions the unit.**
#[cfg_attr(not(feature = "dialect-v1"), allow(unused_variables))]
pub async fn unit_provision(
    rig_url: &str,
    ca_url: &str,
    hub_url: &str,
    token: RigToken,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<ProvisionOutcome, Error> {
    match dialect {
        #[cfg(feature = "dialect-legacy")]
        Dialect::Legacy => Err(Error::NoIdentification),
        #[cfg(feature = "dialect-v1")]
        Dialect::V1 => {
            v1_unit_provision(rig_url, ca_url, hub_url, token, insecure, ca_cert_pem).await
        }
    }
}

#[cfg(feature = "dialect-v1")]
async fn v1_unit_provision(
    rig_url: &str,
    ca_url: &str,
    hub_url: &str,
    token: RigToken,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<ProvisionOutcome, Error> {
    let identification = v1_unit_identity(rig_url, insecure, ca_cert_pem)
        .await?
        .identification
        .ok_or(Error::NoIdentification)?;
    let paths = Paths::v1(
        discover_node(rig_url, insecure, ca_cert_pem)
            .await
            .map_err(Error::Discovery)?,
    );
    if unit_provisioned(rig_url, &paths, insecure, ca_cert_pem).await? {
        return Err(Error::AlreadyProvisioned { identification });
    }
    let before = fetch_rig_boot_id(rig_url, &paths, insecure, ca_cert_pem)
        .await
        .map_err(EngineError::from)?;

    let csr = unit_csr(rig_url, &paths, "device-decrypt", insecure, ca_cert_pem).await?;
    let ca = IdentityClient::new(ca_url);
    ca.register_device(&wire::RegisterDevice {
        id: identification.clone(),
        model: None,
        pubkey: None,
    })
    .await?;
    ca.enroll(&identification, "device-decrypt", csr.as_bytes())
        .await?;
    let sw_authority = SoftwareClient::new(hub_url).signer_pubkey().await?;
    let sw_authority_hex: String = sw_authority.iter().map(|b| format!("{b:02x}")).collect();
    let keystore = ca.mint_keystore(&identification, &sw_authority_hex).await?;

    let resolver = Arc::new(ProbingBaseResolver::new(
        rig_url,
        Dialect::V1,
        insecure,
        ca_cert_pem,
    ));
    flash_keystore_activated(
        rig_url,
        keystore,
        sw_authority,
        RigToken::fixed(String::new()),
        token,
        Dialect::V1,
        insecure,
        ca_cert_pem,
        resolver.clone(),
    )
    .await?;
    let (base, after) =
        await_new_boot(resolver.as_ref(), &paths, &before, insecure, ca_cert_pem).await?;
    if !unit_provisioned(&base, &paths, insecure, ca_cert_pem).await? {
        return Err(Error::NotProvisionedAfterInstall { identification });
    }
    Ok(ProvisionOutcome {
        identification,
        boot_id_before: before,
        boot_id_after: after,
    })
}

/// Whether the unit states itself provisioned: `provisioned` in the hsm
/// member's `keys` data item (an ISO 17978-3 `ReadValue`). A unit that serves
/// no such item states nothing: [`Error::ProvisionedUnstated`].
#[cfg(feature = "dialect-v1")]
async fn unit_provisioned(
    base: &str,
    paths: &Paths,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<bool, Error> {
    #[derive(Deserialize)]
    struct Keys {
        provisioned: bool,
    }
    let client =
        device_http_client(insecure, ca_cert_pem).map_err(|e| Error::UnitRead(e.to_string()))?;
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        paths.member_res("hsm", "/data/keys")
    );
    read_unit::<ReadValue<Keys>>(&client, &url)
        .await?
        .map(|v| v.data.provisioned)
        .ok_or(Error::ProvisionedUnstated)
}

/// The unit's certificate request for its `key_id` key: the hsm member's
/// `x-csr` operation, sent tokenless. Returned as PEM — Tower 1 takes PEM as
/// well as DER — carrying the unit's `result.csr_der_base64` unchanged, wrapped
/// at 64 columns.
#[cfg(feature = "dialect-v1")]
async fn unit_csr(
    base: &str,
    paths: &Paths,
    key_id: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<String, Error> {
    #[derive(Deserialize)]
    struct Execution {
        result: Csr,
    }
    #[derive(Deserialize)]
    struct Csr {
        csr_der_base64: String,
    }
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        paths.member_res("hsm", "/operations/x-csr/executions")
    );
    let failed = |e: reqwest::Error| Error::UnitCsr(format!("{url}: {e}"));
    let execution: Execution = device_http_client(insecure, ca_cert_pem)
        .map_err(failed)?
        .post(&url)
        .json(&serde_json::json!({ "key_id": key_id }))
        .send()
        .await
        .map_err(failed)?
        .error_for_status()
        .map_err(failed)?
        .json()
        .await
        .map_err(failed)?;
    let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for line in execution.result.csr_der_base64.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE REQUEST-----\n");
    Ok(pem)
}

// --- adapter helpers -------------------------------------------------------

/// Resolve a device's registered public key from Tower 1.
async fn device_pubkey(ca_url: &str, device_id: &str) -> Result<String, Error> {
    let device = IdentityClient::new(ca_url)
        .get_device(device_id)
        .await?
        .ok_or_else(|| Error::DeviceNotFound {
            id: device_id.to_string(),
        })?;
    device.pubkey.ok_or_else(|| Error::DeviceNoPubkey {
        id: device_id.to_string(),
    })
}

/// An engine for the verdict verbs (reset/commit/rollback). These never classify
/// a manifest, so the trust anchor is unused — an empty one is correct.
/// `force_ecu_reset` selects the node-level verdict (one verdict for the whole
/// step, finalized from NV after a node reboot — the update *session* is the
/// commit unit) over the per-component path (a live local-reset session).
fn verdict_engine(
    rig_url: &str,
    token: RigToken,
    force_ecu_reset: bool,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> FlashEngine {
    FlashEngine::new(
        rig_url,
        Arc::new(token),
        Vec::new(),
        EngineTimeouts::default(),
        insecure,
        ca_cert_pem.map(|c| c.to_vec()),
    )
    .with_dialect(dialect)
    .with_force_ecu_reset(force_ecu_reset)
    .with_base_resolver(Arc::new(ProbingBaseResolver::new(
        rig_url,
        dialect,
        insecure,
        ca_cert_pem,
    )))
}

/// A single-component [`EcuStatus`] reconstructed from CLI args, so the verdict
/// verbs can drive the engine's per-phase methods one component at a time.
fn ecu_status(component: &str, update_id: &str, state: EcuState) -> EcuStatus {
    EcuStatus {
        component_id: component.to_string(),
        gateway_id: None,
        state,
        update_type: UpdateType::Firmware,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: Some(update_id.to_string()),
    }
}

fn component_result(s: &EcuStatus) -> ComponentFlashResult {
    ComponentFlashResult {
        entity: s.component_id.clone(),
        update_id: s.update_id.clone(),
        state: format!("{:?}", s.state),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sovd_client::FlashError;
    use sumo_offboard::cose_key::CoseKey;
    use sumo_offboard::image_builder::{
        ComponentSpec, ImageManifestBuilder, MultiComponentBuilder,
    };
    use sumo_offboard::{keygen, CampaignBuilder};

    /// Build one signed L2 image for `component` — a multi-component SUIT envelope
    /// whose parts carry a content-address `sha256:<outer>` payload uri, exactly
    /// the shape Tower 2's `channel_target_l1` emits (encryption elided: the
    /// fan-out reads component-id + uri, never the CEK).
    fn build_l2(key: &CoseKey, component: &str, parts: &[(&str, ContentHash)]) -> Vec<u8> {
        let mut b = MultiComponentBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1);
        for (part, outer) in parts {
            b = b.add_component(ComponentSpec {
                id: vec![component.to_string(), part.to_string()],
                digest: vec![0u8; 32],
                size: 16,
                uri: outer.to_prefixed(),
                encryption_info: None,
            });
        }
        b.build(key).unwrap()
    }

    /// Build one signed **disable** L2 for `component` — the same producer call
    /// `Signer::build_disable_envelope` makes: a no-payload manifest carrying
    /// `suit-directive-disable`, whose component id is the bare `[component]`.
    fn build_disable_l2(key: &CoseKey, component: &str) -> Vec<u8> {
        ImageManifestBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .component_id(vec![component.to_string()])
            .build_disable(key)
            .unwrap()
    }

    /// `fanout_l1` decodes the integrated L2s of a signed L1 into per-component
    /// slices, preserving each L2's SUIT component order (load-bearing: the device
    /// pairs pushed payloads to manifest components positionally) and parsing each
    /// `sha256:<hex>` uri back to the blob's outer hash.
    #[test]
    fn fanout_l1_decodes_components_and_ordered_parts() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let kernel = ContentHash::of(b"vm1-kernel-ciphertext");
        let rootfs = ContentHash::of(b"vm1-rootfs-ciphertext");
        let app = ContentHash::of(b"rt-app-ciphertext");

        let l2_vm1 = build_l2(&key, "vm1", &[("kernel", kernel), ("rootfs", rootfs)]);
        let l2_rt = build_l2(&key, "rt", &[("app", app)]);
        let l1 = CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image("vm1".to_string(), &l2_vm1)
            .add_integrated_image("rt".to_string(), &l2_rt)
            .build(&key)
            .unwrap();

        let fanned = fanout_l1(&l1).unwrap();
        assert_eq!(fanned.len(), 2);
        let by: std::collections::BTreeMap<&str, &L1Component> =
            fanned.iter().map(|c| (c.component.as_str(), c)).collect();

        // The multi-part L2: the job envelope is the L2 bytes verbatim, and its
        // parts stay in manifest order (kernel = component 0, rootfs = component 1).
        let vm1 = by["vm1"];
        assert_eq!(vm1.envelope, l2_vm1);
        let parts: Vec<(&str, ContentHash)> = vm1
            .parts
            .iter()
            .map(|p| (p.part.as_str(), p.outer))
            .collect();
        assert_eq!(parts, vec![("kernel", kernel), ("rootfs", rootfs)]);

        // The single-part L2 (no SET_COMPONENT_INDEX) still resolves its uri.
        let rt = by["rt"];
        assert_eq!(rt.parts.len(), 1);
        assert_eq!(rt.parts[0].part, "app");
        assert_eq!(rt.parts[0].outer, app);
    }

    /// Bytes that aren't a SUIT campaign surface a typed decode error, not a panic.
    #[test]
    fn fanout_l1_rejects_non_campaign_bytes() {
        assert!(matches!(
            fanout_l1(b"not a suit envelope"),
            Err(Error::DecodeL1(_))
        ));
    }

    /// A **disable** L2 has no part segment and nothing to push, so the strict
    /// part-id demand must not apply to it: it fans out as a parts-less component,
    /// which `l1_jobs` turns into the envelope-only job the engine classifies
    /// `Removal`. Regression for a converge whose desired tree admin-disables a
    /// component dying with "the L1 image for component 'rt' is malformed:
    /// component 0 has no part-id segment".
    #[test]
    fn fanout_l1_accepts_a_disable_l2() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let l2_rt = build_disable_l2(&key, "rt");
        let l1 = CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image("rt".to_string(), &l2_rt)
            .build(&key)
            .unwrap();

        let fanned = fanout_l1(&l1).unwrap();
        assert_eq!(fanned.len(), 1);
        assert_eq!(fanned[0].component, "rt");
        // The signed disable envelope is relayed verbatim — it IS the whole job.
        assert_eq!(fanned[0].envelope, l2_rt);
        assert!(fanned[0].parts.is_empty(), "a disable pushes no parts");
    }

    /// A mixed L1 — one firmware component plus one disable — fans out both, with
    /// the firmware component's parts read exactly as before.
    #[test]
    fn fanout_l1_mixes_firmware_and_disable_components() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let kernel = ContentHash::of(b"vm1-kernel-ciphertext");
        let l2_vm1 = build_l2(&key, "vm1", &[("kernel", kernel)]);
        let l2_rt = build_disable_l2(&key, "rt");
        let l1 = CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image("vm1".to_string(), &l2_vm1)
            .add_integrated_image("rt".to_string(), &l2_rt)
            .build(&key)
            .unwrap();

        let fanned = fanout_l1(&l1).unwrap();
        let by: std::collections::BTreeMap<&str, &L1Component> =
            fanned.iter().map(|c| (c.component.as_str(), c)).collect();
        assert_eq!(by.len(), 2);
        assert!(by["rt"].parts.is_empty(), "the disable pushes no parts");
        assert_eq!(by["vm1"].envelope, l2_vm1);
        assert_eq!(by["vm1"].parts.len(), 1);
        assert_eq!(by["vm1"].parts[0].part, "kernel");
        assert_eq!(by["vm1"].parts[0].outer, kernel);
    }

    /// The relaxation is NOT a blanket one: a **firmware** L2 (image payload, no
    /// disable directive) whose component id lost its part segment is malformed and
    /// still fails — the device pairs pushed payloads to parts by that id.
    #[test]
    fn fanout_l1_rejects_a_firmware_l2_without_a_part_id() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let l2_vm1 = MultiComponentBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_component(ComponentSpec {
                // Truncated: `[component]` where `[component, part]` is required.
                id: vec!["vm1".to_string()],
                digest: vec![0u8; 32],
                size: 16,
                uri: ContentHash::of(b"vm1-kernel-ciphertext").to_prefixed(),
                encryption_info: None,
            })
            .build(&key)
            .unwrap();
        let l1 = CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image("vm1".to_string(), &l2_vm1)
            .build(&key)
            .unwrap();

        assert!(matches!(
            fanout_l1(&l1),
            Err(Error::BadL2 { component, reason })
                if component == "vm1" && reason == "component 0 has no part-id segment"
        ));
    }

    /// The L1 push path needs an explicit device + architecture (the endpoint
    /// resolves a (channel, device, architecture) target); a bare channel errors.
    #[test]
    fn l1_selector_requires_device_and_architecture() {
        let bare = ChannelTarget::channel("bleeding");
        assert!(matches!(
            l1_selector(&bare),
            Err(Error::L1NeedsSelector { .. })
        ));
        let full = ChannelTarget {
            channel: "bleeding".into(),
            device: Some("rig".into()),
            architecture: Some("arm64".into()),
            vehicle_release_id: None,
            tree_hash: None,
        };
        assert_eq!(l1_selector(&full).unwrap(), ("rig", "arm64"));
    }

    // --- copy-forward diff ------------------------------------------------

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A blob source that hands back fixed ciphertext and counts fetches — so a
    /// manifest-only job can be asserted to fetch *nothing*.
    struct FakeBlobs {
        fetches: AtomicUsize,
    }

    impl FakeBlobs {
        fn new() -> Self {
            Self {
                fetches: AtomicUsize::new(0),
            }
        }
        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl BlobSource for FakeBlobs {
        async fn fetch_ciphertext(&self, _outer: &ContentHash) -> Result<Vec<u8>, Error> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(b"ciphertext".to_vec())
        }
    }

    /// Build a signed L1 wrapping one component whose parts carry an explicit
    /// `(part-id, outer, inner)` triple — `inner` becomes the SUIT image-digest the
    /// diff compares, `outer` the blob content-address a full push would fetch.
    fn l1_one_component(
        key: &CoseKey,
        component: &str,
        parts: &[(&str, ContentHash, ContentHash)],
    ) -> Vec<u8> {
        let mut b = MultiComponentBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1);
        for (part, outer, inner) in parts {
            b = b.add_component(ComponentSpec {
                id: vec![component.to_string(), part.to_string()],
                digest: inner.as_bytes().to_vec(),
                size: 16,
                uri: outer.to_prefixed(),
                encryption_info: None,
            });
        }
        let l2 = b.build(key).unwrap();
        CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image(component.to_string(), &l2)
            .build(key)
            .unwrap()
    }

    /// A one-component observed tree: the vehicle reports `parts` as `(file-name,
    /// plaintext-sha256)` — the shape `read_rig_state` builds from the device's
    /// `x-ota-installed-manifest`.
    fn observed_of(component: &str, parts: &[(&str, ContentHash)]) -> Tree {
        let mut tree = Tree::default();
        tree.entities.insert(
            component.to_string(),
            Entity {
                kind: "vm".to_string(),
                parts: parts
                    .iter()
                    .map(|(name, content)| Part {
                        kind: "file".to_string(),
                        id: name.to_string(),
                        content: *content,
                    })
                    .collect(),
                ..Default::default()
            },
        );
        tree
    }

    /// `read_rig_state`'s file→part projection is FAIL-SAFE on observed (device)
    /// state: a file whose `sha256` doesn't parse is dropped (so it reads as drift
    /// and forces a push) while the well-formed files are kept. The drop is logged
    /// loudly (the `tracing::error!` in `installed_files_to_parts`); this module
    /// doesn't capture logs, so that line is verified by review, not asserted here.
    #[test]
    fn installed_files_to_parts_drops_malformed_sha_keeping_the_rest() {
        let files = vec![
            InstalledFile {
                path: "kernel".into(),
                sha256: ContentHash::of(b"k").to_prefixed(),
            },
            InstalledFile {
                path: "rootfs".into(),
                sha256: "not-a-sha".into(),
            },
        ];
        let parts = installed_files_to_parts("https://rig.example", "vm1", files);
        let ids: Vec<&str> = parts.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["kernel"],
            "the malformed part is omitted from the tree"
        );
        assert_eq!(parts[0].content, ContentHash::of(b"k"));
    }

    /// `fanout_l1` surfaces each part's expected plaintext image-digest (the SUIT
    /// image-digest) alongside the ciphertext content-address.
    #[test]
    fn fanout_l1_surfaces_image_digest() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);
        let fanned = fanout_l1(&l1).unwrap();
        assert_eq!(fanned[0].parts[0].inner, Some(dk));
        assert_eq!(fanned[0].parts[0].outer, ok);
    }

    /// The diff correlates by digest, so it fires even though the vehicle reports a
    /// part under its remapped on-disk bank filename (`firmware` → `rootfs.img`) —
    /// same content digests ⇒ the component is unchanged.
    #[test]
    fn component_unchanged_matches_by_digest_despite_bank_filename_remap() {
        let (dk, df) = (ContentHash::of(b"kernel-pt"), ContentHash::of(b"rootfs-pt"));
        let c = L1Component {
            component: "vm1".into(),
            envelope: vec![],
            parts: vec![
                L1Part {
                    part: "kernel".into(),
                    outer: ContentHash::of(b"kc"),
                    inner: Some(dk),
                },
                L1Part {
                    part: "firmware".into(),
                    outer: ContentHash::of(b"fc"),
                    inner: Some(df),
                },
            ],
        };
        // Vehicle reports `firmware` under its bank filename `rootfs.img`.
        let observed = observed_of("vm1", &[("kernel", dk), ("rootfs.img", df)]);
        assert!(component_unchanged(&c, &observed));
    }

    /// One differing part ⇒ the whole component is changed (all-or-nothing);
    /// an unknown component or a part the vehicle lacks ⇒ changed; a part with no
    /// expected digest ⇒ changed.
    #[test]
    fn component_unchanged_false_paths() {
        let (dk, df) = (ContentHash::of(b"kernel-pt"), ContentHash::of(b"rootfs-pt"));
        let mk =
            |kernel_inner: Option<ContentHash>, firmware_inner: Option<ContentHash>| L1Component {
                component: "vm1".into(),
                envelope: vec![],
                parts: vec![
                    L1Part {
                        part: "kernel".into(),
                        outer: ContentHash::of(b"kc"),
                        inner: kernel_inner,
                    },
                    L1Part {
                        part: "firmware".into(),
                        outer: ContentHash::of(b"fc"),
                        inner: firmware_inner,
                    },
                ],
            };
        let c = mk(Some(dk), Some(df));

        // A part's content differs on the vehicle.
        let changed = observed_of(
            "vm1",
            &[("kernel", dk), ("rootfs.img", ContentHash::of(b"other"))],
        );
        assert!(!component_unchanged(&c, &changed));

        // The vehicle doesn't report this component at all.
        assert!(!component_unchanged(&c, &Tree::default()));
        assert!(!component_unchanged(
            &c,
            &observed_of("vm2", &[("kernel", dk)])
        ));

        // The vehicle is missing one declared part (only has the kernel).
        let missing = observed_of("vm1", &[("kernel", dk)]);
        assert!(!component_unchanged(&c, &missing));

        // A declared part carries no expected digest — cannot claim unchanged.
        let no_digest = mk(Some(dk), None);
        assert!(!component_unchanged(
            &no_digest,
            &observed_of("vm1", &[("kernel", dk), ("rootfs.img", df)])
        ));
    }

    /// Unchanged component → a manifest-only job: empty payloads, and the blob
    /// store is never touched.
    #[tokio::test]
    async fn l1_jobs_unchanged_component_pushes_manifest_only() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let (of, df) = (ContentHash::of(b"f-ct"), ContentHash::of(b"f-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk), ("firmware", of, df)]);

        // Vehicle already carries both (under the remapped rootfs.img name).
        let observed = observed_of("vm1", &[("kernel", dk), ("rootfs.img", df)]);
        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, None)
            .await
            .unwrap();

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].component_id, "vm1");
        assert!(jobs[0].payloads.is_empty(), "manifest-only: no payloads");
        assert!(
            !jobs[0].envelope.is_empty(),
            "the signed L2 is still pushed"
        );
        assert_eq!(blobs.fetches(), 0, "copy-forward fetches no ciphertext");
    }

    /// A component the rig could not answer for is no "changed" component: nothing
    /// is pushed to it. Outside the allowlist it does not matter.
    #[tokio::test]
    async fn l1_jobs_refuses_an_unreadable_component_unless_out_of_scope() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);
        let mut observed = observed_of("vm1", &[]);
        observed.entities.get_mut("vm1").unwrap().unreadable = Some("unavailable".into());
        let blobs = FakeBlobs::new();

        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, None).await;
        assert!(matches!(
            jobs.err(),
            Some(Error::ComponentUnreadable { component, reason })
                if component == "vm1" && reason == "unavailable"
        ));
        assert_eq!(blobs.fetches(), 0);

        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, Some(&["vm2"])).await;
        assert!(jobs.unwrap().is_empty());
    }

    /// A needed component is read again until it answers, for a bounded time; one
    /// that is not needed is not waited for.
    #[tokio::test]
    async fn wait_readable_reads_a_needed_component_again_until_the_limit() {
        let mut silent = observed_of("vm1", &[]);
        silent.entities.get_mut("vm1").unwrap().unreadable = Some("unavailable".into());
        let reads = AtomicUsize::new(0);
        let read = || {
            reads.fetch_add(1, Ordering::SeqCst);
            async { Ok(silent.clone()) }
        };

        let wait = Duration::from_secs(1);
        let tree = wait_readable(silent.clone(), &["vm1"], read, wait).await;
        assert!(matches!(
            tree,
            Err(Error::ComponentUnreadable { component, .. }) if component == "vm1"
        ));
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        let tree = wait_readable(silent.clone(), &["vm2"], read, wait).await;
        assert_eq!(tree.unwrap(), silent);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    /// The push's own read of the rig meets a component that answers 503 once: the
    /// plan is built from the next read.
    #[cfg(feature = "dialect-legacy")]
    #[tokio::test]
    async fn flash_plan_waits_for_a_component_that_does_not_answer_yet() {
        use axum::{extract::Path, http::StatusCode, routing::get, routing::post, Json, Router};
        use serde_json::json;
        use sovd_client::testing::TestServer;

        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);
        let desired = observed_of("vm1", &[("kernel", dk)]);

        let reads = Arc::new(AtomicUsize::new(0));
        let manifest_reads = reads.clone();
        let data = move |Path((_, param)): Path<(String, String)>| async move {
            if param != "x-ota-installed-manifest" {
                return (StatusCode::NOT_FOUND, Json(json!({})));
            }
            if manifest_reads.fetch_add(1, Ordering::SeqCst) == 0 {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error_code": "vendor-specific", "message": "starting"})),
                );
            }
            let files = json!([{"path": "kernel", "sha256": dk.to_prefixed()}]);
            (
                StatusCode::OK,
                Json(json!({"did": null, "value": {"files": files}})),
            )
        };
        let rig = Router::new()
            .route(
                "/vehicle/v1/components",
                get(|| async {
                    Json(json!({"items": [{"id": "vm1", "name": "VM 1", "type": "vm"}]}))
                }),
            )
            .route("/vehicle/v1/components/{component}/data/{param}", get(data))
            .route(
                "/vehicle/v1/components/{component}/status",
                get(|| async { Json(json!({"status": "ready"})) }),
            );
        let towers = Router::new()
            .route(
                "/devices/unit-7",
                get(|| async {
                    Json(json!({"id": "unit-7", "status": "enrolled", "pubkey": "00"}))
                }),
            )
            .route(
                "/channel-targets/tree",
                get(move || async move { Json(desired) }),
            )
            .route("/channel-targets/l1", post(move || async move { l1 }))
            .route("/admin/signer/pubkey", get(|| async { "anchor" }));
        let rig = TestServer::start(rig).await.unwrap();
        let towers = TestServer::start(towers).await.unwrap();

        let (plan, _) = build_flash_plan(
            &rig.base_url(),
            &towers.base_url(),
            &towers.base_url(),
            &ChannelTarget {
                device: Some("rig".into()),
                architecture: Some("arm64".into()),
                ..ChannelTarget::channel("stable")
            },
            "unit-7",
            Some(&["vm1"]),
            Dialect::Legacy,
            false,
            None,
        )
        .await
        .unwrap();

        assert_eq!(plan.jobs.len(), 1);
        assert!(plan.jobs[0].payloads.is_empty(), "content already there");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    /// Rename-only component (same digests, takes a rename, the unit shows another
    /// release name) → the tower includes its L2 and the push is manifest-only;
    /// the job list is not empty.
    #[tokio::test]
    async fn l1_jobs_renamed_component_pushes_manifest_only() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);

        let mut observed = observed_of("vm1", &[("boot.img", dk)]);
        let vm1 = observed.entities.get_mut("vm1").unwrap();
        vm1.installed_label = Some("1.0".into());
        vm1.update_mode = Some(UpdateMode {
            mode: "banked".into(),
            supports_rollback: true,
            dual_bank: true,
            reset_kind: String::new(),
            rename_in_place: true,
        });
        let desired = Entity {
            version: Some("2.0".into()),
            parts: vec![Part {
                kind: "file".into(),
                id: "kernel".into(),
                content: dk,
            }],
            ..Default::default()
        };
        assert!(wire::needs_rename(&desired, &observed.entities["vm1"]));

        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, None)
            .await
            .unwrap();
        assert_eq!(jobs.len(), 1, "the plan is not empty");
        assert!(jobs[0].payloads.is_empty(), "manifest-only: no payloads");
        assert_eq!(blobs.fetches(), 0);
    }

    /// A rename-only apply plan ships nothing but is not a no-op.
    #[test]
    fn apply_plan_rename_only_is_not_noop() {
        let mut plan = ApplyPlan {
            components: vec![ComponentApply {
                entity: "vm1".into(),
                version: Some("2.0".into()),
                ship: vec![],
                reuse: 1,
                supports_rollback: Some(true),
                renamed_from: None,
            }],
            ..Default::default()
        };
        assert!(plan.is_noop());
        plan.components[0].renamed_from = Some("1.0".into());
        assert!(!plan.is_noop());
    }

    /// Changed component → a full job: every declared part's ciphertext is fetched
    /// and pushed (component-level all-or-nothing).
    #[tokio::test]
    async fn l1_jobs_changed_component_pushes_all_payloads() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let (of, df) = (ContentHash::of(b"f-ct"), ContentHash::of(b"f-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk), ("firmware", of, df)]);

        // The rootfs differs — so the whole component ships, both parts.
        let observed = observed_of(
            "vm1",
            &[("kernel", dk), ("rootfs.img", ContentHash::of(b"stale"))],
        );
        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, None)
            .await
            .unwrap();

        assert_eq!(jobs.len(), 1);
        assert_eq!(
            jobs[0].payloads.len(),
            2,
            "all parts ship, not just the changed one"
        );
        assert_eq!(blobs.fetches(), 2);
    }

    /// CAPABILITY GATE: a component the device doesn't ADVERTISE is DEFERRED, not
    /// flashed — the device can't flash what it isn't running (e.g. VMs on a
    /// Tier-1 provisioning MM). A later campaign pass picks it up once the device
    /// advertises it (post host-bank flash + reboot into the full MM). (Was
    /// `l1_jobs_unknown_vehicle_pushes_full`, which pushed full — the wrong
    /// behavior for phased provisioning.)
    #[tokio::test]
    async fn l1_jobs_unadvertised_component_is_deferred() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);

        // Empty observed tree = device advertises nothing → vm1 deferred.
        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &Tree::default(), None)
            .await
            .unwrap();

        assert!(
            jobs.is_empty(),
            "unadvertised component must be deferred, not flashed"
        );
        assert_eq!(blobs.fetches(), 0, "deferred → no ciphertext fetched");
    }

    /// The gate lets ADVERTISED components through: a device that reports `vm1`
    /// (as a changed/unknown-content entity) flashes it full.
    #[tokio::test]
    async fn l1_jobs_advertised_component_flashes() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let (ok, dk) = (ContentHash::of(b"k-ct"), ContentHash::of(b"k-pt"));
        let l1 = l1_one_component(&key, "vm1", &[("kernel", ok, dk)]);

        // Device advertises vm1 but with different content → push full.
        let observed = observed_of("vm1", &[("kernel", ContentHash::of(b"stale"))]);
        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, None)
            .await
            .unwrap();

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].payloads.len(), 1);
        assert_eq!(blobs.fetches(), 1);
    }

    /// A two-component L1 the allowlist can restrict — `host` + `rt`, both
    /// advertised and both changed (so both would flash without a filter).
    fn l1_host_and_rt(key: &CoseKey) -> Vec<u8> {
        let mk = |c: &str| {
            let (ok, dk) = (ContentHash::of(c.as_bytes()), ContentHash::of(c.as_bytes()));
            MultiComponentBuilder::new()
                .signing_time(1_751_800_000)
                .sequence_number(1)
                .add_component(ComponentSpec {
                    id: vec![c.to_string(), "img".to_string()],
                    digest: dk.as_bytes().to_vec(),
                    size: 16,
                    uri: ok.to_prefixed(),
                    encryption_info: None,
                })
                .build(key)
                .unwrap()
        };
        CampaignBuilder::new()
            .signing_time(1_751_800_000)
            .sequence_number(1)
            .add_integrated_image("host".to_string(), &mk("host"))
            .add_integrated_image("rt".to_string(), &mk("rt"))
            .build(key)
            .unwrap()
    }

    /// The `only` ALLOWLIST restricts the campaign to the listed subset — the
    /// convergence-pass primitive. Drift says `rt` is in sync (autoloader omits it
    /// from the pass allowlist), so even though the L1 carries both host + rt and
    /// the device advertises both, only `host` becomes a job — `rt`
    /// (irreversible singleshot) is NOT re-flashed. This is the fix for the
    /// convergence loop re-committing rt every pass.
    #[tokio::test]
    async fn l1_jobs_allowlist_restricts_to_listed_subset() {
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let l1 = l1_host_and_rt(&key);

        // Both advertised (stale content → each would push full without a filter).
        let mut observed = observed_of("host", &[("img", ContentHash::of(b"stale-host"))]);
        observed.entities.insert(
            "rt".to_string(),
            observed_of("rt", &[("img", ContentHash::of(b"stale-rt"))])
                .entities
                .remove("rt")
                .unwrap(),
        );

        let blobs = FakeBlobs::new();
        let jobs = l1_jobs(&blobs, fanout_l1(&l1).unwrap(), &observed, Some(&["host"]))
            .await
            .unwrap();

        assert_eq!(jobs.len(), 1, "allowlist [host] keeps only host");
        assert_eq!(jobs[0].component_id, "host");
        assert_eq!(blobs.fetches(), 1, "rt not in the allowlist → not fetched");
    }

    #[test]
    fn admin_state_is_absent_valid_or_rejected() {
        assert_eq!(parse_admin_disabled(None).unwrap(), None);
        assert_eq!(
            parse_admin_disabled(Some(&serde_json::json!("enabled"))).unwrap(),
            Some(false)
        );
        assert_eq!(
            parse_admin_disabled(Some(&serde_json::json!("disabled"))).unwrap(),
            Some(true)
        );
        assert!(parse_admin_disabled(Some(&serde_json::json!("unknown"))).is_err());
        assert!(parse_admin_disabled(Some(&serde_json::json!(false))).is_err());
    }

    /// The node-restart error exactly as the engine builds it from a SOVD client error.
    fn restart_failed(e: SovdClientError) -> EngineError {
        EngineError::FlashFailed {
            component: "hsm".to_string(),
            message: format!("ECU restart: {e}"),
        }
    }

    /// The per-component restart error exactly as the engine builds it from a flash client error.
    fn local_restart_failed(e: FlashError) -> EngineError {
        EngineError::FlashFailed {
            component: "hsm".to_string(),
            message: format!("reset: {e}"),
        }
    }

    fn flash_server_error(status: u16) -> FlashError {
        FlashError::Server {
            status,
            message: "missing or malformed bearer token".to_string(),
        }
    }

    #[test]
    fn restart_refusal_is_401_or_403_only() {
        assert!(is_restart_refused_for_authorization(&local_restart_failed(
            flash_server_error(401)
        )));
        assert!(is_restart_refused_for_authorization(&local_restart_failed(
            flash_server_error(403)
        )));
        assert!(!is_restart_refused_for_authorization(
            &local_restart_failed(flash_server_error(500))
        ));
        assert!(!is_restart_refused_for_authorization(
            &local_restart_failed(FlashError::NotFound("HTTP 404 Not Found".to_string()))
        ));
        assert!(is_restart_refused_for_authorization(&restart_failed(
            SovdClientError::server_error(401, "missing or malformed bearer token")
        )));
        assert!(is_restart_refused_for_authorization(&restart_failed(
            SovdClientError::SecurityAccessDenied("forbidden".to_string())
        )));
        assert!(!is_restart_refused_for_authorization(&restart_failed(
            SovdClientError::server_error(500, "HTTP 500 Internal Server Error")
        )));
        assert!(!is_restart_refused_for_authorization(&restart_failed(
            SovdClientError::Timeout
        )));
        assert!(!is_restart_refused_for_authorization(
            &EngineError::Timeout {
                component: "hsm".to_string(),
                operation: "Server error 401: activation".to_string(),
            }
        ));
    }
}
