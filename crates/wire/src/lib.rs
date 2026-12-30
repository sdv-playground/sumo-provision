//! Shared wire types for sumo-provision.
//!
//! Content addressing ([`ContentHash`], [`ArtifactRef`]) plus the **vehicle
//! model** — a tree of [`Entity`]s, each holding content-hashed [`Part`]s — and
//! the [`diff`] that compares an observed tree (read from a rig) against a
//! desired one (a release). Deliberately dependency-light (serde + hashing) and
//! schema-agnostic: `kind`s are open strings, so the engine never hardcodes any
//! fleet's component types.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A SHA-256 content address.
///
/// Everything sumo-provision stores or references is addressed by one of these:
/// blobs by their ciphertext hash (the *outer* hash), plaintext software
/// identity by the *inner* hash, manifests by their own hash. On the wire and
/// in URLs it renders as `sha256:<hex>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// Compute the SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&digest);
        Self(buf)
    }

    /// The raw 32-byte digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Wrap an already-computed 32-byte SHA-256 digest as a content address — the
    /// inverse of [`as_bytes`](Self::as_bytes). Use when the digest was produced
    /// elsewhere and only needs comparing, e.g. a SUIT manifest's
    /// `suit-parameter-image-digest`.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// An incremental hasher, for content-addressing a stream without holding it
    /// all in memory. Feed chunks with [`Hasher::update`], then [`Hasher::finalize`].
    pub fn hasher() -> Hasher {
        Hasher(Sha256::new())
    }

    /// Render as `sha256:<hex>` — the canonical form on the wire and in URLs.
    pub fn to_prefixed(&self) -> String {
        format!("sha256:{}", hex::encode(self.0))
    }
}

/// Incremental SHA-256 that yields a [`ContentHash`]; see [`ContentHash::hasher`].
pub struct Hasher(Sha256);

impl Hasher {
    /// Feed the next chunk of bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Finish hashing and produce the content address.
    pub fn finalize(self) -> ContentHash {
        let digest = self.0.finalize();
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&digest);
        ContentHash(buf)
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_prefixed())
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({})", self.to_prefixed())
    }
}

impl FromStr for ContentHash {
    type Err = ParseHashError;

    /// Accepts either `sha256:<hex>` (preferred) or a bare 64-char hex string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s.strip_prefix("sha256:").unwrap_or(s);
        let bytes = hex::decode(hex_part).map_err(|_| ParseHashError::NotHex)?;
        let buf: [u8; 32] = bytes.try_into().map_err(|_| ParseHashError::WrongLength)?;
        Ok(Self(buf))
    }
}

impl TryFrom<String> for ContentHash {
    type Error = ParseHashError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<ContentHash> for String {
    fn from(h: ContentHash) -> String {
        h.to_prefixed()
    }
}

/// Error parsing a [`ContentHash`] from text.
#[derive(Debug, thiserror::Error)]
pub enum ParseHashError {
    #[error("content hash is not valid hex")]
    NotHex,
    #[error("content hash must be 32 bytes (64 hex chars)")]
    WrongLength,
}

/// A published artifact's content identity.
///
/// `inner` addresses the plaintext — the device-independent software identity
/// used for secure boot and the twin diff. `outer` addresses the ciphertext
/// blob in the object store. The content-encryption key lives only in Tower 2's
/// index, never here.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub inner: ContentHash,
    pub outer: ContentHash,
    pub size: u64,
}

// --- device identity (Tower 1) ---------------------------------------------

/// A device in Tower 1's identity roster. Registration records the device's
/// identity; keystore minting (its `pubkey` → signed key material) lands with
/// the enrollment flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Stable device id (e.g. a VIN or rig name).
    pub id: String,
    /// Open device model/type, e.g. `"managed-hpc"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Lifecycle status, e.g. `"registered"` / `"enrolled"`.
    pub status: String,
    /// The device's public key, once known (filled at enrollment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    /// The device's immutable ECU id — the lowercase-hex SHA-256 thumbprint of
    /// its device key's SPKI DER, i.e. exactly what the device serves at
    /// `x-ecu-id` and verifies as the token `aud`. Derived from `pubkey`
    /// (None until enrolled). The roster `id` is a mutable label; THIS is the
    /// crypto identity a minter must put in `aud`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecu_id: Option<String>,
    // Device leaf certs are now per-(device, key_id) — see the device_certs
    // table — so the roster view no longer carries a single cert's metadata.
}

/// `POST /admin/devices` body — register (or update) a device. Idempotent on
/// `id`: re-registering updates the supplied fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RegisterDevice {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
}

/// `POST /admin/devices/{id}/enroll` response — the CA-signed device certificate
/// issued from the device's CSR (the "CSR response"). Stored in Tower 1 and
/// reusable later as the device's mTLS client identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub id: String,
    /// Which key slot was enrolled (`device-decrypt`, `tls-identity`, …).
    pub key_id: String,
    /// The signed device certificate, PEM — `None` for `device-decrypt`, whose
    /// enrollment is a pubkey + proof-of-possession registration with no cert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    /// Certificate serial number (hex), when a cert was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Expiry (RFC3339), when a cert was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// SHA-256 fingerprint (`sha256:<hex>`), when a cert was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// `GET /admin/ca/trust-bundle` response — the tower's root **trust anchors** as
/// named, pinnable PEMs (anchor-name → root cert PEM). Offboard tooling fetches
/// this once and pins each PEM (e.g. `identity-root.pem`, `delegation-root.pem`).
/// Today it carries `"identity"` (the device-TLS root a node pins to verify a
/// peer's `tls-identity` leaf) and `"delegation"` (the delegated-token / minter
/// root). A map rather than fixed fields, so adding a third anchor is a one-line
/// tower change with no wire break.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrustBundle {
    /// Anchor name → root certificate PEM.
    pub anchors: BTreeMap<String, String>,
}

// --- vehicle model ---------------------------------------------------------

/// One updatable unit on an [`Entity`]: a logical id + a content hash, of some
/// open `kind`. Files in a bank, container images, and parameterization blobs
/// are all Parts — everything updatable is "a logical id with a content hash".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    /// Open kind, e.g. `"file"`, `"oci-image"`, `"param-blob"`.
    pub kind: String,
    /// Logical id within the entity, e.g. `"kernel"` or `"image"`.
    pub id: String,
    /// The content hash — the observed / desired inner-hash.
    pub content: ContentHash,
}

/// A component's update capability, reported by the device (`x-ota-update-mode`,
/// the source of truth — the twin only syncs it). `banked` / `supports_rollback`
/// components are rollbackable; `singleshot` / `!supports_rollback` (the HSM
/// keystore) is irreversible. Drives the no-mix guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateMode {
    /// `"banked"` or `"singleshot"`.
    #[serde(rename = "update_mode")]
    pub mode: String,
    /// Whether a flashed update can be rolled back.
    pub supports_rollback: bool,
    #[serde(default)]
    pub dual_bank: bool,
    /// `"local"`, `"requires_ecu_reset"`, or `"none"`.
    #[serde(default)]
    pub reset_kind: String,
    /// The unit stages an update that changes only the identity of what the
    /// active bank holds in place, owing no restart. Absent = `false`.
    #[serde(default)]
    pub rename_in_place: bool,
}

/// A node in the vehicle tree and the [`Part`]s installed on it. The tree's
/// shape is carried by the path keys in [`Tree`]; this is the per-node payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entity {
    /// Open kind, e.g. `"vehicle"`, `"vm"`, `"sovd-server"`, `"container"`.
    #[serde(default)]
    pub kind: String,
    /// Human-readable version label — display only; the [`diff`] ignores it. On
    /// a desired (release) entity it is the release label; a difference is drift
    /// only through [`installed_label`](Self::installed_label), for a component
    /// that takes a rename ([`needs_rename`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The version string the unit's installed manifest shows, verbatim. Set only
    /// on an observed entity (and only when the unit serves one); never on a
    /// desired entity. Compared to the desired release label by [`needs_rename`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_label: Option<String>,
    /// The component's update capability, if the device reports it (`None` on
    /// devices that don't yet serve `x-ota-update-mode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_mode: Option<UpdateMode>,
    /// The updatable units on this entity.
    #[serde(default)]
    pub parts: Vec<Part>,
    /// Administratively **disabled** in the release — deactivated rather than
    /// flashed. Set only on a desired (release) tree; L1 assembly emits a signed
    /// disable manifest for it instead of a flash envelope. Default (`false`)
    /// keeps the pre-disable behavior; an observed tree never sets it.
    #[serde(default)]
    pub disabled: bool,
    /// Observed administrative state reported by the component. `None` means the
    /// component omitted `x-runtime.admin_state` and is unknown/non-disableable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_disabled: Option<bool>,
    /// Why the unit could not answer for this component (e.g. HTTP 503), which it does
    /// advertise. Set only on an observed entity; everything but `kind` is then
    /// unknown, not empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// A vehicle's state as a flat tree keyed by entity path (`"vm1"`,
/// `"vm1/sovd/myapp"`); the hierarchy is encoded in the paths (the parent of
/// `"a/b/c"` is `"a/b"`). Used for both the observed state (read from a rig) and
/// the desired state (a release).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    pub entities: BTreeMap<String, Entity>,
}

/// The kind of change a [`diff`] found for a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    Added,
    Removed,
    Changed,
}

/// One part-level change between two trees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartChange {
    pub entity: String,
    pub change: Change,
    pub part: String,
    pub kind: String,
}

/// The difference between an observed tree and a desired tree — what an update
/// would touch to bring observed up to desired.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    /// Entities in desired but not observed (e.g. a new container).
    pub entities_added: Vec<String>,
    /// Entities observed but not in desired (e.g. a retired ECU).
    pub entities_removed: Vec<String>,
    /// Part-level changes (added / changed / removed).
    pub parts: Vec<PartChange>,
    /// Entities whose parts show no change but whose release name differs
    /// ([`needs_rename`]) — converged by a manifest-only push.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renamed: Vec<String>,
}

impl TreeDiff {
    /// True when observed already matches desired — nothing to flash.
    pub fn is_empty(&self) -> bool {
        self.entities_added.is_empty()
            && self.entities_removed.is_empty()
            && self.parts.is_empty()
            && self.renamed.is_empty()
    }
}

/// Typed convergence decision for one observed/desired snapshot. Trial and reboot
/// phases are separate node observations; this type never implies commitment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentOutcome {
    #[default]
    Converged,
    ConvergedIgnoringDeviceOnly,
    Deferred,
    Actionable,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceAssessment {
    pub outcome: AssessmentOutcome,
    pub components: Vec<String>,
    pub ignored_device_only_entities: Vec<String>,
}

impl ConvergenceAssessment {
    pub fn is_converged(&self) -> bool {
        matches!(
            self.outcome,
            AssessmentOutcome::Converged | AssessmentOutcome::ConvergedIgnoringDeviceOnly
        )
    }
}

/// Assess desired membership, content, and administrative state together.
/// Components only on the device are explicitly ignored; an advertised component
/// retaining installed content while disabled is converged once admin state agrees.
/// A desired component the unit could not answer for is never converged.
pub fn assess_tree(observed: &Tree, desired: &Tree) -> ConvergenceAssessment {
    let delta = diff(observed, desired);
    let mut actionable = BTreeSet::new();
    for id in &delta.entities_added {
        if desired.entities.get(id).is_some_and(|e| !e.disabled) {
            actionable.insert(id.clone());
        }
    }
    for part in &delta.parts {
        let Some(want) = desired.entities.get(&part.entity) else {
            continue;
        };
        let admin = observed
            .entities
            .get(&part.entity)
            .and_then(|e| e.admin_disabled);
        if !want.disabled || admin == Some(false) {
            actionable.insert(part.entity.clone());
        }
    }
    for id in &delta.renamed {
        actionable.insert(id.clone());
    }
    for (id, want) in &desired.entities {
        let seen = observed.entities.get(id);
        let admin = seen.and_then(|e| e.admin_disabled);
        if (want.disabled && admin == Some(false))
            || (!want.disabled && admin == Some(true))
            || seen.is_some_and(|e| e.unreadable.is_some())
        {
            actionable.insert(id.clone());
        }
    }
    let components: Vec<String> = actionable.into_iter().collect();
    let outcome = if components.is_empty() {
        if delta.entities_removed.is_empty() {
            AssessmentOutcome::Converged
        } else {
            AssessmentOutcome::ConvergedIgnoringDeviceOnly
        }
    } else if components
        .iter()
        .all(|id| !observed.entities.contains_key(id))
    {
        AssessmentOutcome::Deferred
    } else {
        AssessmentOutcome::Actionable
    };
    ConvergenceAssessment {
        outcome,
        components,
        ignored_device_only_entities: delta.entities_removed,
    }
}

/// Diff `observed` against `desired`: the changes that would bring `observed`
/// up to `desired`. Pure and schema-agnostic — entities compared by path, parts
/// by `(id, content hash)`. An entity with no part change whose release name
/// differs ([`needs_rename`]) is listed in [`TreeDiff::renamed`].
pub fn diff(observed: &Tree, desired: &Tree) -> TreeDiff {
    let mut out = TreeDiff::default();
    let empty = Entity::default();

    // Every desired entity: structural add if new, then a part diff vs observed.
    for (path, des) in &desired.entities {
        if !observed.entities.contains_key(path) {
            out.entities_added.push(path.clone());
        }
        let obs = observed.entities.get(path).unwrap_or(&empty);
        let before = out.parts.len();
        diff_parts(path, &obs.parts, &des.parts, &mut out.parts);
        if out.parts.len() == before && needs_rename(des, obs) {
            out.renamed.push(path.clone());
        }
    }
    // Observed entities not desired: structural remove + all parts removed.
    for (path, obs) in &observed.entities {
        if !desired.entities.contains_key(path) {
            out.entities_removed.push(path.clone());
            diff_parts(path, &obs.parts, &[], &mut out.parts);
        }
    }
    out
}

/// Whether `observed` holds every `desired` part's content. Matched by digest,
/// never by part id: a unit reports its parts under its own bank file names (a
/// layout remap of the part id), so equal digest ⇔ equal content.
pub fn holds_all_contents(observed: &[Part], desired: &[Part]) -> bool {
    desired
        .iter()
        .all(|d| observed.iter().any(|o| o.content == d.content))
}

/// Whether a component that holds exactly the target's content still needs a
/// manifest-only push because the release name it shows differs from the
/// target's. True iff all of:
///
/// - `desired` is not disabled and has parts;
/// - `observed` holds the same contents: every desired digest is among the
///   observed digests and the part counts are equal ([`holds_all_contents`]);
/// - `desired.version` (the release label) is set and not blank;
/// - `observed.installed_label` is set and differs from it (plain string
///   equality, no parsing or normalisation);
/// - `observed` states [`UpdateMode::rename_in_place`].
///
/// Only a unit that says what it shows can be renamed; a blank target label
/// makes the unit show its own fallback, which can never be equal; a rename is
/// sent only to a component that states it takes one, so any other unit
/// behaves exactly as before.
pub fn needs_rename(desired: &Entity, observed: &Entity) -> bool {
    let takes_rename = observed
        .update_mode
        .as_ref()
        .is_some_and(|m| m.rename_in_place);
    let label = desired.version.as_deref().filter(|v| !v.trim().is_empty());
    !desired.disabled
        && takes_rename
        && !desired.parts.is_empty()
        && desired.parts.len() == observed.parts.len()
        && holds_all_contents(&observed.parts, &desired.parts)
        && matches!(
            (label, observed.installed_label.as_deref()),
            (Some(want), Some(shown)) if want != shown
        )
}

fn diff_parts(entity: &str, observed: &[Part], desired: &[Part], out: &mut Vec<PartChange>) {
    let obs: BTreeMap<&str, &Part> = observed.iter().map(|p| (p.id.as_str(), p)).collect();
    let des_ids: BTreeSet<&str> = desired.iter().map(|p| p.id.as_str()).collect();
    let change = |c, p: &Part| PartChange {
        entity: entity.to_string(),
        change: c,
        part: p.id.clone(),
        kind: p.kind.clone(),
    };
    for dp in desired {
        match obs.get(dp.id.as_str()) {
            None => out.push(change(Change::Added, dp)),
            Some(op) if op.content != dp.content => out.push(change(Change::Changed, dp)),
            Some(_) => {}
        }
    }
    for op in observed {
        if !des_ids.contains(op.id.as_str()) {
            out.push(change(Change::Removed, op));
        }
    }
}

// --- flash plan (per-component A/B delta) ----------------------------------

/// How one desired part is realised on its component's target (inactive) bank.
///
/// The decision is scoped to the **same component's active bank** — a component
/// is never sourced from another's bank, so there is no data flow between
/// components. This mirrors the device's `seed_target_from_active`: after the
/// update payload is written to the target bank, every file the update did *not*
/// carry is copied from that same component's active bank (by slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PartPlan {
    /// New or changed content — shipped in the update (fetched from Tower 2) and
    /// written to the target bank.
    Ship,
    /// Already in this component's active bank at the same slot — the device
    /// copies it bank-to-bank (active → target); nothing crosses the wire.
    Reuse,
}

/// One desired part and how its content is acquired. See [`flash_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPart {
    pub entity: String,
    pub part: String,
    pub kind: String,
    pub content: ContentHash,
    pub plan: PartPlan,
}

/// A delta-aware plan to realise a desired tree on a rig: every desired part,
/// classified [`Ship`](PartPlan::Ship) or [`Reuse`](PartPlan::Reuse). Built by
/// [`flash_plan`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashPlan {
    pub parts: Vec<PlannedPart>,
}

impl FlashPlan {
    /// The parts shipped in the update — the bytes that actually cross the wire
    /// (everything else the device seeds from its own active bank).
    pub fn ships(&self) -> impl Iterator<Item = &PlannedPart> {
        self.parts.iter().filter(|p| p.plan == PartPlan::Ship)
    }

    /// The parts the device reuses from its active bank (a bank-to-bank copy).
    pub fn reused(&self) -> impl Iterator<Item = &PlannedPart> {
        self.parts.iter().filter(|p| p.plan == PartPlan::Reuse)
    }

    /// True when every desired part is already in its component's active bank —
    /// nothing to ship.
    pub fn is_noop(&self) -> bool {
        self.parts.iter().all(|p| p.plan == PartPlan::Reuse)
    }
}

/// Plan how to realise `desired` on a rig whose observed (active-bank) state is
/// `observed`. Each desired part's content is compared **only against the same
/// component's active bank**: an unchanged slot is [`Reuse`](PartPlan::Reuse)
/// (the device copies it bank-to-bank), a new or changed slot is
/// [`Ship`](PartPlan::Ship) (fetched from Tower 2 into the update). Components are
/// never cross-sourced — there is no data flow between them. Structural removals
/// are reported by [`diff`], not here: a flash plan is about acquiring desired
/// content, not tearing down the old.
pub fn flash_plan(observed: &Tree, desired: &Tree) -> FlashPlan {
    let empty = Entity::default();
    let mut parts = Vec::new();
    for (epath, des) in &desired.entities {
        // The only local-copy source for this component is its own active bank.
        let active = observed.entities.get(epath).unwrap_or(&empty);
        let active_at: BTreeMap<&str, ContentHash> = active
            .parts
            .iter()
            .map(|p| (p.id.as_str(), p.content))
            .collect();
        for part in &des.parts {
            let plan = if active_at.get(part.id.as_str()) == Some(&part.content) {
                PartPlan::Reuse
            } else {
                PartPlan::Ship
            };
            parts.push(PlannedPart {
                entity: epath.clone(),
                part: part.id.clone(),
                kind: part.kind.clone(),
                content: part.content,
                plan,
            });
        }
    }
    FlashPlan { parts }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_prefixed_and_bare() {
        let h = ContentHash::of(b"hello sumo");
        let prefixed = h.to_prefixed();
        assert!(prefixed.starts_with("sha256:"));
        assert_eq!(prefixed.parse::<ContentHash>().unwrap(), h);

        let bare = &prefixed["sha256:".len()..];
        assert_eq!(bare.parse::<ContentHash>().unwrap(), h);
    }

    #[test]
    fn rejects_bad_input() {
        assert!("sha256:zz".parse::<ContentHash>().is_err()); // not hex
        assert!("sha256:abcd".parse::<ContentHash>().is_err()); // too short
    }

    #[test]
    fn serde_roundtrip() {
        let h = ContentHash::of(b"abc");
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(json, format!("\"{}\"", h.to_prefixed()));
        let back: ContentHash = serde_json::from_str(&json).unwrap();
        assert_eq!(back, h);
    }
}

#[cfg(test)]
mod model_tests {
    use super::*;

    fn part(kind: &str, id: &str, seed: &[u8]) -> Part {
        Part {
            kind: kind.into(),
            id: id.into(),
            content: ContentHash::of(seed),
        }
    }
    fn entity(kind: &str, parts: Vec<Part>) -> Entity {
        Entity {
            kind: kind.into(),
            version: None,
            installed_label: None,
            update_mode: None,
            parts,
            disabled: false,
            admin_disabled: None,
            unreadable: None,
        }
    }
    fn tree(entries: Vec<(&str, Entity)>) -> Tree {
        Tree {
            entities: entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        }
    }

    #[test]
    fn identical_trees_have_no_diff() {
        let t = tree(vec![(
            "vm1",
            entity("vm", vec![part("file", "kernel", b"k")]),
        )]);
        assert!(diff(&t, &t).is_empty());
    }

    #[test]
    fn detects_added_changed_removed_parts() {
        let observed = tree(vec![(
            "vm1",
            entity(
                "vm",
                vec![part("file", "kernel", b"k1"), part("file", "rootfs", b"r")],
            ),
        )]);
        let desired = tree(vec![(
            "vm1",
            entity(
                "vm",
                vec![part("file", "kernel", b"k2"), part("file", "policy", b"p")],
            ),
        )]);
        let d = diff(&observed, &desired);
        assert!(d.entities_added.is_empty() && d.entities_removed.is_empty());
        let mut got: Vec<(&str, Change)> = d
            .parts
            .iter()
            .map(|c| (c.part.as_str(), c.change))
            .collect();
        got.sort_by_key(|(name, _)| *name);
        assert_eq!(
            got,
            vec![
                ("kernel", Change::Changed),
                ("policy", Change::Added),
                ("rootfs", Change::Removed),
            ]
        );
    }

    #[test]
    fn detects_entity_add_remove() {
        let observed = tree(vec![("vm1", entity("vm", vec![]))]);
        let desired = tree(vec![(
            "vm1/sovd/app",
            entity("container", vec![part("oci-image", "image", b"img")]),
        )]);
        let d = diff(&observed, &desired);
        assert_eq!(d.entities_added, vec!["vm1/sovd/app"]);
        assert_eq!(d.entities_removed, vec!["vm1"]);
        assert_eq!(d.parts.len(), 1);
        assert_eq!(d.parts[0].change, Change::Added);
        assert_eq!(d.parts[0].entity, "vm1/sovd/app");
    }

    #[test]
    fn release_json_roundtrips() {
        let t = tree(vec![(
            "vehicle",
            entity("vehicle", vec![part("param-blob", "params", b"cfg")]),
        )]);
        let json = serde_json::to_string(&t).unwrap();
        let back: Tree = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn flash_plan_ships_changed_reuses_unchanged() {
        // The component's active bank: vm1 with kernel=K and rootfs=R.
        let observed = tree(vec![(
            "vm1",
            entity(
                "vm",
                vec![part("file", "kernel", b"K"), part("file", "rootfs", b"R")],
            ),
        )]);
        // Desired vm1: changed kernel (ship), unchanged rootfs (reuse from active
        // bank), brand-new policy (ship).
        let desired = tree(vec![(
            "vm1",
            entity(
                "vm",
                vec![
                    part("file", "kernel", b"K2"),
                    part("file", "rootfs", b"R"),
                    part("file", "policy", b"P"),
                ],
            ),
        )]);

        let plan = flash_plan(&observed, &desired);
        assert!(!plan.is_noop());

        let by: BTreeMap<&str, PartPlan> = plan
            .parts
            .iter()
            .map(|p| (p.part.as_str(), p.plan))
            .collect();
        assert_eq!(by["kernel"], PartPlan::Ship);
        assert_eq!(by["rootfs"], PartPlan::Reuse);
        assert_eq!(by["policy"], PartPlan::Ship);

        // The shipped set is exactly the changed + new parts.
        let mut ship: Vec<&str> = plan.ships().map(|p| p.part.as_str()).collect();
        ship.sort();
        assert_eq!(ship, vec!["kernel", "policy"]);
        assert_eq!(plan.reused().count(), 1);
    }

    #[test]
    fn flash_plan_never_reuses_across_components() {
        // vm1's active bank holds content R; vm2 wants the very same bytes. Even
        // though that content is on the rig, vm2 must SHIP it — a component is
        // never sourced from another's bank (no cross-component data flow).
        let observed = tree(vec![(
            "vm1",
            entity("vm", vec![part("file", "rootfs", b"R")]),
        )]);
        let desired = tree(vec![(
            "vm2",
            entity("vm", vec![part("file", "rootfs", b"R")]),
        )]);

        let plan = flash_plan(&observed, &desired);
        assert_eq!(plan.parts.len(), 1);
        assert_eq!(plan.parts[0].entity, "vm2");
        assert_eq!(plan.parts[0].plan, PartPlan::Ship);
        assert_eq!(plan.ships().count(), 1);
        assert_eq!(plan.reused().count(), 0);
    }

    fn renamable() -> UpdateMode {
        UpdateMode {
            mode: "banked".into(),
            supports_rollback: true,
            dual_bank: true,
            reset_kind: "requires_ecu_reset".into(),
            rename_in_place: true,
        }
    }

    /// A desired vm1 labelled `2.0` and an observed vm1 that takes a rename, with
    /// the same content, showing `1.0` — the case each negative test perturbs.
    fn rename_pair() -> (Entity, Entity) {
        let mut desired = entity("vm", vec![part("file", "kernel", b"k")]);
        desired.version = Some("2.0".into());
        let mut observed = entity("vm", vec![part("file", "kernel", b"k")]);
        observed.installed_label = Some("1.0".into());
        observed.update_mode = Some(renamable());
        (desired, observed)
    }

    #[test]
    fn rename_detected_in_diff_and_assessment() {
        let (desired, observed) = rename_pair();
        assert!(needs_rename(&desired, &observed));
        let (obs, des) = (tree(vec![("vm1", observed)]), tree(vec![("vm1", desired)]));
        let d = diff(&obs, &des);
        assert!(d.parts.is_empty());
        assert_eq!(d.renamed, vec!["vm1"]);
        assert!(!d.is_empty());
        let a = assess_tree(&obs, &des);
        assert_eq!(a.outcome, AssessmentOutcome::Actionable);
        assert_eq!(a.components, vec!["vm1"]);
    }

    /// A disabled member the unit cannot answer for reads neither parts nor admin
    /// state: that is unknown, not agreement. Outside the release it is ignored.
    #[test]
    fn unreadable_component_is_converged_only_outside_the_release() {
        let mut unreadable = entity("vm", vec![]);
        unreadable.unreadable = Some("unavailable".into());
        let observed = tree(vec![("vm1", unreadable)]);

        let mut disabled = entity("vm", vec![part("file", "kernel", b"k")]);
        disabled.disabled = true;
        let a = assess_tree(&observed, &tree(vec![("vm1", disabled)]));
        assert_eq!(a.outcome, AssessmentOutcome::Actionable);
        assert_eq!(a.components, vec!["vm1"]);

        let a = assess_tree(&observed, &tree(vec![]));
        assert_eq!(a.outcome, AssessmentOutcome::ConvergedIgnoringDeviceOnly);
    }

    #[test]
    fn rename_needs_every_condition() {
        type Perturb = fn(&mut Entity, &mut Entity);
        let cases: Vec<(&str, Perturb)> = vec![
            ("label equal", |_, o| o.installed_label = Some("2.0".into())),
            ("target label none", |d, _| d.version = None),
            ("target label blank", |d, _| d.version = Some("  ".into())),
            ("observed label none", |_, o| o.installed_label = None),
            ("part differs", |_, o| {
                o.parts = vec![part("file", "kernel", b"x")]
            }),
            ("extra observed part", |_, o| {
                o.parts.push(part("file", "extra", b"e"))
            }),
            ("mode absent", |_, o| o.update_mode = None),
            ("banked, rename_in_place false", |_, o| {
                o.update_mode.as_mut().unwrap().rename_in_place = false
            }),
            ("banked, rename_in_place absent", |_, o| {
                o.update_mode = serde_json::from_str(
                    r#"{"update_mode":"banked","supports_rollback":true,"dual_bank":true}"#,
                )
                .unwrap()
            }),
            ("desired disabled", |d, _| d.disabled = true),
        ];
        for (name, perturb) in cases {
            let (mut desired, mut observed) = rename_pair();
            perturb(&mut desired, &mut observed);
            assert!(!needs_rename(&desired, &observed), "{name}");
            let d = diff(
                &tree(vec![("vm1", observed)]),
                &tree(vec![("vm1", desired)]),
            );
            assert!(d.renamed.is_empty(), "{name}");
        }
        // A differing part is reported as a part change, not a rename.
        let (desired, mut observed) = rename_pair();
        observed.parts = vec![part("file", "kernel", b"x")];
        let d = diff(
            &tree(vec![("vm1", observed)]),
            &tree(vec![("vm1", desired)]),
        );
        assert_eq!(d.parts.len(), 1);
        assert_eq!(d.parts[0].change, Change::Changed);
    }

    #[test]
    fn update_mode_without_rename_in_place_is_false() {
        let m: UpdateMode = serde_json::from_str(
            r#"{"update_mode":"banked","supports_rollback":true,"dual_bank":true,"reset_kind":"local"}"#,
        )
        .unwrap();
        assert!(!m.rename_in_place);
        assert!(m.dual_bank);
    }

    #[test]
    fn remapped_ids_stay_part_changes_while_rename_holds() {
        // Same digests under the unit's bank file name: the diff reports part
        // changes as before, but the digest rule still calls it a rename.
        let (desired, mut observed) = rename_pair();
        observed.parts = vec![part("file", "boot.img", b"k")];
        assert!(needs_rename(&desired, &observed));
        let d = diff(
            &tree(vec![("vm1", observed)]),
            &tree(vec![("vm1", desired)]),
        );
        assert!(d.renamed.is_empty());
        assert_eq!(d.parts.len(), 2);
    }

    #[test]
    fn tree_diff_without_renamed_deserialises_and_serialises_as_before() {
        let json = r#"{"entities_added":[],"entities_removed":[],"parts":[]}"#;
        let d: TreeDiff = serde_json::from_str(json).unwrap();
        assert!(d.renamed.is_empty() && d.is_empty());
        assert_eq!(serde_json::to_string(&d).unwrap(), json);
    }

    #[test]
    fn flash_plan_identical_is_noop() {
        let t = tree(vec![(
            "vm1",
            entity("vm", vec![part("file", "kernel", b"k")]),
        )]);
        let plan = flash_plan(&t, &t);
        assert!(plan.is_noop());
        assert_eq!(plan.ships().count(), 0);
        assert_eq!(plan.reused().count(), 1);
    }
}
