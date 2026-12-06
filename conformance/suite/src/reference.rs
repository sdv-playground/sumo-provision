//! The reference target: the suite starts the towers (shared by the tests of
//! one run) and one reference node per test, provisions the node with
//! `sumo-provision unit provision`, and publishes the releases itself.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use sqlx::{Connection, Executor};
use tempfile::TempDir;

use crate::cli::{self, Env};
use crate::hub::Hub;
use crate::target::{Expected, Release, ReleaseSpec, Target};
use crate::unit::Unit;

/// The reference node's updatable members.
const MEMBERS: [&str; 4] = ["alpha", "beta", "gamma", "delta"];
/// The parts each member's content has.
const PARTS: [&str; 2] = ["image-1", "image-2"];
/// Long enough for a tower to run its migrations on a debug build.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// The reference target's parameters, from the environment.
pub struct Config {
    cli: PathBuf,
    node_bin: PathBuf,
    ca_bin: PathBuf,
    hub_bin: PathBuf,
    /// A Postgres server URL with create-database rights.
    database_url: String,
}

impl Config {
    /// Read the parameters; `Err` names the ones missing.
    pub fn from_env() -> Result<Self, String> {
        let names = [
            "SUITE_CLI",
            "SUITE_REFERENCE_NODE",
            "SUITE_CA_BIN",
            "SUITE_HUB_BIN",
            "SUITE_DATABASE_URL",
        ];
        let values: Vec<Option<String>> = names.iter().map(|n| std::env::var(n).ok()).collect();
        let missing: Vec<&str> = names
            .iter()
            .zip(&values)
            .filter(|(_, v)| v.is_none())
            .map(|(n, _)| *n)
            .collect();
        if !missing.is_empty() {
            return Err(missing.join(", "));
        }
        let mut v = values.into_iter().map(Option::unwrap);
        let mut next = || v.next().unwrap();
        Ok(Self {
            cli: next().into(),
            node_bin: next().into(),
            ca_bin: next().into(),
            hub_bin: next().into(),
            database_url: next(),
        })
    }
}

/// A child process, killed when dropped. Its stderr goes to `log`; the tail is
/// printed when it is dropped during a panic.
struct Proc {
    child: Child,
    log: PathBuf,
}

impl Proc {
    fn spawn(cmd: &mut Command, log: &Path) -> Self {
        let out = File::create(log).expect("log file");
        let child = cmd
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("log file"))
            .stderr(out)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}"));
        Self {
            child,
            log: log.to_path_buf(),
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Poll `url` until it answers 2xx; panics if the process exits first.
    fn await_http(&mut self, url: &str) {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("http client");
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                panic!("{} exited: {status}\n{}", self.log.display(), self.tail());
            }
            if http.get(url).send().is_ok_and(|r| r.status().is_success()) {
                return;
            }
            assert!(Instant::now() < deadline, "{url} did not answer");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn tail(&self) -> String {
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
        if std::thread::panicking() {
            eprintln!("--- tail of {}\n{}", self.log.display(), self.tail());
        }
    }
}

/// A database on the configured server, dropped when this is dropped.
struct Database {
    server: String,
    name: String,
}

impl Database {
    fn create(server: &str, name: &str) -> Self {
        admin(server, &format!("CREATE DATABASE \"{name}\""));
        Self {
            server: server.to_string(),
            name: name.to_string(),
        }
    }

    fn url(&self) -> String {
        with_database(&self.server, &self.name)
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        admin(
            &self.server,
            &format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.name),
        );
    }
}

/// Run one statement on the server's own database.
fn admin(server: &str, sql: &str) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let mut conn = sqlx::PgConnection::connect(server)
            .await
            .unwrap_or_else(|e| panic!("connect to SUITE_DATABASE_URL: {e}"));
        conn.execute(sql)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        let _ = conn.close().await;
    });
}

/// `url` with its database path replaced by `name`.
fn with_database(url: &str, name: &str) -> String {
    let (head, query) = match url.split_once('?') {
        Some((h, q)) => (h, format!("?{q}")),
        None => (url, String::new()),
    };
    let authority = head.find("://").map_or(0, |i| i + 3);
    let base = match head[authority..].find('/') {
        Some(i) => &head[..authority + i],
        None => head,
    };
    format!("{base}/{name}{query}")
}

/// The towers, shared by the tests of one run while any of them holds them.
/// Fields drop in order: processes, then their databases, then their files.
struct Towers {
    _ca: Proc,
    _hub: Proc,
    _dbs: [Database; 2],
    _dir: TempDir,
    ca_url: String,
    hub_url: String,
}

static TOWERS: Mutex<Weak<Towers>> = Mutex::new(Weak::new());

impl Towers {
    fn shared(config: &Config) -> Arc<Self> {
        let mut slot = TOWERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(towers) = slot.upgrade() {
            return towers;
        }
        let towers = Arc::new(Self::start(config));
        *slot = Arc::downgrade(&towers);
        towers
    }

    fn start(config: &Config) -> Self {
        let dir = temp_dir("suite-towers-");
        let tag = unique("towers");
        let dbs = [
            Database::create(&config.database_url, &format!("suite_{tag}_ca")),
            Database::create(&config.database_url, &format!("suite_{tag}_hub")),
        ];
        let (ca_bind, hub_bind) = (free_addr(), free_addr());
        let key = |name: &str| dir.path().join(name);
        let mut ca = Proc::spawn(
            Command::new(&config.ca_bin)
                .current_dir(dir.path())
                .env("SUMO_CA_BIND", &ca_bind)
                .env("DATABASE_URL", dbs[0].url())
                .env("SUMO_CA_KEY", key("ca-authority.key"))
                .env("SUMO_CA_CERT", key("ca-cert.der"))
                .env("SUMO_IDENTITY_KEY", key("identity.key"))
                .env("SUMO_IDENTITY_CERT", key("identity-cert.der"))
                .env("SUMO_DELEGATION_KEY", key("delegation.key"))
                .env("SUMO_DELEGATION_CERT", key("delegation-cert.der")),
            &key("ca.log"),
        );
        let mut hub = Proc::spawn(
            Command::new(&config.hub_bin)
                .current_dir(dir.path())
                .env("SUMO_HUB_BIND", &hub_bind)
                .env("DATABASE_URL", dbs[1].url())
                .env("SUMO_HUB_BLOB_DIR", key("blobs"))
                .env("SUMO_HUB_SIGNING_KEY", key("sw-authority.key")),
            &key("hub.log"),
        );
        let (ca_url, hub_url) = (format!("http://{ca_bind}"), format!("http://{hub_bind}"));
        ca.await_http(&format!("{ca_url}/healthz"));
        hub.await_http(&format!("{hub_url}/healthz"));
        Self {
            _ca: ca,
            _hub: hub,
            _dbs: dbs,
            _dir: dir,
            ca_url,
            hub_url,
        }
    }
}

/// One fresh reference node on the shared towers.
pub struct ReferenceTarget {
    node: Proc,
    node_cmd: Vec<String>,
    node_bin: PathBuf,
    unit: Unit,
    env: Env,
    hub: Hub,
    /// Makes this test's channels, labels and content its own.
    tag: String,
    update_target: (String, String),
    dir: TempDir,
    _towers: Arc<Towers>,
}

impl ReferenceTarget {
    /// Start a factory-fresh node for test `name`; provision it if `provisioned`.
    pub fn start(config: &Config, name: &str, provisioned: bool) -> Self {
        let towers = Towers::shared(config);
        let tag = unique(name);
        let dir = temp_dir("suite-node-");
        let bind = free_addr();
        let node_cmd = vec![
            "--state".to_string(),
            dir.path().join("state").display().to_string(),
            "--bind".to_string(),
            bind.clone(),
            "--identification".to_string(),
            format!("suite-{tag}"),
        ];
        let mut node = spawn_node(&config.node_bin, &node_cmd, dir.path());
        let unit_url = format!("http://{bind}");
        node.await_http(&format!("{unit_url}/v1/components"));
        let unit = Unit::connect(&unit_url);
        let env = Env {
            unit_url,
            hub_url: towers.hub_url.clone(),
            ca_url: towers.ca_url.clone(),
            cli: config.cli.clone(),
        };
        if provisioned {
            provision(&env, &unit);
        }
        let update_target = unit.update_target();
        Self {
            node,
            node_cmd,
            node_bin: config.node_bin.clone(),
            unit,
            hub: Hub::new(&env.hub_url),
            env,
            tag,
            update_target,
            dir,
            _towers: towers,
        }
    }

    /// The content of one part of `member` in content variant `variant`.
    fn content(&self, member: &str, part: &str, variant: &str) -> Vec<u8> {
        format!("{member} {part} {variant} {}\n", self.tag).into_bytes()
    }

    fn label(&self, name: &str) -> String {
        format!("{name}.{}", self.tag)
    }
}

impl Target for ReferenceTarget {
    fn env(&self) -> &Env {
        &self.env
    }

    /// SIGKILL, then the same command line on the same state directory.
    fn power_loss(&mut self) {
        let before = self.unit.boot_id();
        self.node.kill();
        self.node = spawn_node(&self.node_bin, &self.node_cmd, self.dir.path());
        self.unit.await_boot(Some(&before));
    }

    fn make_release(&mut self, release: Release) -> ReleaseSpec {
        let (base, next, renamed, mixed) = (
            self.label("base"),
            self.label("next"),
            self.label("next-renamed"),
            self.label("mixed"),
        );
        // Per member: (content variant, label).
        let (suffix, version, plan): (&str, &str, [(&str, &str); 4]) = match release {
            Release::Base => (
                "base",
                &base,
                [
                    ("base", &base),
                    ("base", &base),
                    ("base", &base),
                    ("base", &base),
                ],
            ),
            Release::Next => (
                "next",
                &next,
                [
                    ("next", &next),
                    ("next", &next),
                    ("base", &base),
                    ("base", &base),
                ],
            ),
            Release::NextRenamed => (
                "next-renamed",
                &renamed,
                [
                    ("next", &renamed),
                    ("next", &renamed),
                    ("base", &base),
                    ("base", &base),
                ],
            ),
            Release::Mixed => (
                "mixed",
                &mixed,
                [
                    ("mixed", &mixed),
                    ("base", &mixed),
                    ("base", &base),
                    ("base", &base),
                ],
            ),
        };
        let mut ids = Vec::new();
        let mut members = BTreeMap::new();
        for (member, (variant, label)) in MEMBERS.iter().zip(plan) {
            let mut parts = Vec::new();
            let mut expected = BTreeMap::new();
            for part in PARTS {
                let content = self.content(member, part, variant);
                let digest = self.hub.publish_artifact(&content);
                expected.insert(part.to_string(), hex::encode(Sha256::digest(&content)));
                parts.push((part.to_string(), digest));
            }
            ids.push(self.hub.component_release(member, label, &parts));
            members.insert(
                member.to_string(),
                Expected {
                    label: label.to_string(),
                    parts: expected,
                },
            );
        }
        let name = format!("suite-{}-{suffix}", self.tag);
        let vehicle = self.hub.vehicle_release(&name, version, &ids);
        let (device, architecture) = &self.update_target;
        self.hub
            .channel_target(&name, device, architecture, vehicle);
        ReleaseSpec { name, members }
    }
}

fn spawn_node(bin: &Path, args: &[String], dir: &Path) -> Proc {
    Proc::spawn(
        Command::new(bin).args(args).env("RUST_LOG", "info"),
        &dir.join("node.log"),
    )
}

/// Provision a fresh node with `unit provision`: its key store receives the
/// hub's software authority and takes effect at the one node restart the
/// install owes (§5). Judged by the suite's own read: the unit states itself
/// provisioned.
fn provision(env: &Env, unit: &Unit) {
    let run = cli::run(env, unit, &["unit", "provision"]).expect_ok();
    assert_eq!(run.restarts(), 1, "provisioning\n{run}");
    assert!(
        unit.provisioned(),
        "provisioning: not provisioned after\n{run}"
    );
}

fn temp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("temp dir")
}

fn free_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    listener.local_addr().expect("local addr").to_string()
}

/// A short tag unique to this process, this moment and `seed`.
fn unique(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let digest = Sha256::digest(format!("{seed} {} {nanos}", std::process::id()));
    hex::encode(&digest[..4])
}
