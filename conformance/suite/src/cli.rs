//! Driving the unit: `sumo-provision` as a subprocess, with the unit's boot id
//! polled while it runs, so two restarts cannot hide as one.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::unit::Unit;

/// Generous, finite: a whole campaign on a debug build.
const CLI_TIMEOUT: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(25);

/// Where the suite finds the unit, the towers and the tool.
#[derive(Debug, Clone)]
pub struct Env {
    pub unit_url: String,
    pub hub_url: String,
    pub ca_url: String,
    /// The `sumo-provision` binary.
    pub cli: PathBuf,
}

/// One finished run of the tool.
#[derive(Debug)]
pub struct Run {
    pub args: Vec<String>,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// The boot ids seen, in order, each once per boot: before, while, after.
    pub boots: Vec<String>,
}

impl Run {
    /// Node restarts observed during the run: boot id changes.
    pub fn restarts(&self) -> usize {
        self.boots.len() - 1
    }

    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// Panic with the run's output unless it exited 0.
    pub fn expect_ok(self) -> Self {
        assert!(self.ok(), "{self}");
        self
    }
}

impl std::fmt::Display for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sumo-provision {}: exit {:?}, boots {:?}\n--- stdout\n{}--- stderr\n{}",
            self.args.join(" "),
            self.code,
            self.boots,
            self.stdout,
            self.stderr
        )
    }
}

/// Run `sumo-provision args…` against `env`, polling `unit`'s boot id until it
/// exits, and once more after (waiting for the unit to answer).
pub fn run(env: &Env, unit: &Unit, args: &[&str]) -> Run {
    let mut boots = vec![unit.boot_id()];
    let mut child = Command::new(&env.cli)
        .args(args)
        .env("SUMO_UNIT_URL", &env.unit_url)
        .env("SUMO_HUB_URL", &env.hub_url)
        .env("SUMO_CA_URL", &env.ca_url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {}: {e}", env.cli.display()));
    let drain = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            s
        })
    };
    let stdout = drain(Box::new(child.stdout.take().expect("stdout")));
    let stderr = drain(Box::new(child.stderr.take().expect("stderr")));
    let mut see = |id: Option<String>| {
        if let Some(id) = id {
            if boots.last() != Some(&id) {
                boots.push(id);
            }
        }
    };
    let deadline = Instant::now() + CLI_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "sumo-provision {} did not finish within {CLI_TIMEOUT:?}",
                args.join(" ")
            );
        }
        see(unit.try_boot_id());
        std::thread::sleep(POLL);
    };
    see(Some(unit.await_boot(None)));
    Run {
        args: args.iter().map(|a| a.to_string()).collect(),
        code: status.code(),
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
        boots,
    }
}
