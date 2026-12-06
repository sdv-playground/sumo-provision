//! The rules of `update-behaviour.md`, proven end to end: each test gets its
//! own fresh, provisioned unit, changes it only through `sumo-provision`, and
//! judges it only by its own reads of the unit (§9). A test whose expectation
//! the real system does not meet stays as the document states it and is marked
//! `#[ignore = "deviation: …"]`.

use std::time::Instant;

use conformance_suite::cli::{self, Run};
use conformance_suite::target::{self, Release, ReleaseSpec, Target};
use conformance_suite::unit::{Snapshot, Unit};

/// One test's unit and target, and its summary line at the end.
struct Case {
    name: &'static str,
    target: Box<dyn Target>,
    unit: Unit,
    started: Instant,
    restarts: Vec<usize>,
}

impl Case {
    /// `None` when no target is configured (the test is skipped).
    fn start(name: &'static str) -> Option<Self> {
        Self::start_with(name, true)
    }

    /// As [`Case::start`], with a unit that is not provisioned yet.
    fn start_unprovisioned(name: &'static str) -> Option<Self> {
        Self::start_with(name, false)
    }

    fn start_with(name: &'static str, provisioned: bool) -> Option<Self> {
        let started = Instant::now();
        let target = target::for_test(name, provisioned)?;
        let unit = Unit::connect(&target.env().unit_url);
        Some(Self {
            name,
            target,
            unit,
            started,
            restarts: Vec::new(),
        })
    }

    fn release(&mut self, release: Release) -> ReleaseSpec {
        self.target.make_release(release)
    }

    /// Run the tool against the unit; note its restarts for the summary.
    fn cli(&mut self, args: &[&str]) -> Run {
        let run = cli::run(self.target.env(), &self.unit, args);
        eprintln!(
            "[suite] {}: `{}` exit {:?}, restarts {}",
            self.name,
            args.join(" "),
            run.code,
            run.restarts()
        );
        self.restarts.push(run.restarts());
        run
    }

    /// Install `release` from where the unit is, committed; the test's start.
    fn install(&mut self, release: &ReleaseSpec) {
        self.cli(&["unit", "update", &release.name]).expect_ok();
        self.assert_on(release);
        assert_eq!(self.unit.update_state().phase, "Idle");
    }

    /// Every member of `release` shows its content and its label (§9).
    fn assert_on(&self, release: &ReleaseSpec) {
        for (member, expected) in &release.members {
            let installed = self.unit.installed(member);
            assert_eq!(
                installed.parts, expected.parts,
                "{member}: content of {}",
                release.name
            );
            assert_eq!(
                installed.label, expected.label,
                "{member}: label of {}",
                release.name
            );
        }
    }

    fn snapshot(&self) -> Snapshot {
        self.unit.snapshot()
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        eprintln!(
            "[suite] {}: {}, restarts per tool run {:?}, {:.1}s",
            self.name,
            if std::thread::panicking() {
                "FAILED"
            } else {
                "pass"
            },
            self.restarts,
            self.started.elapsed().as_secs_f64()
        );
    }
}

/// 1. A fresh unit takes release A: content and labels of A on every member,
///    one node restart, committed.
///
/// §4 (a first install puts everything into one campaign; singleshot steps,
/// then the banked step), §5 + rule 9 (the banked step owes one node restart;
/// `delta` owes none), §7 (commit → idle), rule 4 / §9 (labels shown verbatim).
#[test]
fn install() {
    let Some(mut case) = Case::start("install") else {
        return;
    };
    let a = case.release(Release::A);

    let run = case.cli(&["unit", "update", &a.name]).expect_ok();

    case.assert_on(&a);
    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 2. On A, an update to A again finds nothing to do: nothing written, no
///    restart, exit 0.
///
/// §3 (same digests, same label → no work), rule 1 (the run reads the unit),
/// rule 5 (no campaign, no change).
#[test]
fn nothing_to_do() {
    let Some(mut case) = Case::start("nothing_to_do") else {
        return;
    };
    let a = case.release(Release::A);
    case.install(&a);
    let before = case.snapshot();

    let run = case.cli(&["unit", "update", &a.name]).expect_ok();

    assert_eq!(run.restarts(), 0, "{run}");
    assert_eq!(case.snapshot(), before, "the unit's state changed\n{run}");
}

/// 3. On B, B-renamed renames `alpha` and `beta` in place: new labels, same
///    digests, no restart, committed.
///
/// §3 (same digests, another label → rename, manifest only, only to a member
/// that takes one), §8 (no restart; commit makes the new manifest the installed
/// one), §5 (a rename owes "none"; rule 9: nothing owed → nothing restarts).
#[test]
fn rename_only() {
    let Some(mut case) = Case::start("rename_only") else {
        return;
    };
    let b = case.release(Release::B);
    case.install(&b);
    let renamed = case.release(Release::BRenamed);

    let run = case.cli(&["unit", "update", &renamed.name]).expect_ok();

    case.assert_on(&renamed);
    for member in ["alpha", "beta"] {
        assert_eq!(
            renamed.members[member].parts, b.members[member].parts,
            "{member}: a rename keeps the content"
        );
        assert_ne!(renamed.members[member].label, b.members[member].label);
    }
    assert_eq!(run.restarts(), 0, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 4. On A, MIXED updates `alpha`'s content and renames `beta`: one restart,
///    one verdict.
///
/// §8 (renamed members ride along: the node restarts once for the others, the
/// one verdict settles all), rule 9, rule 7.
#[test]
fn mixed() {
    let Some(mut case) = Case::start("mixed") else {
        return;
    };
    let a = case.release(Release::A);
    case.install(&a);
    let mixed = case.release(Release::Mixed);

    let run = case.cli(&["unit", "update", &mixed.name]).expect_ok();

    case.assert_on(&mixed);
    assert_ne!(mixed.members["alpha"].parts, a.members["alpha"].parts);
    assert_eq!(mixed.members["beta"].parts, a.members["beta"].parts);
    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 5. On A, B left in trial: the unit is in trial for `alpha` and `beta`, runs
///    B, and refuses a new update without any change.
///
/// §6 (the unit runs the new content, shows the new labels, refuses a new
/// update), §7 (a run that finds a trial starts no campaign), §4 guard.
#[test]
fn trial_left_open() {
    let Some(mut case) = Case::start("trial_left_open") else {
        return;
    };
    let a = case.release(Release::A);
    case.install(&a);
    let b = case.release(Release::B);

    case.cli(&["unit", "update", &b.name, "--trial"])
        .expect_ok();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&b);
    let before = case.snapshot();

    let refused = case.cli(&["unit", "update", &a.name]);

    assert!(!refused.ok(), "a new update during a trial: {refused}");
    assert_eq!(refused.restarts(), 0, "{refused}");
    assert_eq!(case.snapshot(), before, "the refused run changed the unit");
}

/// 6. On A, B in trial, then rolled back: A's content and labels again, idle,
///    and the restart the rollback owes was taken.
///
/// §7 (rollback returns every member to its previous content and label; idle
/// after), rule 4 (the label belongs to the content in effect), §10 (on `/v1`
/// a content rollback owes a node restart and the orchestrator takes it).
#[test]
fn rollback() {
    let Some(mut case) = Case::start("rollback") else {
        return;
    };
    let a = case.release(Release::A);
    case.install(&a);
    let b = case.release(Release::B);
    let trial = case
        .cli(&["unit", "update", &b.name, "--trial"])
        .expect_ok();
    assert_eq!(trial.restarts(), 1, "{trial}");

    let run = case.cli(&["unit", "rollback"]).expect_ok();

    assert_eq!(run.restarts(), 1, "{run}");
    case.assert_on(&a);
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 7. On A, B in trial, then the power is cut: still in trial for the same
///    members, running B; a commit then settles it on B.
///
/// Rule 6 and §6 (a trial survives power loss with the same members and
/// labels; only a verdict ends it), §7 (commit makes every member permanent;
/// idle after).
#[test]
fn trial_survives_power_loss() {
    let Some(mut case) = Case::start("trial_survives_power_loss") else {
        return;
    };
    let a = case.release(Release::A);
    case.install(&a);
    let b = case.release(Release::B);
    case.cli(&["unit", "update", &b.name, "--trial"])
        .expect_ok();
    let in_trial = case.unit.update_state();

    case.target.power_loss();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, in_trial.members, "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&b);

    case.cli(&["unit", "commit"]).expect_ok();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    case.assert_on(&b);
}

/// 8. A fresh unit is provisioned by `unit provision`: it states itself
///    provisioned after one node restart, under the same identification.
///
/// §5 (activating a new key store is always a node restart), §9 (proven by
/// reads: the boot id, `x-identification`, and the unit's own provisioned
/// statement, `hsm` `keys`).
#[test]
fn provision() {
    let Some(mut case) = Case::start_unprovisioned("provision") else {
        return;
    };
    assert!(
        !case.unit.provisioned(),
        "a fresh unit states itself provisioned"
    );
    let id = case.unit.identification();

    let run = case.cli(&["unit", "provision"]).expect_ok();

    assert!(case.unit.provisioned(), "{run}");
    assert_eq!(run.restarts(), 1, "{run}");
    assert_eq!(case.unit.identification(), id, "{run}");
}

/// 9. On a provisioned unit, `unit provision` is refused without any change:
///    exit non-zero, no restart, every read unchanged.
///
/// Rule 1 (the run reads the unit and finds it provisioned), §9 (proven by
/// reads before and after: no witness changes).
#[test]
fn provision_refused_when_provisioned() {
    let Some(mut case) = Case::start("provision_refused_when_provisioned") else {
        return;
    };
    let before = case.snapshot();
    assert!(before.provisioned, "{before:?}");

    let refused = case.cli(&["unit", "provision"]);

    assert!(!refused.ok(), "provisioning a provisioned unit: {refused}");
    assert_eq!(refused.restarts(), 0, "{refused}");
    assert_eq!(case.snapshot(), before, "the refused run changed the unit");
}
