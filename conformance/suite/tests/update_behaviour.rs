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

/// 1. A fresh unit takes release base: content and labels of base on every
///    member, one node restart, committed.
///
/// §4 (a first install puts everything into one campaign; singleshot steps,
/// then the banked step), §5 + rule 9 (the banked step owes one node restart;
/// `delta` owes none), §7 (commit → idle), rule 4 / §9 (labels shown verbatim).
#[test]
fn install() {
    let Some(mut case) = Case::start("install") else {
        return;
    };
    let base = case.release(Release::Base);

    let run = case.cli(&["unit", "update", &base.name]).expect_ok();

    case.assert_on(&base);
    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 2. On base, an update to base again finds nothing to do: nothing written,
///    no restart, exit 0.
///
/// §3 (same digests, same label → no work), rule 1 (the run reads the unit),
/// rule 5 (no campaign, no change).
#[test]
fn nothing_to_do() {
    let Some(mut case) = Case::start("nothing_to_do") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let before = case.snapshot();

    let run = case.cli(&["unit", "update", &base.name]).expect_ok();

    assert_eq!(run.restarts(), 0, "{run}");
    assert_eq!(case.snapshot(), before, "the unit's state changed\n{run}");
}

/// 3. On next, next-renamed renames `alpha` and `beta` in place: new labels,
///    same digests, no restart, committed.
///
/// §3 (same digests, another label → rename, manifest only, only to a member
/// that takes one), §8 (no restart; commit makes the new manifest the installed
/// one), §5 (a rename owes "none"; rule 9: nothing owed → nothing restarts).
#[test]
fn rename_only() {
    let Some(mut case) = Case::start("rename_only") else {
        return;
    };
    let next = case.release(Release::Next);
    case.install(&next);
    let renamed = case.release(Release::NextRenamed);

    let run = case.cli(&["unit", "update", &renamed.name]).expect_ok();

    case.assert_on(&renamed);
    for member in ["alpha", "beta"] {
        assert_eq!(
            renamed.members[member].parts, next.members[member].parts,
            "{member}: a rename keeps the content"
        );
        assert_ne!(renamed.members[member].label, next.members[member].label);
    }
    assert_eq!(run.restarts(), 0, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 4. On base, mixed updates `alpha`'s content and renames `beta`: one restart,
///    one verdict.
///
/// §8 (renamed members ride along: the node restarts once for the others, the
/// one verdict settles all), rule 9, rule 7.
#[test]
fn mixed() {
    let Some(mut case) = Case::start("mixed") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let mixed = case.release(Release::Mixed);

    let run = case.cli(&["unit", "update", &mixed.name]).expect_ok();

    case.assert_on(&mixed);
    assert_ne!(mixed.members["alpha"].parts, base.members["alpha"].parts);
    assert_eq!(mixed.members["beta"].parts, base.members["beta"].parts);
    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 5. On base, next left in trial: the unit is in trial for `alpha` and
///    `beta`, runs next, and refuses a new update without any change.
///
/// §6 (the unit runs the new content, shows the new labels, refuses a new
/// update), §7 (a run that finds a trial starts no campaign), §4 guard.
#[test]
fn trial_left_open() {
    let Some(mut case) = Case::start("trial_left_open") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let next = case.release(Release::Next);

    case.cli(&["unit", "update", &next.name, "--trial"])
        .expect_ok();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&next);
    let before = case.snapshot();

    let refused = case.cli(&["unit", "update", &base.name]);

    assert!(!refused.ok(), "a new update during a trial: {refused}");
    assert_eq!(refused.restarts(), 0, "{refused}");
    assert_eq!(case.snapshot(), before, "the refused run changed the unit");
}

/// 6. On base, next in trial, then rolled back: base's content and labels
///    again, idle, and the restart the rollback owes was taken.
///
/// §7 (rollback returns every member to its previous content and label; idle
/// after), rule 4 (the label belongs to the content in effect), §10 (on `/v1`
/// a content rollback owes a node restart and the orchestrator takes it).
#[test]
fn rollback() {
    let Some(mut case) = Case::start("rollback") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let next = case.release(Release::Next);
    let trial = case
        .cli(&["unit", "update", &next.name, "--trial"])
        .expect_ok();
    assert_eq!(trial.restarts(), 1, "{trial}");

    let run = case.cli(&["unit", "rollback"]).expect_ok();

    assert_eq!(run.restarts(), 1, "{run}");
    case.assert_on(&base);
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
}

/// 7. On base, next in trial, then the power is cut: still in trial for the
///    same members, running next; a commit then settles it on next.
///
/// Rule 6 and §6 (a trial survives power loss with the same members and
/// labels; only a verdict ends it), §7 (commit makes every member permanent;
/// idle after).
#[test]
fn trial_survives_power_loss() {
    let Some(mut case) = Case::start("trial_survives_power_loss") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let next = case.release(Release::Next);
    case.cli(&["unit", "update", &next.name, "--trial"])
        .expect_ok();
    let in_trial = case.unit.update_state();

    case.target.power_loss();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, in_trial.members, "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&next);

    case.cli(&["unit", "commit"]).expect_ok();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    case.assert_on(&next);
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

/// On base, next in trial, then rolled back with the restart it owes left
/// open: the start of tests 10 to 12. Asserts the rollback itself: exit 0, no
/// restart, and the node states the restart it owes, for the trial's members.
///
/// §10 (on `/v1` the update state reads `RebootPending` with restart reason
/// `rollback`; `unit rollback --no-restart` leaves the restart), §9 (the
/// restart reason is read while the phase is `RebootPending`).
fn rollback_owing_restart(case: &mut Case) -> (ReleaseSpec, ReleaseSpec) {
    let base = case.release(Release::Base);
    case.install(&base);
    let next = case.release(Release::Next);
    case.cli(&["unit", "update", &next.name, "--trial"])
        .expect_ok();
    let in_trial = case.unit.update_state();

    let run = case.cli(&["unit", "rollback", "--no-restart"]).expect_ok();

    assert_eq!(run.restarts(), 0, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "RebootPending", "{:?}", state.raw);
    assert_eq!(
        state.reboot_reason.as_deref(),
        Some("rollback"),
        "{:?}",
        state.raw
    );
    assert_eq!(state.members, in_trial.members, "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    (base, next)
}

/// 10. On base, next in trial, rolled back without the restart: the node owes
///     it and already shows base; `unit restart` gives it, and the unit is
///     idle on base.
///
/// §10 (on `/v1` a content rollback owes a node restart; "after a rollback the
/// unit reports the previous bank as active at once, but keeps running the
/// trial content until its next restart"; `unit rollback --no-restart`, then
/// `unit restart`), §7 (rollback returns every member to its previous content
/// and label; idle after).
#[test]
fn rollback_without_restart() {
    let Some(mut case) = Case::start("rollback_without_restart") else {
        return;
    };
    let (base, _) = rollback_owing_restart(&mut case);
    // Until the restart the unit shows what it reports, the previous content
    // and labels (§10), not the trial content it still runs. Rule 4 asks the
    // shown label to belong to the content in effect; for this interval §10 is
    // the document's own statement of what a unit shows.
    case.assert_on(&base);

    let run = case.cli(&["unit", "restart"]).expect_ok();

    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    case.assert_on(&base);
}

/// 11. On base, next in trial, rolled back without the restart: an update to
///     next is refused without any change; the open session stays open until
///     the restart.
///
/// §4 guard and §7 (a run that finds an open update starts no campaign; "after
/// either one the unit is idle and accepts a new campaign", and on `/v1` the
/// rollback leaves the node `RebootPending`, not idle, until the restart it
/// owes, §10). The update goes to next, not base: the unit already shows
/// base (§10), so base would be nothing to do (§3) and prove nothing about the
/// guard.
#[test]
fn rollback_owed_restart_refuses_new_update() {
    let Some(mut case) = Case::start("rollback_owed_restart_refuses_new_update") else {
        return;
    };
    let (_, next) = rollback_owing_restart(&mut case);
    let before = case.snapshot();

    let refused = case.cli(&["unit", "update", &next.name]);

    assert!(
        !refused.ok(),
        "a new update while a restart is owed: {refused}"
    );
    assert_eq!(refused.restarts(), 0, "{refused}");
    assert_eq!(case.snapshot(), before, "the refused run changed the unit");
}

/// 12. On base, next in trial, rolled back without the restart, then the power
///     is cut: the node booting again is the restart the rollback owed; the
///     unit is idle on base.
///
/// §10 (the unit keeps running the trial content "until its next restart"),
/// rule 4 (the label survives a power loss and a rollback and belongs to the
/// content in effect), §7 (rollback returns every member to its previous
/// content and label; idle after).
#[test]
fn rollback_owed_restart_survives_power_loss() {
    let Some(mut case) = Case::start("rollback_owed_restart_survives_power_loss") else {
        return;
    };
    let (base, _) = rollback_owing_restart(&mut case);

    case.target.power_loss();

    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    case.assert_on(&base);
}

/// 13. On base, next in trial, then committed: no restart, idle on next.
///
/// §7 (commit makes every member of the trial permanent; idle after), §5 (only
/// an activation owes a restart; §10: of the verdicts only a rollback does).
#[test]
fn commit_after_trial() {
    let Some(mut case) = Case::start("commit_after_trial") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let next = case.release(Release::Next);
    case.cli(&["unit", "update", &next.name, "--trial"])
        .expect_ok();

    let run = case.cli(&["unit", "commit"]).expect_ok();

    assert_eq!(run.restarts(), 0, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    case.assert_on(&next);
}

/// 14. On next, next-renamed in trial, then rolled back: the renames owe
///     nothing, so no restart; idle at once on next's content and labels.
///
/// §8 (a rename owes no restart; it is in trial until the node verdict and the
/// unit shows the new label meanwhile; "Rollback removes it; the unit shows the
/// old label again"), §7 ("A rollback of renames alone owes nothing: the unit
/// is idle at once").
#[test]
fn rename_rollback() {
    let Some(mut case) = Case::start("rename_rollback") else {
        return;
    };
    let next = case.release(Release::Next);
    case.install(&next);
    let renamed = case.release(Release::NextRenamed);
    let trial = case
        .cli(&["unit", "update", &renamed.name, "--trial"])
        .expect_ok();
    // §8: a rename owes no restart and is in trial, showing the new label.
    assert_eq!(trial.restarts(), 0, "{trial}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&renamed);

    let run = case.cli(&["unit", "rollback"]).expect_ok();

    // §7: a rollback of renames alone owes nothing; idle at once, no
    // `RebootPending` in between.
    assert_eq!(run.restarts(), 0, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    // §8: the unit shows the old label again, on the same content.
    case.assert_on(&next);
}

/// 15. On base, mixed in trial, then rolled back: one node restart for the
///     content member, then idle, and every member, the changed one and the
///     renamed one, shows base's content and label again.
///
/// §8 (in a campaign with content updates the renamed members ride along: the
/// node restarts once for the others, and the one verdict settles all; a
/// rollback removes the rename), §7 (rollback returns every member to its
/// previous content and label; a rollback of content owes the node a restart,
/// after which the unit is idle), §10 (on `/v1` the orchestrator takes that
/// restart).
#[test]
fn mixed_rollback() {
    let Some(mut case) = Case::start("mixed_rollback") else {
        return;
    };
    let base = case.release(Release::Base);
    case.install(&base);
    let mixed = case.release(Release::Mixed);
    // Relative to base, mixed changes `alpha`'s content and label and renames
    // `beta` (same content, new label); `gamma` and `delta` stay as they are.
    assert_ne!(mixed.members["alpha"].parts, base.members["alpha"].parts);
    assert_eq!(mixed.members["beta"].parts, base.members["beta"].parts);
    assert_ne!(mixed.members["beta"].label, base.members["beta"].label);
    let trial = case
        .cli(&["unit", "update", &mixed.name, "--trial"])
        .expect_ok();
    // §8: one node restart for the content member; both members in the trial.
    assert_eq!(trial.restarts(), 1, "{trial}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Trial", "{:?}", state.raw);
    assert_eq!(state.members, ["alpha", "beta"], "{:?}", state.raw);
    case.assert_on(&mixed);

    let run = case.cli(&["unit", "rollback"]).expect_ok();

    // §7 and §10: the content rollback owes the node a restart; it is taken.
    assert_eq!(run.restarts(), 1, "{run}");
    let state = case.unit.update_state();
    assert_eq!(state.phase, "Idle", "{:?}", state.raw);
    // §7 and §8: the one verdict settles all; `alpha` has base's content and
    // label again, `beta` base's label.
    case.assert_on(&base);
}
