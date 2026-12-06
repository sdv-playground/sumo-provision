//! What the suite runs against. A target gives a test one fresh unit,
//! provisioned unless the test asks otherwise, plus the two things only the
//! target can do: cut the unit's power and make the releases.

use std::collections::BTreeMap;

use crate::cli::Env;
use crate::reference;

/// The releases the tests use, defined relative to each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// Every updatable member under one label.
    Base,
    /// Base with new content and new labels for `alpha` and `beta`.
    Next,
    /// Next's content with new labels for `alpha` and `beta` only.
    NextRenamed,
    /// Relative to base: new content and label for `alpha`, a new label only
    /// for `beta`.
    Mixed,
}

/// What a member must show once a release is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub label: String,
    /// Part name → sha256 hex.
    pub parts: BTreeMap<String, String>,
}

/// A release ready to install: its name and, per member, what it holds.
#[derive(Debug, Clone)]
pub struct ReleaseSpec {
    pub name: String,
    pub members: BTreeMap<String, Expected>,
}

/// One fresh unit and the hooks only its target can serve.
pub trait Target {
    /// Where the unit, the towers and the tool are.
    fn env(&self) -> &Env;
    /// Cut the unit's power and restore it; returns once it answers again.
    fn power_loss(&mut self);
    /// Make `release` available on the hub and say what it holds.
    ///
    /// Called when a test needs the release, not before: the hub keeps one
    /// label per component content (re-posting it relabels), so next-renamed
    /// relabels next and mixed relabels base's `beta` the moment they are made.
    fn make_release(&mut self, release: Release) -> ReleaseSpec;
}

/// The target for test `name`, its unit provisioned if `provisioned`, or
/// `None` (after saying why) when nothing is configured, so the test is
/// skipped. With `SUITE_REQUIRE` set a missing
/// target fails the test instead (CI).
pub fn for_test(name: &str, provisioned: bool) -> Option<Box<dyn Target>> {
    if std::env::var_os("SUITE_UNIT_URL").is_some() {
        panic!(
            "SUITE_UNIT_URL is set, but a hardware target is not available yet; \
             unset it to run against the reference node"
        );
    }
    match reference::Config::from_env() {
        Ok(config) => Some(Box::new(reference::ReferenceTarget::start(
            &config,
            name,
            provisioned,
        ))),
        Err(missing) if std::env::var_os("SUITE_REQUIRE").is_some() => {
            panic!("SUITE_REQUIRE is set, but the reference target is missing {missing}")
        }
        Err(missing) => {
            eprintln!(
                "[suite] {name}: SKIPPED — neither SUITE_UNIT_URL nor the reference target \
                 is configured (missing {missing}); see conformance/suite/README.md"
            );
            None
        }
    }
}
