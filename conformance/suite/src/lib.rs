//! Conformance suite for `update-behaviour.md`: changes a unit only through
//! the `sumo-provision` binary and judges it only by its own reads of the
//! unit over SOVD `/v1` (§9).

pub mod cli;
pub mod hub;
pub mod reference;
pub mod target;
pub mod unit;
