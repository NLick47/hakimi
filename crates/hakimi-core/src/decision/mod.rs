//! Connection decision engine.
//!
//! This module is split by responsibility:
//! - [`plan`]: plans and probe traits exchanged with the proxy
//! - [`cursor`]: the lazy candidate/mode state machine
//! - [`engine`]: routing, plan cache and score bookkeeping
//! - [`score`]: per-IP quality scores
//! - [`types`]: small internal candidate/DoH types
//! - [`verdict`]: whether an address answered within one discovery

mod cursor;
mod engine;
mod plan;
mod score;
mod state;
mod types;
mod verdict;

#[cfg(test)]
mod tests;

pub use cursor::{Route, RouteCursor};
pub use engine::DecisionEngine;
pub use plan::{ConnectPlan, DecisionOutcome, Prober};
pub(crate) use verdict::{cert_belongs_to_origin, AddressVerdicts, Admission};
