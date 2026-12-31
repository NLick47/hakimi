//! Android-only TUN proxy with ClientHello SNI fragmentation.
//!
//! Kept out of `hakimi-core` so smoltcp never enters desktop builds.

#[cfg(any(target_os = "android", test))]
mod client_hello;
#[cfg(any(target_os = "android", test))]
mod decoy;
#[cfg(any(target_os = "android", test))]
mod fragment;
#[cfg(any(target_os = "android", test))]
mod gate;
#[cfg(any(target_os = "android", test))]
mod planner;
mod stats;
#[cfg(any(target_os = "android", test))]
mod wait_ack;

#[cfg(any(target_os = "android", test))]
mod engine;
#[cfg(target_os = "android")]
mod session;
#[cfg(not(target_os = "android"))]
mod session_stub;

#[cfg(target_os = "android")]
pub use session::TunSession;
#[cfg(not(target_os = "android"))]
pub use session_stub::TunSession;
pub use stats::{TunStats, TunStatsSnapshot};

#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod planner_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
#[cfg(test)]
mod transparency_test;
