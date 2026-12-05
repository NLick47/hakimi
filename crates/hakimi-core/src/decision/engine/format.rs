//! Compact, greppable renderings used by the diagnostics and the log lines.

use super::*;

/// Compact, greppable rendering of the configured TLS modes.
pub(super) fn format_modes(modes: &[TlsMode]) -> String {
    if modes.is_empty() {
        return "none".to_string();
    }
    modes
        .iter()
        .map(|mode| mode.as_str())
        .collect::<Vec<_>>()
        .join(",")
}
/// Compact rendering of the candidate set: `address:source` per entry.
///
/// The debug rendering of a candidate list is unreadable in a log file and
/// cannot be grepped, and the whole point of this line is to answer "which
/// addresses were even tried".
pub(super) fn format_candidates(candidates: &[Candidate]) -> String {
    if candidates.is_empty() {
        return "none".to_string();
    }
    candidates
        .iter()
        .map(|candidate| format!("{}:{}", candidate.ip, candidate.source.as_str()))
        .collect::<Vec<_>>()
        .join(",")
}
/// Compact rendering of one attempt: `mode@address#error:source[#sni]`.
///
/// The error is the part that decides what to do next (a black hole, a
/// filtered SNI, a bad certificate), so it has to be visible per attempt.
pub(super) fn format_attempt(attempt: &AttemptRecord) -> String {
    let error = attempt.error.map(|reason| reason.as_str()).unwrap_or("-");
    let sni = attempt
        .sni
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| format!("#{value}"))
        .unwrap_or_default();
    let elapsed = attempt
        .latency_ms
        .map(|ms| format!("({ms}ms)"))
        .unwrap_or_default();
    format!(
        "{}@{}#{}{}:{}{}",
        attempt.strategy.as_str(),
        attempt.ip,
        error,
        elapsed,
        attempt.source.as_str(),
        sni
    )
}
/// Compact rendering of the attempt trace: `mode@address:source#error`.
///
/// The error is the part that decides what to do next (a black hole, a
/// filtered SNI, a bad certificate), so it has to be visible per attempt.
pub(super) fn format_attempts(attempts: &[AttemptRecord]) -> String {
    if attempts.is_empty() {
        return "none".to_string();
    }
    attempts
        .iter()
        .map(format_attempt)
        .collect::<Vec<_>>()
        .join(",")
}
/// Render an optional value without the `Some(...)` noise.
pub(super) fn format_optional(value: Option<&str>) -> String {
    value.unwrap_or("none").to_string()
}
/// Compact rendering of a list of addresses.
///
/// The debug rendering of a list contains spaces, which makes the log line
/// impossible to parse field by field - and the addresses are the one thing
/// an operator has to be able to read off the line.
pub(super) fn format_ips(ips: &[std::net::IpAddr]) -> String {
    if ips.is_empty() {
        return "none".to_string();
    }
    ips.iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
