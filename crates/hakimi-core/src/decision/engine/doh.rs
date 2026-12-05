//! DoH expansion and the post-timeout escalation, kept off the success path.

use super::*;

impl DecisionEngine {
    pub(in crate::decision) async fn expand_doh(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
    ) -> DohExpansion {
        let started = std::time::Instant::now();
        let result = self.resolver.doh_ips(domain).await;
        self.absorb_doh_result(domain, candidates, limit, result, started, "doh expansion")
    }
    /// Last resort after every candidate failed with a TCP timeout: bypass the
    /// cache that produced those addresses and ask for a second source.
    pub(in crate::decision) async fn expand_doh_after_timeouts(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
    ) -> DohExpansion {
        if !self.observations.claim_escalation(domain) {
            tracing::debug!(
                domain,
                "skipped the post-timeout DoH lookup: this domain had one recently"
            );
            return DohExpansion::default();
        }
        let started = std::time::Instant::now();
        // A full sweep walks every healthy endpoint. Bound it by the same
        // resolver budget a normal lookup uses instead of a fixed short timer:
        // the point of the escalation is to reach a source the first lookup
        // never asked.
        let budget =
            crate::resolver::doh_lookup_budget(self.config.snapshot().catalogs.timeout_secs);
        let result =
            match tokio::time::timeout(budget, self.resolver.doh_ips_full_sweep(domain)).await {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!(
                    "post-timeout DoH sweep exceeded {} ms",
                    budget.as_millis()
                )),
            };
        self.absorb_doh_result(
            domain,
            candidates,
            limit,
            result,
            started,
            "post-timeout doh expansion",
        )
    }
    fn absorb_doh_result(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
        result: anyhow::Result<DohResolution>,
        started: std::time::Instant,
        label: &str,
    ) -> DohExpansion {
        match result {
            Ok(DohResolution {
                ips,
                source,
                endpoint,
                stale,
                ..
            }) => {
                let elapsed = started.elapsed().as_millis() as u64;
                let candidate_source = if stale {
                    IpSource::DohCache
                } else {
                    IpSource::Doh
                };
                let before = candidates.len();
                for ip in ips.iter().copied() {
                    if candidates.len() >= limit {
                        break;
                    }
                    // The list is bounded (the initial cap plus at most one
                    // DoH fallback wave), so a linear scan replaces the
                    // per-cursor hash set.
                    if !candidates.iter().any(|candidate| candidate.ip == ip)
                        && !self.ip_rejected(domain, ip)
                    {
                        candidates.push(Candidate {
                            ip,
                            source: candidate_source,
                        });
                    }
                }
                // DoH is the expensive fallback: its cost and yield decide
                // whether the catalog needs better coverage. The answer itself
                // is logged too: "DoH added nothing" and "DoH answered with
                // the address that is already black-holed" need different
                // fixes, and only the raw IPs tell them apart.
                //
                // A cached answer cannot be slow by itself: its elapsed time is
                // the wait on the resolver's single-flight lock while another
                // request ran the real query, so it never belongs on the
                // was-slow path.
                if elapsed > 1000 && !matches!(source, DohSource::Cache) {
                    tracing::warn!(
                        domain = %domain,
                        source = ?source,
                        endpoint = %endpoint,
                        stale,
                        answered_ips = %format_ips(&ips),
                        added = candidates.len() - before,
                        elapsed_ms = elapsed,
                        "{}",
                        format!("{label} was slow")
                    );
                } else {
                    tracing::info!(
                        domain = %domain,
                        source = ?source,
                        endpoint = %endpoint,
                        stale,
                        answered_ips = %format_ips(&ips),
                        added = candidates.len() - before,
                        elapsed_ms = elapsed,
                        "{}",
                        label
                    );
                }
                DohExpansion {
                    source: Some(source),
                    error: None,
                    stale,
                    added: candidates.len() - before,
                }
            }
            Err(error) => {
                tracing::warn!(
                    domain = %domain,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    error = %format!("{error:#}"),
                    "{}",
                    format!("{label} failed")
                );
                DohExpansion {
                    source: None,
                    error: Some(format!("{error:#}")),
                    stale: false,
                    added: 0,
                }
            }
        }
    }
}
