//! DoH expansion and the post-timeout escalation, kept off the success path.

use super::*;
use crate::decision::types::DohAnswers;

impl DecisionEngine {
    pub(in crate::decision) async fn expand_doh(&self, domain: &str) -> DohAnswers {
        let started = std::time::Instant::now();
        let result = self.resolver.doh_ips(domain).await;
        self.resolve_doh_result(domain, result, started, "doh expansion")
    }

    /// Last resort after every candidate failed with a TCP timeout: bypass the
    /// cache that produced those addresses and ask for a second source.
    pub(in crate::decision) async fn expand_doh_after_timeouts(&self, domain: &str) -> DohAnswers {
        if !self.observations.claim_escalation(domain) {
            tracing::debug!(
                domain,
                "skipped the post-timeout DoH lookup: this domain had one recently"
            );
            return DohAnswers::default();
        }
        let started = std::time::Instant::now();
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
        self.resolve_doh_result(domain, result, started, "post-timeout doh expansion")
    }

    /// Resolve an answer into raw candidates. Merging and filtering belong to
    /// the cursor, which owns the candidate list and its cursor position.
    fn resolve_doh_result(
        &self,
        domain: &str,
        result: anyhow::Result<DohResolution>,
        started: std::time::Instant,
        label: &str,
    ) -> DohAnswers {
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
                let candidates = ips
                    .iter()
                    .copied()
                    .map(|ip| Candidate {
                        ip,
                        source: candidate_source,
                    })
                    .collect();
                if elapsed > 1000 && !matches!(source, DohSource::Cache) {
                    tracing::warn!(
                        domain = %domain,
                        source = ?source,
                        endpoint = %endpoint,
                        stale,
                        answered_ips = %format_ips(&ips),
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
                        elapsed_ms = elapsed,
                        "{}",
                        label
                    );
                }
                DohAnswers {
                    source: Some(source),
                    error: None,
                    stale,
                    candidates,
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
                DohAnswers {
                    source: None,
                    error: Some(format!("{error:#}")),
                    stale: false,
                    candidates: Vec::new(),
                }
            }
        }
    }
}
