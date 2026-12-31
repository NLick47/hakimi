//! DoH expansion and the post-timeout escalation, kept off the success path.

use super::*;
use crate::decision::types::DohAnswers;

impl DecisionEngine {
    pub(in crate::decision) async fn expand_doh(&self, domain: &str) -> DohAnswers {
        let started = std::time::Instant::now();
        let result = self.resolver.doh_ips(domain).await;
        self.resolve_doh_result(domain, result, started, "doh expansion")
    }

    /// Start one domain-level post-timeout lookup that owns its own future.
    /// A connection race may cancel whoever asked for it, so the lookup runs in
    /// a spawned task and the cursor only waits on a watch receiver.
    pub(in crate::decision) fn start_post_timeout_doh(
        self: &Arc<Self>,
        domain: &str,
    ) -> Option<tokio::sync::watch::Receiver<Option<DohAnswers>>> {
        if !self.observations.claim_escalation(domain) {
            tracing::debug!(
                domain,
                "skipped the post-timeout DoH lookup: this domain had one recently"
            );
            return None;
        }
        let (sender, receiver) = tokio::sync::watch::channel(None);
        let engine = Arc::clone(self);
        let domain = domain.to_string();
        tokio::spawn(async move {
            let answers = engine.run_post_timeout_doh(&domain).await;
            let _ = sender.send(Some(answers));
        });
        Some(receiver)
    }

    async fn run_post_timeout_doh(&self, domain: &str) -> DohAnswers {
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
