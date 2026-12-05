//! Resolver answers for bypass hosts: a short TTL keeps `getaddrinfo` off the
//! connection path without hiding a network change.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Short-TTL cache for system resolver answers. Bypass hosts otherwise pay a
/// blocking `getaddrinfo` on every new connection. Cleared on network changes
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_MAX: usize = 512;

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    /// Shared so a cache hit hands the addresses out without copying them.
    addresses: Arc<[SocketAddr]>,
    fetched_at: Instant,
}

/// Resolver answers, keyed by host and then by port.
///
/// Two levels so the lookup can borrow the host instead of allocating a
/// lowercased copy of it on every call.
fn dns_cache() -> &'static parking_lot::Mutex<HashMap<String, HashMap<u16, DnsCacheEntry>>> {
    static CACHE: std::sync::OnceLock<
        parking_lot::Mutex<HashMap<String, HashMap<u16, DnsCacheEntry>>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

/// Forget every cached resolver answer; called when the network changes
pub(crate) fn clear_dns_cache() {
    dns_cache().lock().clear();
}

/// Cached wrapper over `tokio::net::lookup_host`. Only successful lookups are
/// cached; failures stay uncached so a flapping resolver recovers immediately
pub(super) async fn lookup_host_cached(
    host: &str,
    port: u16,
) -> std::io::Result<Arc<[SocketAddr]>> {
    if let Some(addresses) = cached_addresses(host, port) {
        return Ok(addresses);
    }
    let resolved = tokio::net::lookup_host((host, port)).await?;
    let mut addresses: Vec<SocketAddr> = Vec::new();
    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if !addresses.is_empty() {
        let shared: Arc<[SocketAddr]> = Arc::from(addresses.as_slice());
        let mut cache = dns_cache().lock();
        prune_dns_cache(&mut cache);
        let ports = cache.entry(host.to_ascii_lowercase()).or_default();
        ports.insert(
            port,
            DnsCacheEntry {
                addresses: shared.clone(),
                fetched_at: Instant::now(),
            },
        );
        return Ok(shared);
    }
    Ok(Arc::from(addresses.as_slice()))
}

/// Keep the resolver cache within its cap.
///
/// The cap covers the entries of every host, not the ports of one host, so a
/// proxy that bypasses many names cannot grow the cache without bound.
fn prune_dns_cache(cache: &mut HashMap<String, HashMap<u16, DnsCacheEntry>>) {
    let total: usize = cache.values().map(|ports| ports.len()).sum();
    if total < DNS_CACHE_MAX {
        return;
    }
    let now = Instant::now();
    for ports in cache.values_mut() {
        ports.retain(|_, entry| now.duration_since(entry.fetched_at) < DNS_CACHE_TTL);
    }
    cache.retain(|_, ports| !ports.is_empty());
    let total: usize = cache.values().map(|ports| ports.len()).sum();
    if total >= DNS_CACHE_MAX {
        cache.clear();
    }
}

/// The cached addresses for this host and port, if they are still fresh.
///
/// The stored key is lowercased, so a host that carries uppercase letters
/// needs the same spelling before it can be found. The common caller passes an
/// already normalized host, and that path allocates nothing.
fn cached_addresses(host: &str, port: u16) -> Option<Arc<[SocketAddr]>> {
    let cache = dns_cache().lock();
    let entry = cache
        .get(host)
        .and_then(|ports| ports.get(&port))
        .or_else(|| {
            if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
                cache
                    .get(&host.to_ascii_lowercase())
                    .and_then(|ports| ports.get(&port))
            } else {
                None
            }
        })?;
    (entry.fetched_at.elapsed() < DNS_CACHE_TTL).then(|| entry.addresses.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

        /// The cache stays bounded: the cap covers the entries of every host, not
        /// the ports of one host.
        #[test]
        fn the_dns_cache_stays_bounded() {
            let mut cache: HashMap<String, HashMap<u16, DnsCacheEntry>> = HashMap::new();
            for index in 0..(DNS_CACHE_MAX + 64) {
                cache
                    .entry(format!("host{index}.invalid"))
                    .or_default()
                    .insert(
                        443,
                        DnsCacheEntry {
                            addresses: Arc::from(Vec::<SocketAddr>::new()),
                            fetched_at: Instant::now(),
                        },
                    );
            }
            prune_dns_cache(&mut cache);
            let total: usize = cache.values().map(|ports| ports.len()).sum();
            assert!(
                total <= DNS_CACHE_MAX,
                "the cache held {total} entries, the cap is {DNS_CACHE_MAX}"
            );
        }
}
