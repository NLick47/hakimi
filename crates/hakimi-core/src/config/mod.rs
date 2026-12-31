//! Application configuration: the serde model, its validation, the migrations
//! that keep old files loadable, and the manager the runtime reads snapshots
//! from.

mod groups;
mod manager;
mod migrate;
mod model;
mod route;
#[cfg(test)]
mod tests;
pub mod transfer;
mod validate;

pub use groups::*;
pub(crate) use manager::{normalize_sni_candidate, resolve_sni_candidate};
pub use manager::{global_sni_allowed, global_sni_ladder, ConfigManager, RoutingSnapshot};
pub use migrate::SCHEMA_VERSION;
pub use model::*;
pub use route::*;
pub use validate::*;

pub const MAX_GROUPS: usize = 128;
pub const MAX_DOMAINS_PER_GROUP: usize = 512;
pub const MAX_TOTAL_DOMAINS: usize = 5000;
pub const MAX_CUSTOM_DOH: usize = 32;
pub const MAX_ROUTE_ATTEMPTS: usize = 8;
pub const MAX_SNI_HOSTS_PER_ATTEMPT: usize = 16;

pub const SNI_SELF_ROOT_DOT: &str = "<domain>.";

/// Default remote IP catalog.
/// Served from the project's Gitee mirror; the serialized config uses the
/// same URL.
pub const DEFAULT_CATALOG_IP: &str = "https://gitee.com/mom09/hakimi/raw/master/ips.json";

/// Default remote DoH catalog, shared by the desktop and Android builds.
pub const DEFAULT_CATALOG_DOH: &str = "https://gitee.com/mom09/hakimi/raw/master/doh.json";

/// Default remote mirror list for the release downloader.
pub const DEFAULT_MIRROR_SOURCE: &str = "https://gitee.com/mom09/hakimi/raw/master/mirrors.json";
