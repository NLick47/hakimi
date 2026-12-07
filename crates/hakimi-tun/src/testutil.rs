use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;

const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Real rustls ClientHello; hand-crafted test input has burned this codebase before.
pub(crate) fn real_client_hello(domain: &str) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    let mut connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(domain.to_string()).unwrap(),
    )
    .unwrap();
    let mut bytes = Vec::new();
    connection.write_tls(&mut bytes).unwrap();
    assert!(!bytes.is_empty());
    bytes
}
