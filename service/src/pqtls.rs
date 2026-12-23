//! HTTPS with post-quantum key exchange, for the ledger's own listener and for outgoing alerts.
//!
//! Key exchange is the hybrid X25519MLKEM768 (classical X25519 plus NIST's ML-KEM-768, FIPS 203):
//! the session keys stay secret unless *both* are broken, so traffic recorded today can't be
//! decrypted later by a quantum computer. Certificates and the ledger's own signatures are still
//! classical; this module protects what crosses the wire.
//!
//! Two modes:
//! - preferred (default): offer X25519MLKEM768 first, fall back to X25519 / P-256 for old clients;
//! - `pq_only`: X25519MLKEM768 and nothing else, TLS 1.3 only. A peer that can't do it gets no
//!   connection at all, never a silently classical one.
use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::NamedGroup;

/// The post-quantum hybrid group, as TLS names it.
pub const PQ_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// aws-lc-rs with the key-exchange groups for this mode, post-quantum first.
pub fn provider(pq_only: bool) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = if pq_only {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1]
    };
    Arc::new(p)
}

#[cfg(feature = "native")]
fn versions(pq_only: bool) -> &'static [&'static rustls::SupportedProtocolVersion] {
    // ML-KEM exists only in TLS 1.3.
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    if pq_only { &TLS13_ONLY } else { rustls::ALL_VERSIONS }
}

/// Response header naming the key exchange of the connection that carried it.
pub const KX_HEADER: &str = "zv-kx";

/// The header value for a group: the TLS name for the ones this module offers.
pub fn kx_name(g: NamedGroup) -> &'static str {
    match g {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "secp256r1",
        _ => "other",
    }
}

#[cfg(feature = "native")]
/// Server config from PEM files: the certificate chain and its private key.
pub fn server_config(cert_pem: &str, key_pem: &str, pq_only: bool) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|e| format!("{cert_pem}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert_pem}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("{cert_pem}: no certificate in it"));
    }
    let key = PrivateKeyDer::from_pem_file(key_pem).map_err(|e| format!("{key_pem}: {e}"))?;
    let mut c = rustls::ServerConfig::builder_with_provider(provider(pq_only))
        .with_protocol_versions(versions(pq_only))
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("{cert_pem} / {key_pem}: {e}"))?;
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

#[cfg(feature = "native")]
/// Serves `app` over TLS on `listener` until `shutdown` resolves. A failed handshake (including a
/// client with no post-quantum group under `pq_only`) drops that connection only.
pub async fn serve(
    listener: tokio::net::TcpListener,
    config: Arc<rustls::ServerConfig>,
    app: axum::Router,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    tokio::pin!(shutdown);
    loop {
        let (tcp, _) = tokio::select! {
            r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
            _ = &mut shutdown => return,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            // A client that connects and never finishes the handshake can't hold a task forever.
            let tls = match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(t)) => t,
                _ => return,
            };
            // Every response on this connection says which key exchange it used, so a page (which
            // can't see TLS details) can hold its Quantum Lock on facts, per connection.
            let kx = tls.get_ref().1.negotiated_key_exchange_group().map(|g| kx_name(g.name())).unwrap_or("none");
            let app = app.layer(axum::middleware::map_response(move |mut r: axum::response::Response| async move {
                r.headers_mut().insert(KX_HEADER, axum::http::HeaderValue::from_static(kx));
                r
            }));
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls), TowerToHyperService::new(app))
                .await;
        });
    }
}

/// An HTTPS client for outgoing calls (alerts, the standby replica). It refuses plain `http://`
/// except to localhost. `extra_ca` adds a PEM root (a private CA); otherwise Mozilla's roots.
pub fn client(pq_only: bool, extra_ca: Option<&str>) -> Result<ureq::Agent, String> {
    use ureq::tls::{Certificate, RootCerts, TlsConfig};
    let roots = match extra_ca {
        None => RootCerts::WebPki,
        Some(path) => {
            let pem = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(&pem)
                .filter_map(|i| match i { Ok(ureq::tls::PemItem::Certificate(c)) => Some(c), _ => None })
                .collect();
            if certs.is_empty() {
                return Err(format!("{path}: no certificate in it"));
            }
            RootCerts::new_with_certs(&certs)
        }
    };
    let tls = TlsConfig::builder().root_certs(roots).unversioned_rustls_crypto_provider(provider(pq_only)).build();
    Ok(ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .http_status_as_error(false)
        .build()
        .new_agent())
}

/// An outgoing URL must be https, or http to this machine only.
pub fn check_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"];
    if local.iter().any(|p| url.strip_prefix(p).is_some_and(|r| r.is_empty() || r.starts_with(':') || r.starts_with('/'))) {
        return Ok(());
    }
    Err(format!("{url}: must be https:// (plain http only to localhost)"))
}
