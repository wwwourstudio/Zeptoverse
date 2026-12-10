//! HTTPS with post-quantum key exchange: proves which group the handshake actually used, that
//! `pq_only` refuses classical peers on both sides, and that old clients still work by default.
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::NamedGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeptoverse::pqtls;

struct Pki {
    dir: std::path::PathBuf,
    cert_der: rustls_pki_types::CertificateDer<'static>,
}

impl Pki {
    fn new(tag: &str) -> Pki {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("zv-pqtls-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();
        Pki { dir, cert_der: ck.cert.der().clone() }
    }
    fn cert(&self) -> String { self.dir.join("cert.pem").display().to_string() }
    fn key(&self) -> String { self.dir.join("key.pem").display().to_string() }
}

/// Starts the real TLS server loop with a tiny app that echoes POST bodies into `got`.
async fn start(pki: &Pki, pq_only: bool) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let got: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let g = got.clone();
    let app = axum::Router::new()
        .route("/", axum::routing::get(|| async { "zeptoverse" }))
        .route("/hook", axum::routing::post(move |body: String| {
            let g = g.clone();
            async move { g.lock().unwrap().push(body); "ok" }
        }));
    let cfg = pqtls::server_config(&pki.cert(), &pki.key(), pq_only).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(pqtls::serve(l, cfg, app, std::future::pending()));
    (port, got)
}

/// A raw rustls client offering exactly `groups`; returns the group the server picked and the reply.
async fn handshake(pki: &Pki, port: u16, groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>)
    -> Result<(NamedGroup, rustls::ProtocolVersion, String), String> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.cert_der.clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(p))
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    let (_, conn) = tls.get_ref();
    let group = conn.negotiated_key_exchange_group().ok_or("no group")?.name();
    let version = conn.protocol_version().ok_or("no version")?;
    tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await.unwrap();
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    Ok((group, version, out))
}

use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};

#[tokio::test]
async fn a_modern_client_gets_ml_kem() {
    let pki = Pki::new("modern");
    let (port, _) = start(&pki, false).await;
    // What Chrome and Firefox offer: the hybrid first, classical as fallback.
    let (g, v, body) = handshake(&pki, port, vec![X25519MLKEM768, X25519, SECP256R1]).await.unwrap();
    assert_eq!(g, NamedGroup::X25519MLKEM768, "the server must pick the post-quantum hybrid");
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    assert!(body.starts_with("HTTP/1.1 200") && body.ends_with("zeptoverse"), "{body}");
    assert!(body.contains("zv-kx: X25519MLKEM768\r\n"), "each response names its key exchange: {body}");
}

#[tokio::test]
async fn by_default_an_old_client_still_connects_classically() {
    let pki = Pki::new("old");
    let (port, _) = start(&pki, false).await;
    let (g, _, body) = handshake(&pki, port, vec![X25519, SECP256R1]).await.unwrap();
    assert_eq!(g, NamedGroup::X25519);
    assert!(body.ends_with("zeptoverse"));
    assert!(body.contains("zv-kx: X25519\r\n"), "a classical connection says so: {body}");
}

#[tokio::test]
async fn pq_only_refuses_a_classical_client_and_serves_a_modern_one() {
    let pki = Pki::new("pqonly");
    let (port, _) = start(&pki, true).await;
    for groups in [vec![X25519], vec![SECP256R1], vec![X25519, SECP256R1]] {
        let r = handshake(&pki, port, groups).await;
        assert!(r.is_err(), "a classical-only client must get no connection, got {r:?}");
    }
    let (g, v, body) = handshake(&pki, port, vec![X25519, X25519MLKEM768]).await.unwrap();
    assert_eq!((g, v), (NamedGroup::X25519MLKEM768, rustls::ProtocolVersion::TLSv1_3));
    assert!(body.ends_with("zeptoverse"));
}

#[tokio::test]
async fn outgoing_alert_client_is_post_quantum_and_refuses_a_classical_server() {
    // A classical-only server (an old webhook endpoint), built by hand.
    let pki = Pki::new("client");
    let (pq_port, got) = start(&pki, true).await;
    let classical = {
        use rustls_pki_types::pem::PemObject;
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![X25519, SECP256R1];
        let certs = vec![pki.cert_der.clone()];
        let key = rustls_pki_types::PrivateKeyDer::from_pem_file(pki.key()).unwrap();
        Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(p)).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth().with_single_cert(certs, key).unwrap())
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = l.local_addr().unwrap().port();
    let old_got: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let og = old_got.clone();
    let app = axum::Router::new().route("/hook", axum::routing::post(move |b: String| { let og = og.clone(); async move { og.lock().unwrap().push(b); "ok" } }));
    tokio::spawn(pqtls::serve(l, classical, app, std::future::pending()));

    let ca = pki.cert();
    let r = tokio::task::spawn_blocking(move || {
        let pq = pqtls::client(true, Some(&ca)).unwrap();
        let to_pq = pq.post(&format!("https://localhost:{pq_port}/hook")).send("{\"type\":\"hold\"}");
        let to_old = pq.post(&format!("https://localhost:{old_port}/hook")).send("{\"type\":\"hold\"}");
        let lax = pqtls::client(false, Some(&ca)).unwrap();
        let lax_to_old = lax.post(&format!("https://localhost:{old_port}/hook")).send("x");
        let no_ca = pqtls::client(true, None).unwrap();
        let untrusted = no_ca.post(&format!("https://localhost:{pq_port}/hook")).send("x");
        (to_pq.map(|r| r.status().as_u16()), to_old.is_err(), lax_to_old.map(|r| r.status().as_u16()), untrusted.is_err())
    }).await.unwrap();
    assert_eq!(r.0.unwrap(), 200, "pq client to pq server");
    assert!(r.1, "a pq-only client must not send to a classical-only server");
    assert_eq!(r.2.unwrap(), 200, "without pq_only, the client still reaches an old server");
    assert!(r.3, "a certificate not in the trusted roots is refused");
    assert_eq!(*got.lock().unwrap(), vec!["{\"type\":\"hold\"}".to_string()]);
    assert_eq!(*old_got.lock().unwrap(), vec!["x".to_string()], "nothing from the pq-only client reached the old server");
}

#[test]
fn outgoing_urls_must_be_https_except_localhost() {
    for ok in ["https://ntfy.sh/topic", "http://localhost:9000/x", "http://127.0.0.1/", "http://[::1]:1"] {
        assert!(pqtls::check_url(ok).is_ok(), "{ok}");
    }
    for bad in ["http://ntfy.sh/topic", "http://localhost.evil.com/", "http://127.0.0.1.nip.io/", "ftp://x", "localhost"] {
        assert!(pqtls::check_url(bad).is_err(), "{bad}");
    }
}
