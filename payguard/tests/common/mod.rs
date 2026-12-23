//! Test helpers: certificates, HTTPS receivers (post-quantum and classical-only) and a log server,
//! each on its own runtime thread so tests stay synchronous.
#![allow(dead_code)]
use std::sync::{Arc, Mutex};

pub struct Pki {
    pub dir: std::path::PathBuf,
}

impl Pki {
    pub fn new(tag: &str) -> Pki {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("pg-pki-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();
        Pki { dir }
    }
    pub fn cert(&self) -> String { self.dir.join("cert.pem").display().to_string() }
    pub fn key(&self) -> String { self.dir.join("key.pem").display().to_string() }
}

/// Runs `f` (which starts servers) on a runtime that lives as long as the process.
pub fn on_runtime<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async move {
            f.await;
            std::future::pending::<()>().await;
        })
    });
}

fn classical(pki: &Pki) -> Arc<rustls::ServerConfig> {
    use rustls::crypto::aws_lc_rs;
    use rustls_pki_types::pem::PemObject;
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    let certs = rustls_pki_types::CertificateDer::pem_file_iter(pki.cert()).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_file(pki.key()).unwrap();
    Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(p)).with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth().with_single_cert(certs, key).unwrap())
}

/// What a receiver got: (path, Title header, Priority header, body).
pub type Got = Arc<Mutex<Vec<(String, String, String, String)>>>;

/// An HTTPS receiver that records every POST. `pq`: post-quantum only; otherwise classical only.
pub fn receiver(pki: &Pki, pq: bool) -> (u16, Got) {
    let got: Got = Default::default();
    let g = got.clone();
    let cfg = if pq { zeptoverse::pqtls::server_config(&pki.cert(), &pki.key(), true).unwrap() } else { classical(pki) };
    let (tx, rx) = std::sync::mpsc::channel();
    on_runtime(async move {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, h: axum::http::HeaderMap, body: String| {
            let g = g.clone();
            async move {
                let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                g.lock().unwrap().push((uri.path().to_string(), hv("title"), hv("priority"), body));
                "ok"
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(l.local_addr().unwrap().port()).unwrap();
        zeptoverse::pqtls::serve(l, cfg, app, std::future::pending()).await;
    });
    (rx.recv().unwrap(), got)
}

/// Serves `log` with `zeptoverse::logship` over post-quantum HTTPS (X25519MLKEM768 only).
pub fn log_server(pki: &Pki, log: &str, token: &str) -> u16 {
    let cfg = zeptoverse::pqtls::server_config(&pki.cert(), &pki.key(), true).unwrap();
    let (log, token) = (log.to_string(), token.to_string());
    let (tx, rx) = std::sync::mpsc::channel();
    on_runtime(async move {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(l.local_addr().unwrap().port()).unwrap();
        zeptoverse::logship::serve(l, cfg, log, &token, std::future::pending()).await;
    });
    rx.recv().unwrap()
}

/// Waits up to 10 s for `f` to hold.
pub fn eventually(f: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}
