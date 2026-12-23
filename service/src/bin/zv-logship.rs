//! Serves a checkout or payguard log to its standby over post-quantum HTTPS, read-only:
//! `GET /v1/log` with the replication token (see `zeptoverse::logship`).
//!
//!     zv-logship --log orders.log --listen 0.0.0.0:8443 --token token.txt \
//!                --tls-cert cert.pem --tls-key key.pem --pq-only
use clap::Parser;

#[derive(Parser)]
#[command(about = "Serve a line log (checkout, payguard) to a standby over post-quantum HTTPS")]
struct Args {
    /// The log file to serve. It is only read; the product keeps writing it.
    #[arg(long)]
    log: String,
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: String,
    /// A file holding the replication token (at least 32 characters) the standby presents.
    #[arg(long)]
    token: String,
    #[arg(long)]
    tls_cert: String,
    #[arg(long)]
    tls_key: String,
    /// Accept X25519MLKEM768 over TLS 1.3 only.
    #[arg(long)]
    pq_only: bool,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    let run = async {
        let token = zeptoverse::logship::read_token(&a.token)?;
        std::fs::metadata(&a.log).map_err(|e| format!("{}: {e}", a.log))?;
        let tls = zeptoverse::pqtls::server_config(&a.tls_cert, &a.tls_key, a.pq_only)?;
        let l = tokio::net::TcpListener::bind(&a.listen).await.map_err(|e| format!("{}: {e}", a.listen))?;
        eprintln!("zv-logship: serving {} on {}, key exchange X25519MLKEM768{}", a.log, a.listen, if a.pq_only { " only" } else { " preferred" });
        zeptoverse::logship::serve(l, tls, a.log.clone(), &token, async { let _ = tokio::signal::ctrl_c().await; }).await;
        Ok::<_, String>(())
    };
    if let Err(e) = run.await {
        eprintln!("zv-logship: {e}");
        std::process::exit(1);
    }
}
