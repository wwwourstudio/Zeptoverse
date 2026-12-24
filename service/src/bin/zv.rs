//! zv — keys, deployments and signed events for Zeptoverse.
//!
//! Every command that makes an event prints it as JSON, ready to POST:
//!   zv pay ... | curl -sS -H 'content-type: application/json' -d @- http://127.0.0.1:8080/v1/events

use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use serde_json::json;
use zeptoverse::{
    bip322,
    crypto::{account_id, load_secret, Deployment, PublicKey, SecretKey, Sig},
    engine::{self, Event, N},
    gpujob::{self, Matrix},
    wire::{approval_json, event_from_json, event_to_json},
};

#[derive(Parser)]
#[command(version, about = "Keys, deployments and signed events for Zeptoverse")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Which kind of key a key file holds (Ed25519 if neither is given).
#[derive(Args, Clone, Copy)]
struct KeyKind {
    /// The key is an Ethereum wallet's (secp256k1), signing EIP-712
    #[arg(long, conflicts_with = "bitcoin")]
    wallet: bool,
    /// The key is a Bitcoin wallet's (secp256k1), signing BIP-322 for its bc1q… (p2wpkh) or bc1p… (p2tr) address
    #[arg(long, value_enum)]
    bitcoin: Option<BitcoinKind>,
}

#[derive(Clone, Copy, ValueEnum)]
enum BitcoinKind {
    P2wpkh,
    P2tr,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make a key pair: writes NAME.key (secret, owner-only) and prints the public key (or a wallet's address)
    Keygen {
        name: String,
        #[command(flatten)] kind: KeyKind,
        /// A post-quantum key (ML-DSA-65) instead: prints the deployment file's "key" value. The
        /// key file says what it is, so every other command knows without being told
        #[arg(long, conflicts_with_all = ["wallet", "bitcoin"])] ml_dsa: bool,
    },
    /// Print the account id a key opens (derived from the public key)
    AccountId {
        #[arg(long)] key: String,
        #[command(flatten)] kind: KeyKind,
    },
    /// Open an account after genesis: signs as the new key, co-signs as an approver
    Open {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        /// The new account's secret key
        #[arg(long)] key: String,
        #[command(flatten)] kind: KeyKind,
        #[arg(long)] approver_key: String,
        #[arg(long)] approver: N,
    },
    /// Print a deployment's fingerprint (checks the file too)
    Fingerprint { #[arg(long, default_value = "deployment.json")] deployment: String },
    /// Sign a transfer (as the payer)
    Pay {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[command(flatten)] kind: KeyKind,
        #[arg(long)] payer: N,
        #[arg(long)] payee: N,
        #[arg(long)] amount: N,
        #[arg(long)] nonce: N,
    },
    /// Sign a cancel (as the payer of transfer ID)
    Cancel {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[command(flatten)] kind: KeyKind,
        #[arg(long)] id: N,
    },
    /// Settle transfer ID (no signature: anyone may trigger it)
    Settle { #[arg(long)] id: N },
    /// Sign one approver's approval to freeze ACCOUNT at EPOCH (see /v1/accounts/ID)
    ApproveFreeze {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[arg(long)] approver: N,
        #[arg(long)] account: N,
        #[arg(long)] epoch: N,
    },
    /// Sign one approver's approval to release ACCOUNT at EPOCH
    ApproveRelease {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[arg(long)] approver: N,
        #[arg(long)] account: N,
        #[arg(long)] epoch: N,
    },
    /// Combine approvals (outputs of approve-freeze) into a freeze event
    Freeze { #[arg(long)] account: N, #[arg(long = "approval", required = true)] approvals: Vec<String> },
    /// Combine approvals (outputs of approve-release) into a release event
    Release { #[arg(long)] account: N, #[arg(long = "approval", required = true)] approvals: Vec<String> },
    /// Check a GPU worker's result (C = A×B, ZVM1 files) and, only if it checks out, print the
    /// signed payment to the worker. Exits 1 and prints nothing to stdout if the check fails.
    VerifyJob {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] a: String,
        #[arg(long)] b: String,
        #[arg(long)] c: String,
        /// Requester's key, to sign the payment
        #[arg(long)] key: String,
        #[arg(long)] payer: N,
        /// The worker's account
        #[arg(long)] payee: N,
        #[arg(long)] amount: N,
        #[arg(long)] nonce: N,
    },
    /// Sign advice (as the risk advisor): hold queued transfer ID for EXTRA more ticks
    Advise {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[arg(long)] id: N,
        #[arg(long)] extra: N,
    },
    /// Check that a backup key file is the key the deployment lists for ID — before you need it.
    /// Run it on every backup copy, and again now and then: a backup that doesn't open is a loss.
    CheckBackup {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[arg(long)] id: N,
    },
    /// Sign a new time (as the clock)
    Tick {
        #[arg(long, default_value = "deployment.json")] deployment: String,
        #[arg(long)] key: String,
        #[arg(long)] time: N,
    },
}

fn die(e: impl std::fmt::Display) -> ! {
    eprintln!("zv: {e}");
    std::process::exit(1)
}

fn deployment(path: &str) -> (Deployment, engine::Config) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
    let d: Deployment = serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{path}: {e}")));
    let c = d.config().unwrap_or_else(|e| die(e));
    (d, c)
}

/// A secret key: a key file's (Ed25519 or ML-DSA-65), or an Ethereum or Bitcoin wallet's (signing as
/// the wallet would).
enum Signer {
    File(SecretKey),
    Eth(k256::ecdsa::SigningKey),
    Btc(k256::ecdsa::SigningKey, bip322::Kind),
}

impl Signer {
    fn load(path: &str, kind: KeyKind) -> Signer {
        if !kind.wallet && kind.bitcoin.is_none() {
            return Signer::File(load_secret(path).unwrap_or_else(|e| die(e)));
        }
        let s = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let b = hex::decode(s.trim()).unwrap_or_else(|e| die(format!("{path}: bad hex: {e}")));
        Signer::secp256k1(k256::ecdsa::SigningKey::from_slice(&b).unwrap_or_else(|_| die(format!("{path}: not a secp256k1 secret key"))), kind)
    }
    fn secp256k1(k: k256::ecdsa::SigningKey, kind: KeyKind) -> Signer {
        match kind.bitcoin {
            Some(BitcoinKind::P2wpkh) => Signer::Btc(k, bip322::Kind::P2wpkh),
            Some(BitcoinKind::P2tr) => Signer::Btc(k, bip322::Kind::P2tr),
            None => Signer::Eth(k),
        }
    }
    fn public(&self) -> PublicKey {
        match self {
            Signer::File(k) => k.public(),
            Signer::Eth(k) => PublicKey::Eth(zeptoverse::eip712::address_of(k.verifying_key())),
            Signer::Btc(k, kind) => PublicKey::Bitcoin(bip322::address_of(k, *kind)),
        }
    }
    fn sign(&self, msg: &[N]) -> Sig {
        match self {
            Signer::File(k) => k.sign(msg),
            Signer::Eth(k) => Sig::Eth(zeptoverse::eip712::sign(k, msg).unwrap_or_else(|| die("a wallet can't sign this message"))),
            Signer::Btc(k, kind) => Sig::Bitcoin(bip322::sign(k, *kind, msg).unwrap_or_else(|| die("a wallet can't sign this message"))),
        }
    }
}

/// Refuse to sign with a key that isn't the one the deployment lists for that id, or (for an
/// account opened after genesis) whose account id isn't `id`.
fn signer_for(d: &Deployment, path: &str, kind: KeyKind, id: N) -> Signer {
    let k = Signer::load(path, kind);
    let reg = d.registry().unwrap_or_else(|e| die(e));
    match reg.get(&id) {
        Some(pk) if *pk == k.public() => k,
        Some(_) => die(format!("{path} is not the key the deployment lists for id {id}")),
        None if account_id(&k.public()) == id => k,
        None => die(format!("id {id} is not in the deployment, nor the account id of {path}")),
    }
}

fn key_for(d: &Deployment, path: &str, id: N) -> Signer {
    signer_for(d, path, KeyKind { wallet: false, bitcoin: None }, id)
}

fn print_event(e: &Event<Sig>) {
    println!("{}", serde_json::to_string(&event_to_json(e)).unwrap());
}

fn parse_approvals(xs: &[String]) -> Vec<(N, Sig)> {
    let list: Vec<serde_json::Value> = xs
        .iter()
        .map(|x| serde_json::from_str(x).unwrap_or_else(|e| die(format!("approval: {e}"))))
        .collect();
    match event_from_json(&json!({ "t": "freeze", "key": "0", "approvals": list })) {
        Ok(Event::Freeze { approvals, .. }) => approvals,
        Ok(_) => unreachable!(),
        Err(e) => die(format!("approval: {e}")),
    }
}

fn main() {
    match Cli::parse().cmd {
        Cmd::Keygen { name, kind, ml_dsa } => {
            let k = SigningKey::from_bytes(&{ use rand::RngCore; let mut b = [0u8; 32]; rand::rngs::OsRng.fill_bytes(&mut b); b });
            // A random 32-byte scalar is a valid secp256k1 key except with negligible probability.
            let signer = if kind.wallet || kind.bitcoin.is_some() {
                Signer::secp256k1(k256::ecdsa::SigningKey::from_slice(&k.to_bytes()).unwrap_or_else(|_| die("unlucky key; run again")), kind)
            } else if ml_dsa {
                Signer::File(SecretKey::MlDsa65(zeptoverse::mldsa::SecretKey::from_seed(&k.to_bytes())))
            } else {
                Signer::File(SecretKey::Ed25519(Box::new(k.clone())))
            };
            let path = format!("{name}.key");
            // Created owner-only and only if new: no window where the secret is readable by
            // others, and never overwriting an existing key.
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&path).unwrap_or_else(|e| die(format!("{path}: {e} (not overwriting a key)")));
            use std::io::Write;
            let secret = format!("{}{}", if ml_dsa { zeptoverse::crypto::MLDSA_FILE_TAG } else { "" }, hex::encode(k.to_bytes()));
            f.write_all(secret.as_bytes()).and_then(|_| f.sync_all()).unwrap_or_else(|e| die(e));
            match signer.public() {
                PublicKey::Eth(a) => println!("0x{}", zeptoverse::eip712::checksum(&a)),
                PublicKey::Bitcoin(a) => println!("{a}"),
                pk @ PublicKey::MlDsa65(_) => println!("{}", pk.to_json()["key"]),
                _ => println!("{}", hex::encode(k.verifying_key().to_bytes())),
            }
        }
        Cmd::AccountId { key, kind } => println!("{}", account_id(&Signer::load(&key, kind).public())),
        Cmd::Open { deployment: p, key, kind, approver_key, approver } => {
            let (d, c) = deployment(&p);
            let owner = Signer::load(&key, kind);
            let pk = owner.public();
            let id = account_id(&pk);
            let ap = key_for(&d, &approver_key, approver);
            if !c.approvers.contains(&approver) {
                die(format!("id {approver} is not an approver"));
            }
            let msg = engine::open_msg(&c, id);
            print_event(&Event::Open { id, key: pk.tagged_bytes(), sig: owner.sign(&msg), approver, approval: ap.sign(&msg) });
        }
        Cmd::Fingerprint { deployment: p } => {
            let (_, c) = deployment(&p);
            println!("{:032x}", c.fingerprint);
        }
        Cmd::Pay { deployment: p, key, kind, payer, payee, amount, nonce } => {
            let (d, c) = deployment(&p);
            let k = signer_for(&d, &key, kind, payer);
            let sig = k.sign(&engine::pay_msg(&c, payer, payee, amount, nonce));
            print_event(&Event::Submit { payer, payee, amount, nonce, sig });
        }
        Cmd::Cancel { deployment: p, key, kind, id } => {
            let (d, c) = deployment(&p);
            let sk = Signer::load(&key, kind);
            let reg = d.registry().unwrap_or_else(|e| die(e));
            // A deployment's key, or (for an opened account) any key: the server knows the rest.
            if matches!(sk, Signer::File(_)) && !reg.values().any(|pk| *pk == sk.public()) && d.max_accounts == 0 {
                die(format!("{key} is not a key in this deployment"));
            }
            print_event(&Event::Cancel { id, sig: sk.sign(&engine::cancel_msg(&c, id)) });
        }
        Cmd::Settle { id } => print_event(&Event::<Sig>::Settle { id }),
        Cmd::ApproveFreeze { deployment: p, key, approver, account, epoch } => {
            let (d, c) = deployment(&p);
            let k = key_for(&d, &key, approver);
            let sig = k.sign(&engine::freeze_msg(&c, account, epoch));
            println!("{}", approval_json(approver, &sig));
        }
        Cmd::ApproveRelease { deployment: p, key, approver, account, epoch } => {
            let (d, c) = deployment(&p);
            let k = key_for(&d, &key, approver);
            let sig = k.sign(&engine::rel_msg(&c, account, epoch));
            println!("{}", approval_json(approver, &sig));
        }
        Cmd::Freeze { account, approvals } => {
            print_event(&Event::Freeze { key: account, approvals: parse_approvals(&approvals) })
        }
        Cmd::Release { account, approvals } => {
            print_event(&Event::Release { key: account, approvals: parse_approvals(&approvals) })
        }
        Cmd::VerifyJob { deployment: p, a, b, c, key, payer, payee, amount, nonce } => {
            let load = |path: &str| {
                let bytes = std::fs::read(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
                Matrix::decode(&bytes).unwrap_or_else(|e| die(format!("{path}: {e}")))
            };
            let (ma, mb, mc) = (load(&a), load(&b), load(&c));
            if !gpujob::check(&ma, &mb, &mc) {
                eprintln!("zv: REJECTED — {c} is not {a} × {b}; no payment made");
                std::process::exit(1);
            }
            let (d, cfg) = deployment(&p);
            let k = key_for(&d, &key, payer);
            let sig = k.sign(&engine::pay_msg(&cfg, payer, payee, amount, nonce));
            eprintln!("zv: verified {}×{} · {}×{} result (error ≤ 2^-64); payment signed", ma.rows, ma.cols, mb.rows, mb.cols);
            print_event(&Event::Submit { payer, payee, amount, nonce, sig });
        }
        Cmd::Advise { deployment: p, key, id, extra } => {
            let (d, c) = deployment(&p);
            let advisor = d.advisor.as_ref().unwrap_or_else(|| die("this deployment has no advisor")).id;
            let k = key_for(&d, &key, advisor);
            print_event(&Event::Advise { id, extra, sig: k.sign(&engine::advise_msg(&c, id, extra)) });
        }
        Cmd::CheckBackup { deployment: p, key, id } => {
            let (d, _) = deployment(&p);
            let _ = key_for(&d, &key, id); // exits with the reason if it doesn't match
            println!("OK: {key} is the key the deployment lists for id {id}");
        }
        Cmd::Tick { deployment: p, key, time } => {
            let (d, c) = deployment(&p);
            let k = key_for(&d, &key, d.clock.id);
            print_event(&Event::Tick { time, sig: k.sign(&engine::tick_msg(&c, time)) });
        }
    }
}
