//! Two real purchases on Base's test network (Base Sepolia), with worthless test money.
//!
//!   cargo run --release --features chain --example testnet -- addresses
//!   cargo run --release --features chain --example testnet -- run
//!
//! Settings, from the environment:
//!   OPERATOR_KEY  our service's test key (64 hex digits); its address needs a little test ETH
//!   BUYER_KEY     the buyer's test key; its address needs at least 2 test USDC
//!   RPC_URL       default https://sepolia.base.org
//!   ESCROW, COLLECTOR, TOKEN   only for a local chain
//! Use new keys made for this, never keys that hold real money.
use checkout::chain::*;
use checkout::escrow::PaymentId;
use checkout::*;
use k256::ecdsa::SigningKey;
use zeptoverse::webauthn::{sign_for_test, Passkey};

const CENT: u64 = 10_000;
/// Where the shop's money and our fee go: made-up addresses, so the result is easy to check.
const SHOP: Addr = Addr([0x5a; 20]);
const FEES: Addr = Addr([0xfe; 20]);

fn key(name: &str) -> Result<SigningKey, String> {
    let v = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    let b = hex::decode(v.trim().trim_start_matches("0x")).map_err(|_| format!("{name} is not hex"))?;
    SigningKey::from_slice(&b).map_err(|_| format!("{name} is not a valid key"))
}
fn address(name: &str, default: Addr) -> Result<Addr, String> {
    let Ok(v) = std::env::var(name) else { return Ok(default) };
    let b = hex::decode(v.trim_start_matches("0x")).ok().and_then(|b| b.try_into().ok());
    b.map(Addr).ok_or(format!("{name} is not an address"))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Stopped: {e}");
        std::process::exit(1);
    }
}

/// Public servers can answer with data a few seconds old. Try again for a while before giving up.
fn patiently<T>(mut f: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    let start = std::time::Instant::now();
    loop {
        match f() {
            Err(_) if start.elapsed().as_secs() < 30 => std::thread::sleep(std::time::Duration::from_secs(2)),
            r => return r,
        }
    }
}

fn run() -> Result<(), String> {
    let (operator, buyer) = (key("OPERATOR_KEY")?, key("BUYER_KEY")?);
    let payer = address_of(&buyer);
    println!("Service address (needs test ETH):   {}", address_of(&operator));
    println!("Buyer address   (needs test USDC):  {payer}");
    match std::env::args().nth(1).as_deref() {
        Some("run") => {}
        Some("addresses") => return Ok(()),
        _ => return Err("say `addresses` or `run`".into()),
    }
    let url = std::env::var("RPC_URL").unwrap_or("https://sepolia.base.org".into());
    let contracts = Contracts { escrow: address("ESCROW", ESCROW_V1_1)?, collector: address("COLLECTOR", ERC3009_COLLECTOR_V1_1)? };
    let token = address("TOKEN", USDC_BASE_SEPOLIA)?;
    let mut esc = ChainEscrow::connect(&url, operator.clone(), contracts)?;
    println!("Connected to chain {}, escrow {}", esc.chain_id, contracts.escrow);
    let start = esc.rpc.balance(token, payer)?;
    if start < 200 * CENT {
        return Err(format!("the buyer has {} test USDC cents and needs 200", start / CENT));
    }

    let pass = p256::ecdsa::SigningKey::from_slice(&buyer.to_bytes()).map_err(|_| "bad key")?;
    let (rp, origin) = ("pay.example", "https://pay.example");
    // A new salt every run, so payment ids never repeat.
    let salt = keccak(&[&operator.to_bytes()[..], &std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_nanos().to_be_bytes()].concat());
    let mut svc = Service::new(Config::default_for(address_of(&operator), FEES, token, 100 * CENT, salt));
    svc.add_buyer(payer, Passkey { key: *pass.verifying_key(), rp_id: rp.into(), origins: vec![origin.into()] }, None).map_err(|e| format!("{e:?}"))?;
    svc.add_merchant(SHOP, 0).map_err(|e| format!("{e:?}"))?;
    let before = (esc.rpc.balance(token, SHOP)?, esc.rpc.balance(token, FEES)?);

    let buy = |svc: &mut Service, esc: &mut ChainEscrow| -> Result<(u64, PaymentId), String> {
        let now = esc.rpc.now()?;
        let terms = svc.quote(payer, SHOP, 100 * CENT, now).map_err(|e| format!("{e:?}"))?;
        let sig = sign_digest(&buyer, &contracts.buyer_digest(&esc.rpc, esc.chain_id, &terms)?);
        let id = esc.authorize(&terms, 100 * CENT, &sig).map_err(|e| format!("authorize: {e:?}"))?;
        Ok((patiently(|| svc.open(esc, id, now).map_err(|e| format!("open: {e:?}")))?, id))
    };
    let expect = |svc: &Service, o: u64, want: Status| {
        let got = svc.order(o).map(|x| x.status);
        if got == Some(want) { Ok(()) } else { Err(format!("order {o}: expected {want:?}, got {got:?}")) }
    };

    println!("\n1. The buyer pays $1.00 to a new shop, then cancels.");
    let (a, id) = buy(&mut svc, &mut esc)?;
    println!("   in escrow, payment 0x{}", hex::encode(id));
    let m = svc.order(a).unwrap().cancel_message();
    let now = esc.rpc.now()?;
    svc.cancel(&mut esc, a, Canceller::Buyer, &sign_for_test(&pass, rp, origin, 5, &m), now).map_err(|e| format!("{e:?}"))?;
    patiently(|| {
        svc.tick(&mut esc, now);
        expect(&svc, a, Status::Cancelled(CancelReason::Buyer))
    })?;
    println!("   refunded in full");

    println!("2. The buyer pays $1.00 again and confirms delivery.");
    let (b, id) = buy(&mut svc, &mut esc)?;
    println!("   in escrow, payment 0x{}", hex::encode(id));
    let m = svc.order(b).unwrap().release_message();
    let now = esc.rpc.now()?;
    let sig = sign_for_test(&pass, rp, origin, 5, &m);
    patiently(|| svc.release_early(&mut esc, b, &sig, now).map_err(|e| format!("{e:?}")))?;
    expect(&svc, b, Status::Released)?;

    let got = patiently(|| {
        let g = (start.saturating_sub(esc.rpc.balance(token, payer)?), esc.rpc.balance(token, SHOP)?.saturating_sub(before.0), esc.rpc.balance(token, FEES)?.saturating_sub(before.1));
        if g == (1_000_000, 996_000, 4_000) { Ok(g) } else { Err(format!("balances on the chain aren't what the rules say: {g:?}")) }
    })?;
    println!("   buyer paid ${:.3}, shop got ${:.3}, fee ${:.3}", got.0 as f64 / 1e6, got.1 as f64 / 1e6, got.2 as f64 / 1e6);
    verify_receipts(svc.receipts()).map_err(|i| format!("receipt {i} doesn't fit"))?;
    println!("\nReceipts:");
    svc.receipts().iter().for_each(|r| println!("   {} {}", &r.hash[..8], r.event));
    println!("\nEverything matches what's on the chain.");
    Ok(())
}
