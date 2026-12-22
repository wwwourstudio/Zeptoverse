//! A local Ethereum chain with Coinbase's escrow on it, for the tests.
use checkout::chain::*;
use checkout::Addr;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

/// A local chain; stops when dropped.
pub struct Anvil(Child, pub String);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn anvil() -> Anvil {
    let bin = std::env::var("ANVIL").unwrap_or_else(|_| {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let os = if cfg!(target_os = "macos") { "darwin" } else { "linux" };
        format!("{}/contracts/node_modules/@foundry-rs/anvil-{os}-{arch}/bin/anvil", env!("CARGO_MANIFEST_DIR"))
    });
    let mut child = Command::new(&bin)
        .args(["--port", "0", "--accounts", "1", "--hardfork", "cancun"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{bin}: {e}. Run `npm ci --prefix contracts` first."));
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let at = lines.by_ref().map_while(Result::ok).find_map(|l| l.strip_prefix("Listening on ").map(str::to_string)).expect("anvil started");
    // Keep reading, so anvil never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    Anvil(child, format!("http://{at}"))
}

/// Puts the escrow, its collector and our test dollar on the chain.
pub fn deploy(rpc: &Rpc, w: &Wallet) -> (Contracts, Addr) {
    let built: serde_json::Value = serde_json::from_str(include_str!("../../contracts/contracts.json")).unwrap();
    let code = |n: &str| hex::decode(built["contracts"][n]["bytecode"].as_str().unwrap()).unwrap();
    let escrow = w.deploy(rpc, &code("AuthCaptureEscrow")).unwrap();
    let args = [word_addr(escrow), word_addr(Addr([0xca; 20]))].concat();
    let collector = w.deploy(rpc, &[code("ERC3009PaymentCollector"), args].concat()).unwrap();
    let token = w.deploy(rpc, &code("TestUsd")).unwrap();
    (Contracts { escrow, collector }, token)
}
