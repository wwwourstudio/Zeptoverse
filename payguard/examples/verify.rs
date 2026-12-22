//! Checks a payguard log without changing it: `cargo run --release --example verify -- payguard.log`.
fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: verify <payguard.log>");
        std::process::exit(2)
    });
    match payguard::store::verify(&path) {
        Ok(s) => {
            println!("OK: {} lines, {} payments, every signature checked again.", s.lines, s.payments);
            println!("Last line's hash (keep it somewhere else to spot a rewrite later): {}", s.head);
            if s.torn_tail {
                println!("Note: the last line was cut off by a crash and isn't counted.");
            }
        }
        Err(e) => {
            println!("NOT OK: {e}");
            std::process::exit(1)
        }
    }
}
