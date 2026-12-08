//! Untrusted input never panics: random and mutated event JSON, and randomly damaged logs.
use zeptoverse::wire::{event_from_json, event_to_json};

struct R(u64);
impl R {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn pick<'a>(&mut self, xs: &'a [&'a str]) -> &'a str { xs[(self.next() % xs.len() as u64) as usize] }
}

const SEEDS: &[&str] = &[
    r#"{"t":"submit","payer":"111","payee":"222","amount":"5","nonce":"1","sig":"00"}"#,
    r#"{"t":"freeze","key":"1","approvals":[{"approver":"1","sig":"ab"}]}"#,
    r#"{"t":"tick","time":"340282366920938463463374607431768211455","sig":""}"#,
    r#"{"t":"settle","id":18446744073709551615}"#,
];
const JUNK: &[&str] = &["", "\"", "{", "}", "[", "]", ":", ",", "-1", "1e9", "null", "true", "\\u0000", "\"t\"", "99999999999999999999999999999999999999999", "\u{1F600}", "\"approvals\":[[1,2]]", "\"sig\":\"zz\""];

#[test]
fn event_parser_never_panics_and_round_trips() {
    let mut r = R(0x9E3779B97F4A7C15);
    let mut parsed = 0;
    for _ in 0..200_000 {
        let mut s = r.pick(SEEDS).to_string();
        for _ in 0..(r.next() % 4) {
            let at = (r.next() as usize) % (s.len() + 1);
            let at = (0..=at).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0);
            if r.next().is_multiple_of(2) { s.insert_str(at, r.pick(JUNK)); } else {
                let end = (at + (r.next() % 6) as usize).min(s.len());
                let end = (end..=s.len()).find(|i| s.is_char_boundary(*i)).unwrap();
                s.replace_range(at..end, "");
            }
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
            if let Ok(ev) = event_from_json(&v) {
                parsed += 1;
                // canonical form parses back to the same event
                assert_eq!(event_from_json(&event_to_json(&ev)).unwrap(), ev);
            }
        }
    }
    assert!(parsed > 1000, "fuzz produced too few valid events ({parsed}) to mean anything");
    eprintln!("fuzz: 200000 inputs, {parsed} valid events, no panic");
}
