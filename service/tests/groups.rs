//! Velocity groups at the service level: the deployment form, its checks, the fingerprint, holds
//! with real keys, and snapshots (old ones without group sums included).
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use zeptoverse::{crypto::*, engine::*};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}

/// Accounts 111 and 222 start with 1e9 each; 333 and 444 with 0.
fn deployment(groups: Value) -> Result<Deployment, serde_json::Error> {
    let mut d = json!({
        "salt": "7",
        "accounts": [{"id": 111, "key": pk(&key(1)), "balance": "1000000000"}, {"id": 222, "key": pk(&key(2)), "balance": "1000000000"},
                     {"id": 333, "key": pk(&key(5)), "balance": 0}, {"id": 444, "key": pk(&key(6)), "balance": 0}],
        "approvers": [{"id": 1, "key": pk(&key(3))}, {"id": 2, "key": pk(&key(4))}],
        "clock": {"id": 9000, "key": pk(&key(8))},
        "maxQueued": 3, "windowLen": 500, "freezeLen": 300 });
    if !groups.is_null() {
        d["groups"] = groups;
    }
    serde_json::from_value(d)
}

fn keys() -> [(N, SigningKey); 4] {
    [(111, key(1)), (222, key(2)), (333, key(5)), (444, key(6))]
}

fn pay(s: &mut State<Sig>, auth: &KeyAuth, p: N, q: N, amt: N, n: N) -> bool {
    let k = keys().into_iter().find(|x| x.0 == p).unwrap().1;
    let c = s.cfg.clone();
    s.apply(auth, &Event::Submit { payer: p, payee: q, amount: amt, nonce: n, sig: sign(&k, &pay_msg(&c, p, q, amt, n)) })
}
fn tick(s: &mut State<Sig>, auth: &KeyAuth, t: N) -> bool {
    let c = s.cfg.clone();
    s.apply(auth, &Event::Tick { time: t, sig: sign(&key(8), &tick_msg(&c, t)) })
}
fn hold_of_last(s: &State<Sig>) -> N {
    s.queue.iter().next().unwrap().hold
}

#[test]
fn no_groups_hashes_as_before() {
    let d = deployment(Value::Null).unwrap();
    let v = serde_json::to_value(&d).unwrap();
    assert!(v.get("groups").is_none(), "no groups aren't written back");
    let c = d.config().unwrap();
    assert!(c.groups.is_empty());
    assert_eq!(*c.hash_input().last().unwrap(), 300, "the input ends where it did before groups (freezeLen)");
    assert_eq!(deployment(json!([])).unwrap().fingerprint().unwrap(), d.fingerprint().unwrap(), "[] is no groups");

    let g = deployment(json!([[222, "333"], [444]])).unwrap();
    let cg = g.config().unwrap();
    assert_eq!(cg.groups, vec![(222, 1), (333, 1), (444, 2)], "one list per group, numbered from 1, sorted by account");
    assert_eq!(cg.hash_input()[cg.hash_input().len() - 7..], [3, 222, 1, 333, 1, 444, 2]);
    assert_ne!(g.fingerprint().unwrap(), d.fingerprint().unwrap());
    assert_ne!(deployment(json!([[444], [222, 333]])).unwrap().fingerprint().unwrap(), g.fingerprint().unwrap(),
               "regrouping is another deployment");
    assert_eq!((cg.group_of(222), cg.group_of(444), cg.group_of(111), cg.group_of(5)), (1, 2, 0, 0));
}

#[test]
fn group_checks() {
    let err = |g: Value| deployment(g).unwrap().config().unwrap_err();
    assert!(err(json!([[]])).contains("group 1 is empty"));
    assert!(err(json!([[222], [222, 333]])).contains("more than one group"));
    assert!(err(json!([[222, 222]])).contains("more than one group"));
    assert!(err(json!([[1]])).contains("approver, the clock or the advisor"));
    assert!(err(json!([[9000]])).contains("approver, the clock or the advisor"));
    // An id that isn't an account yet may be grouped: an account opened later joins that group.
    assert_eq!(deployment(json!([[222, 77]])).unwrap().config().unwrap().group_of(77), 1);
    // The engine's own check: sorted, each account once.
    let mut c = deployment(Value::Null).unwrap().config().unwrap();
    c.groups = vec![(5, 1), (3, 1)];
    assert_eq!(c.validate(), Err(ConfigError::GroupsNotSortedOrRepeated));
    c.groups = vec![(3, 1), (3, 2)];
    assert_eq!(c.validate(), Err(ConfigError::GroupsNotSortedOrRepeated));
}

#[test]
fn holds_count_the_payers_group_only() {
    let d = deployment(json!([[222, 333]])).unwrap();
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    // Group 0 (111) queues 900M: its own transfers wait for that…
    assert!(pay(&mut s, &auth, 111, 444, 900_000_000, 1));
    assert_eq!(hold_of_last(&s), hold_for(900_000_000));
    assert!(pay(&mut s, &auth, 111, 444, 10, 2));
    assert_eq!(hold_of_last(&s), hold_for(900_000_010), "group 0 counts its own queue");
    // …while group 1 doesn't: a small transfer there is held for nothing.
    assert!(pay(&mut s, &auth, 222, 111, 10, 1));
    assert_eq!(hold_of_last(&s), 0);

    // Splitting across one group's keys still waits for the group's total.
    let mut s = d.genesis().unwrap();
    assert!(pay(&mut s, &auth, 222, 333, 300_000_000, 1));
    assert!(tick(&mut s, &auth, 100));
    assert!(s.apply(&auth, &Event::Settle { id: 0 }));
    assert!(pay(&mut s, &auth, 333, 444, 300_000_000, 1));
    assert!(hold_for(300_000_000) < hold_for(600_000_000));
    assert_eq!(hold_of_last(&s), hold_for(600_000_000), "222's recent outflow counts for 333");
    // Outside the window it no longer does.
    assert!(tick(&mut s, &auth, 700));
    assert_eq!(s.hold_of(333, 300_000_000), hold_for(600_000_000), "333's own queued 300M + this");
    assert_eq!(s.hold_of(222, 1), hold_for(300_000_001), "222's group: 333's queued 300M + this");
    assert_eq!(s.hold_of(111, 1), 0, "group 0 has moved nothing");
}

#[test]
fn snapshots_keep_group_sums_and_old_ones_still_read() {
    // A grouped state round-trips with its sums.
    let d = deployment(json!([[222, 333]])).unwrap();
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    assert!(pay(&mut s, &auth, 222, 333, 300_000_000, 1));
    assert!(pay(&mut s, &auth, 111, 444, 5_000_000, 1));
    let back: State<Sig> = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    for p in [111, 222, 333, 444] {
        assert_eq!(back.hold_of(p, 1), s.hold_of(p, 1));
    }

    // An ungrouped state written before groups existed has no group fields: it reads the same.
    let d = deployment(Value::Null).unwrap();
    let auth = d.auth().unwrap();
    let mut s = d.genesis().unwrap();
    assert!(pay(&mut s, &auth, 222, 333, 300_000_000, 1));
    assert!(tick(&mut s, &auth, 100));
    assert!(s.apply(&auth, &Event::Settle { id: 0 }));
    assert!(pay(&mut s, &auth, 111, 444, 5_000_000, 1));
    let text = serde_json::to_string(&s).unwrap();
    let field = r#","group_sum":{},"grouped":{"hi":0,"lo":0}"#;
    assert_eq!(text.matches(field).count(), 2, "queue and recent");
    assert!(!text.contains("\"groups\""));
    let text = text.replace(field, "");
    let old: State<Sig> = serde_json::from_str(&text).unwrap();
    for p in [111, 222, 333, 444] {
        assert_eq!(old.hold_of(p, 1), s.hold_of(p, 1));
    }
    assert_eq!(old.queued_group(0), s.queued_all());
    assert_eq!(old.recent_group(0), s.recent_all());
}
