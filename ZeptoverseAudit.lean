/-
ZeptoverseAudit.lean — the guard outside Zeptoverse.

Imports compiled Zeptoverse and
  • re-scans every declaration it defines (no unfinished proofs, no extra or declared axioms,
    no swapped runtime code, no extern code),
  • restates every guarantee, so a weakened statement fails to compile here,
  • re-runs every attack test and the random storms with its own copy, and fails if Zeptoverse's
    own verdict disagrees,
  • fails if declarations were deleted (floor).
-/
import Zeptoverse
open Lean Elab Command

namespace ZeptoverseAudit
open Zeptoverse

/-! ### The guarantees, restated -/

-- the invariant holds after every sequence
example : ∀ {S : Type} (A : AuthScheme S) (s : State S), Inv A s → ∀ (es : List (Event S)), Inv A (run A s es) := @inv_run
-- 1. money is conserved, over every account there is now (genesis and opened)
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    total (run A (genesis (S := S) cfg bal0) es).accounts (run A (genesis (S := S) cfg bal0) es).bal =
      total cfg.accounts bal0 := @money_conserved
-- 2. money leaves an account only by the owner's signed, aged, uncancelled, unfrozen, covered, oldest transfer
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k ∈ t.1.accounts, t.2.2.bal k < t.1.bal k →
      ∃ x ∈ t.1.queue, x.payer = k ∧ x.amount ≤ t.1.bal k ∧ t.2.2.bal k = t.1.bal k - x.amount ∧
        A.verify k (payMsg t.1.cfg k x.payee x.amount x.nonce) x.sig = true ∧
        x.submittedAt + x.hold ≤ t.1.now ∧ x.id ∉ t.1.cancelled ∧ isFrozen t.1 k = false ∧
        isOldest t.1 x = true ∧ t.1.adviceHold x.id ≤ t.1.now := @debit_only_by_owner_always
-- 2′. off the account list, only opening the key changes its entry (to 0)
example : ∀ {S : Type} (A : AuthScheme S) (s : State S), Inv A s → ∀ (e : Event S) (k : Nat), k ∉ s.accounts →
    (step A s e).bal k < s.bal k → k ∈ (step A s e).accounts ∧ (step A s e).bal k = 0 := @off_list_only_open_resets
-- 3. every settled transfer was signed, aged and never cancelled
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ p ∈ (run A (genesis (S := S) cfg bal0) es).settled,
      A.verify p.1.payer (payMsg cfg p.1.payer p.1.payee p.1.amount p.1.nonce) p.1.sig = true ∧
      p.1.submittedAt + p.1.hold ≤ p.2 ∧ p.1.id ∉ (run A (genesis (S := S) cfg bal0) es).cancelled ∧
      holdFor p.1.amount ≤ p.1.hold := @settled_were_authorized
-- 4. a freeze freezes
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, isFrozen t.1 k = true → t.1.bal k ≤ t.2.2.bal k :=
  @freeze_freezes_always
-- 5a. only two configured approvers lift a lasting freeze
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k ∈ t.1.frozen, k ∉ t.2.2.frozen →
      ∃ approvals, t.2.1 = .release k approvals ∧
        twoApprove cfg.approvers (verifiedBy A (relMsg cfg k (t.1.captures k)) approvals) = true :=
  @release_needs_two_approvers_always
-- 5b. only two configured approvers impose a lasting freeze
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, k ∉ t.1.frozen → k ∈ t.2.2.frozen →
      ∃ approvals, t.2.1 = .freeze k approvals ∧
        twoApprove cfg.approvers ((verifiedBy A (freezeMsg cfg k (t.1.captures k)) approvals).filter
          cfg.approvers.contains) = true := @lasting_freeze_needs_two_always
-- 5c. one temporary freeze per key until two approvers release
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) (k : Nat), k ∈ s.tempUsed →
    (∀ approvals, e = .release k approvals →
      twoApprove s.cfg.approvers (verifiedBy A (relMsg s.cfg k (s.captures k)) approvals) = false) →
    ∀ x ∈ (step A s e).tempFrozen, x.1 = k → x ∈ s.tempFrozen := @one_temp_freeze_per_key
example : ∀ (approvers : List Nat) (x : Nat), twoApprove approvers [x] = false := one_approval_never_enough
example : ∀ (c : Config), twoApprove c.approvers c.approvers = true := config_can_release
-- 6. nothing replays
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ x ∈ entries (run A (genesis (S := S) cfg bal0) es), ∀ y ∈ entries (run A (genesis (S := S) cfg bal0) es),
      x.payer = y.payer → x.nonce = y.nonce → x = y := @nothing_replays
-- 7. only the clock key moves time, forward
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2.now ≠ t.1.now →
      ∃ n sig, t.2.1 = .tick n sig ∧ t.1.now < n ∧ A.verify cfg.clockKey (tickMsg cfg n) sig = true :=
  @clock_only_by_clock_key_always
-- 8. everyone stays solvent
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)) (p : Nat),
    queuedBy (run A (genesis (S := S) cfg bal0) es) p ≤ (run A (genesis (S := S) cfg bal0) es).bal p := @always_solvent
-- 9. honest transfers can't be starved
example : ∀ {S : Type} (A : AuthScheme S) (s : State S), Inv A s → ∀ (e : Entry S), e ∈ s.queue →
    isOldest s e = true → e.submittedAt + e.hold ≤ s.now → isFrozen s e.payer = false →
    s.adviceHold e.id ≤ s.now →
    (step A s (.settle e.id)).settled = (e, s.now) :: s.settled := @oldest_funded_settles
-- 11. advice only delays
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (i d : Nat) (sig : S),
    let s' := step A s (.advise i d sig)
    s'.bal = s.bal ∧ s'.queue = s.queue ∧ s'.settled = s.settled ∧ s'.cancelled = s.cancelled ∧
      s'.frozen = s.frozen ∧ s'.tempFrozen = s.tempFrozen ∧ s'.now = s.now ∧ s'.lastNonce = s.lastNonce :=
  @advice_only_delays
-- 12. only the advisor holds a transfer: only that one, queued, capped, signed, first time
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ i, t.2.2.adviceHold i ≠ t.1.adviceHold i →
      ∃ d sig, t.2.1 = .advise i d sig ∧ t.1.queue.any (·.id == i) = true ∧ 0 < d ∧ d ≤ cfg.maxAdvice ∧
        i ∉ t.1.advised ∧ A.verify cfg.advisorKey (adviseMsg cfg i d) sig = true ∧
        t.2.2.adviceHold i = t.1.now + d := @hold_only_by_advisor_always
-- 13. one piece of advice per transfer
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (i d : Nat) (sig : S), i ∈ s.advised →
    step A s (.advise i d sig) = s := @one_advice_per_transfer
-- 14. advice can't be spent in advance (no decoy burn)
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)) (i : Nat),
    (run A (genesis (S := S) cfg bal0) es).nextId ≤ i →
    (run A (genesis (S := S) cfg bal0) es).adviceHold i = 0 ∧ i ∉ (run A (genesis (S := S) cfg bal0) es).advised :=
  @advice_not_spent_in_advance
-- 15. opening moves no money
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (k : Nat) (sig : S) (a : Nat) (ap : S),
    let s' := step A s (.«open» k sig a ap)
    (∀ x ∈ s.accounts, s'.bal x = s.bal x) ∧ s'.supply = s.supply ∧ s'.queue = s.queue ∧
      s'.settled = s.settled ∧ s'.cancelled = s.cancelled ∧ s'.lastNonce = s.lastNonce ∧
      s'.frozen = s.frozen ∧ s'.tempFrozen = s.tempFrozen ∧ s'.now = s.now ∧
      (s'.accounts = s.accounts ∨ (s'.accounts = s.accounts ++ [k] ∧ s'.bal k = 0)) := @opening_moves_no_money
-- 16. only the owner plus one approver open an account, within the cap
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) (k : Nat), k ∉ s.accounts →
    k ∈ (step A s e).accounts →
    ∃ sig a ap, e = .«open» k sig a ap ∧ k ∉ s.accounts ∧
      (k ∉ s.cfg.approvers ∧ k ≠ s.cfg.clockKey ∧ (s.cfg.maxAdvice = 0 ∨ k ≠ s.cfg.advisorKey)) ∧
      s.accounts.length < s.cfg.maxAccounts ∧ A.verify k (openMsg s.cfg k) sig = true ∧
      (a ∈ s.cfg.approvers ∧ A.verify a (openMsg s.cfg k) ap = true) ∧
      (step A s e).accounts = s.accounts ++ [k] := @open_needs_owner_and_approver
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, k ∉ t.1.accounts → k ∈ t.2.2.accounts →
      ∃ sig a ap, t.2.1 = .«open» k sig a ap ∧
        (k ∉ cfg.approvers ∧ k ≠ cfg.clockKey ∧ (cfg.maxAdvice = 0 ∨ k ≠ cfg.advisorKey)) ∧
        t.1.accounts.length < cfg.maxAccounts ∧ A.verify k (openMsg cfg k) sig = true ∧
        (a ∈ cfg.approvers ∧ A.verify a (openMsg cfg k) ap = true) ∧
        t.2.2.accounts = t.1.accounts ++ [k] := @open_needs_owner_and_approver_always
-- 17. accounts are never removed
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S), s.accounts ⊆ (step A s e).accounts :=
  @accounts_never_removed
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat) (es : List (Event S)),
    (∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.1.accounts ⊆ t.2.2.accounts) ∧
      cfg.accounts ⊆ (run A (genesis (S := S) cfg bal0) es).accounts := @accounts_never_removed_always
-- opening is exactly conditions 1–5
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (k : Nat) (sig : S) (a : Nat) (ap : S),
    openOK A s k sig a ap = true ↔
      k ∉ s.accounts ∧ (k ∉ s.cfg.approvers ∧ k ≠ s.cfg.clockKey ∧ (s.cfg.maxAdvice = 0 ∨ k ≠ s.cfg.advisorKey)) ∧
      s.accounts.length < s.cfg.maxAccounts ∧ A.verify k (openMsg s.cfg k) sig = true ∧
      (a ∈ s.cfg.approvers ∧ A.verify a (openMsg s.cfg k) ap = true) := @openOK_iff
-- 10. the hold counts recent outflow
example : ∀ {S : Type} (s : State S) (p amt : Nat),
    holdFor (recentOut s p + queuedBy s p + amt) ≤ holdOf s p amt := @hold_counts_recent
-- 18. the hold counts the payer's whole group
example : ∀ {S : Type} (s : State S) (p amt : Nat),
    holdFor (recentGroup s (groupOf s.cfg p) + queuedGroup s (groupOf s.cfg p) + amt) ≤ holdOf s p amt :=
  @hold_counts_group
-- 19. with no groups, the hold is exactly the global one
example : ∀ {S : Type} (s : State S) (p amt : Nat), s.cfg.groups = [] →
    holdOf s p amt = max (holdFor (recentOut s p + queuedBy s p + amt)) (holdFor (recentAll s + queuedAll s + amt)) :=
  @hold_without_groups_is_global
-- the group term is literally the group's: unlisted keys are group 0
example : ∀ (c : Config) (k : Nat), (∀ g ∈ c.groups, g.1 ≠ k) → groupOf c k = 0 := groupOf_unlisted
-- 20. with pqOnly on, no event with a signature by any other kind of key is applied
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S), s.cfg.pqOnly = true →
    (∃ sig ∈ signatures e, A.pq sig = false) → step A s e = s := @pq_only_refuses_classical
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S), s.cfg.pqOnly = true → step A s e ≠ s →
    ∀ sig ∈ signatures e, A.pq sig = true := @pq_only_applies_pq
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat), cfg.pqOnly = true →
    ∀ (es : List (Event S)), ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es,
      (∃ sig ∈ signatures t.2.1, A.pq sig = false) → t.2.2 = t.1 := @pq_only_refuses_classical_always
-- …where an event's signatures are all of them
example : ∀ {S : Type} (e : Event S), signatures e = match e with
    | .submit _ _ _ _ g => [g] | .cancel _ g => [g] | .settle _ => []
    | .freeze _ l => l.map (·.2) | .release _ l => l.map (·.2)
    | .tick _ g => [g] | .advise _ _ g => [g] | .«open» _ g _ ap => [g, ap] := by intro S e; cases e <;> rfl
-- 21. with pqOnly on, every transfer ever queued or settled carries a post-quantum signature
example : ∀ {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat), cfg.pqOnly = true →
    ∀ (es : List (Event S)), ∀ x ∈ entries (run A (genesis (S := S) cfg bal0) es), A.pq x.sig = true :=
  @pq_only_every_transfer
-- 22. with pqOnly off, the kind of a signature is never looked at
example : ∀ {S : Type} (A : AuthScheme S) (s : State S) (e : Event S), s.cfg.pqOnly = false →
    step A s e = applyEvent A s e := @pq_off_ignores_kind
-- messages are bound to the configuration
example : ∀ (c c' : Config) (p q a n : Nat), payMsg c p q a n = payMsg c' p q a n → configHash c = configHash c' :=
  pay_binds_config
-- edge validators
example : ∀ (p : String), safePath p = true → ".." ∉ p.splitOn "/" := safe_path_no_dotdot
example : ∀ (proof : List Nat), proofBytesOK proof = true → ∀ b ∈ proof, b < 256 := proof_entries_are_bytes

/-! ### Independent re-run of every attack test -/

def auditTests : List (String × Bool) :=
  [-- Round 1
   ("1.1 a signature lifted onto a different transfer is rejected",
      (go [.submit alice mallory 100 1 (sign alice (payMsg demoCfg alice bob 100 1))]).queue.isEmpty),
   ("1.2 someone else using nonces 1–5 doesn't block Alice's nonce 1",
      ((go ((List.range 5).map (fun n => pay mallory carol 10 (n + 1)) ++ [pay alice bob 10 1])).queue.any
        (·.payer == alice))),
   ("1.3 a heavy attacker can't stop or freeze Alice; her transfer still settles",
      let s := go [pay mallory carol 900000000 1, pay alice bob 1000 1, at' 200, .settle 1]
      s.bal bob == 1000 && !isFrozen s alice),
   ("1.4 an amount past 2^64 is refused at the door: it isn't funded",
      let s := go [pay alice bob (2 ^ 64 + 5) 1, at' 200, .settle 0]
      s.queue.isEmpty && s.bal alice == 1000000000),
   ("1.5 forged approver signatures release nobody",
      let s := go [freezeBy [1, 2] mallory 0]
      (run demoAuth s [.release mallory [(1, sign mallory (relMsg demoCfg mallory 1)),
                                         (2, sign mallory (relMsg demoCfg mallory 1))]]).frozen.contains mallory),
   ("1.6 the hold is Zeptoverse's, not the sender's: nonce and signature can't change it",
      (List.range 20).all fun n => ((go [pay alice bob 900000000 (n + 1)]).queue.head?.map (·.hold)) == some (holdFor 900000000)),
   ("1.7 Mallory signing with her own key as Alice is rejected",
      (go [.submit alice mallory 100 1 (sign mallory (payMsg demoCfg alice mallory 100 1))]).queue.isEmpty),
   -- Round 2
   ("2.A no backdating: settling right after submitting fails; after the hold it works",
      (go [pay alice bob 900000000 1, .settle 0]).bal bob == 0 &&
      (go [pay alice bob 900000000 1, at' 200, .settle 0]).bal bob == 900000000),
   ("2.B nothing can force a settle early: one tick short of the hold, repeated settles all fail",
      let h := holdFor 900000000
      (go ([pay alice bob 900000000 1, at' (h - 1)] ++ List.replicate 10 (.settle 0))).bal bob == 0),
   ("2.C splitting into three transfers still waits for the total",
      let s := go ((List.range 3).map fun n => pay alice bob 300000000 (n + 1))
      s.queue.any (fun e => decide (holdFor 900000000 ≤ e.hold))),
   ("2.D no free spam: a payer can't queue more than the limit",
      (go ((List.range 6).map fun n => pay alice bob 10 (n + 1))).queue.length == 3),
   ("2.E a transfer signed for another deployment is rejected",
      (go [.submit alice bob 100 1 (sign alice (payMsg otherCfg alice bob 100 1))]).queue.isEmpty),
   ("2.F approvals expire when the key is frozen again",
      let s := go [freezeBy [1, 2] mallory 0, releaseBy [1, 2] mallory 1]
      let s := run demoAuth s [freezeBy [1, 2] mallory 2, releaseBy [1, 2] mallory 1]
      s.frozen.contains mallory),
   ("2.G replaying a signed transfer doesn't create a second one",
      (go [pay alice bob 100 1, pay alice bob 100 1, pay alice bob 100 1]).queue.length == 1),
   ("2.H zero amounts are rejected (negative ones can't be written)",
      (go [pay alice bob 0 1]).queue.isEmpty),
   ("2.I no money is printed: after a busy mixed sequence the total is unchanged",
      let s := go [pay alice bob 300000000 1, pay mallory carol 200000000 1, at' 200, .settle 0, .settle 1,
                   pay bob carol 100000000 1, at' 400, .settle 2, pay alice carol 2000000000 2, at' 600, .settle 3]
      total demoCfg.accounts s.bal == total demoCfg.accounts bal0),
   -- Round 3
   ("3.A no pre-aged tickets: the hold starts at submission, and the owner can cancel during it",
      let s := go [pay alice bob 900000000 1, cancelBy alice 0, at' 200, .settle 0]
      s.bal bob == 0 && s.cancelled.contains 0),
   ("3.A′ only the payer can cancel",
      (go [pay alice bob 900000000 1, cancelBy mallory 0, at' 200, .settle 0]).bal bob == 900000000),
   ("3.B1 the amount can't lie: exactly the amount moves",
      let s := go [pay alice bob 123456 1, at' 200, .settle 0]
      s.bal bob == 123456 && s.bal alice == 1000000000 - 123456),
   ("3.B2 no overdraft: spending more than the balance is refused",
      let s := go [pay alice bob 2000000000 1, at' 200, .settle 0]
      s.queue.isEmpty && s.bal alice == 1000000000),
   ("3.B3 no double spend: two 600M transfers from 1,000M — the second is refused at the door",
      let s := go [pay alice bob 600000000 1, pay alice carol 600000000 2, at' 200, .settle 0, .settle 1]
      s.bal bob == 600000000 && s.bal carol == 0 && s.bal alice == 400000000),
   ("3.C path traversal is rejected at the edge",
      !safePath "/api/../admin/delete" && !safePath "/api/%2e%2e/admin" && !safePath "/api//x" &&
      safePath "/api/orders/7"),
   ("3.D self-chosen approvers can't release anyone",
      let s := go [freezeBy [1, 2] mallory 0]
      (run demoAuth s [releaseBy [900, 901] mallory 1]).frozen.contains mallory),
   ("3.E a transfer in someone else's name without their signature is rejected",
      (go [.submit alice mallory 100 1 (sign 0 [])]).queue.isEmpty),
   ("3.F proof entries must be bytes",
      !proofBytesOK [10 ^ 50] && proofBytesOK [0, 255, 7]),
   ("+ two simultaneous faults can't cancel out: a replayed transfer for another deployment is still rejected",
      (go [pay alice bob 100 1, .submit alice bob 100 1 (sign alice (payMsg otherCfg alice bob 100 1))]).queue.length == 1),
   ("+ a freeze freezes: a frozen key can't move money but can still receive it",
      let s := go [pay mallory carol 100 1, pay alice mallory 50 1, freezeBy [1, 2] mallory 0, at' 200, .settle 0, .settle 1]
      s.bal mallory == 1000000050 && s.bal carol == 0),
   -- Round 4
   ("4.A only the clock key moves time: a thief's tick, a backwards tick and another deployment's tick do nothing",
      let s := go [pay alice mallory 900000000 1, .tick 100000 (sign mallory (tickMsg demoCfg 100000)),
                   .tick 100000 (sign clock (tickMsg otherCfg 100000)), .settle 0]
      let s2 := go [at' 300, at' 100]
      s.now == 0 && s.bal mallory == 1000000000 && s2.now == 300),
   ("4.B draining over time doesn't dodge the hold: what was just moved counts",
      let s := go [pay alice bob 300000000 1, at' 200, .settle 0, pay alice bob 300000000 2]
      decide (holdFor 300000000 < holdFor 600000000) && s.queue.any (fun e => decide (holdFor 600000000 ≤ e.hold))),
   ("4.C first in, first out: a later transfer can't jump the payer's queue",
      let s := go [pay alice bob 100 1, pay alice carol 200 2, at' 200, .settle 1]
      let s2 := run demoAuth s [.settle 0, .settle 1]
      s.bal carol == 0 && s2.bal bob == 100 && s2.bal carol == 200),
   ("4.D one approver can only freeze temporarily, and can't make it lasting or lift a lasting one",
      let s := go [freezeBy [1] alice 0]
      let s2 := run demoAuth s [at' 400]
      let s3 := go [freezeBy [1, 2] mallory 0, releaseBy [1] mallory 1]
      isFrozen s alice && !s.frozen.contains alice && !isFrozen s2 alice && s3.frozen.contains mallory),
   ("4.E genesis is checked: duplicate accounts or fewer than two approvers can't start",
      !validApprovers [1] && !validApprovers [1, 1] && validApprovers [1, 2] &&
      !decide (([alice, alice] : List Nat).Nodup) && twoApprove demoCfg.approvers demoCfg.approvers),
   ("4.F every message is bound to the configuration: change the salt and every signature dies",
      configHash demoCfg != configHash otherCfg &&
      (go [.freeze mallory [(1, sign 1 (freezeMsg otherCfg mallory 0)), (2, sign 2 (freezeMsg otherCfg mallory 0))]]).frozen.isEmpty),
   ("4.G a flood can't starve an honest transfer: Alice's oldest funded transfer settles",
      let s := go [pay mallory carol 300000000 1, pay mallory carol 300000000 2, pay mallory carol 300000000 3,
                   pay alice bob 1000 1, at' 200, .settle 3]
      s.bal bob == 1000),
   ("4.H queued money is reserved: nobody can queue more than they hold",
      let s := go [pay alice bob 700000000 1, pay alice carol 700000000 2, pay alice carol 300000000 3]
      s.queue.length == 2 && queuedBy s alice ≤ s.bal alice),
   -- Round 5
   ("5.A one stolen approver key can't keep an account frozen: one temporary freeze per key, rotation included",
      let s := go [freezeBy [1] alice 0, at' 301, freezeBy [1] alice 1, freezeBy [2] alice 1, freezeBy [3] alice 1]
      let s2 := run demoAuth s [releaseBy [1, 2] alice 1, freezeBy [3] alice 2]
      !isFrozen s alice && isFrozen s2 alice),
   -- Round 6
   ("6.A a release voids every approval signed before it: old freeze signatures can't re-freeze",
      let s := go [freezeBy [1, 2] mallory 0, releaseBy [1, 2] mallory 1, freezeBy [1, 2] mallory 1]
      !isFrozen s mallory),
   ("6.B history doesn't slow the door: velocity keeps only the window, replay checks are O(1)",
      let s := go [pay alice bob 1000 1, pay alice bob 1000 2, at' 200, .settle 0, .settle 1, at' 300,
                   pay alice bob 1000 3, pay alice bob 1000 2, at' 2000]
      s.recent.isEmpty && s.settled.length == 2 && s.queue.length == 1 && s.lastNonce alice == 3),
   -- Round 7: the risk advisor (a neural net's signing key) — it may only delay
   ("7.A advice holds one transfer, exactly until now + d",
      let s := go [pay alice bob 1000 1, adviseBy advisor 0 50, .settle 0]
      let s2 := run demoAuth s [at' 49, .settle 0]
      let s3 := run demoAuth s2 [at' 50, .settle 0]
      s.bal bob == 0 && s2.bal bob == 0 && s3.bal bob == 1000),
   ("7.B advice is capped and must be real: over the cap, zero, the wrong key, another deployment, nothing queued — all refused",
      (go [pay alice bob 1000 1, adviseBy advisor 0 51]).adviceHold 0 == 0 &&
      (go [pay alice bob 1000 1, adviseBy advisor 0 0]).advised.isEmpty &&
      (go [pay alice bob 1000 1, adviseBy mallory 0 50]).adviceHold 0 == 0 &&
      (go [pay alice bob 1000 1, .advise 0 50 (sign advisor (adviseMsg otherCfg 0 50))]).adviceHold 0 == 0 &&
      (go [adviseBy advisor 0 50]).advised.isEmpty),
   ("7.C the advisor can't keep extending a hold: one piece of advice per transfer",
      let s := go [pay alice bob 1000 1, adviseBy advisor 0 50, at' 49, adviseBy advisor 0 50, adviseBy advisor 0 10]
      s.adviceHold 0 == 50),
   ("7.D a decoy can't use up the advisor: the real theft is still held, and the owner cancels it",
      let s := go [pay alice mallory 1 1, adviseBy advisor 0 50, at' 50, .settle 0,
                   pay alice mallory 900000 2, adviseBy advisor 1 50, at' 99, .settle 1]
      let s2 := run demoAuth s [cancelBy alice 1, at' 300, .settle 1]
      s.bal mallory == 1000000001 && s.queue.length == 1 && s2.bal mallory == 1000000001 && s2.queue.isEmpty),
   ("7.E advice moves nothing: the payer still receives money and can still queue",
      let s := go [pay alice bob 1000 1, adviseBy advisor 0 50, pay mallory alice 700 1, .settle 1, pay alice bob 5 2]
      s.bal alice == 1000000700 && s.queue.length == 2 && !isFrozen s alice),
   ("7.F a stolen advisor key can't steal or freeze: it only delays, once, by at most 50 ticks",
      let s := go [pay alice mallory 1000 1, adviseBy advisor 0 50, adviseBy advisor 0 50, at' 50, .settle 0]
      s.bal mallory == 1000001000 && s.frozen.isEmpty && s.tempFrozen.isEmpty),
   ("7.G advice on one transfer never holds another",
      let s := go [pay alice bob 1000 1, pay mallory bob 1000 1, adviseBy advisor 0 50, .settle 1, .settle 0]
      s.bal bob == 1000 && s.queue.length == 1),
   ("7.H an advice signature names one transfer: it can't be moved to another",
      (go [pay alice bob 1000 1, pay alice bob 1000 2, .advise 1 50 (sign advisor (adviseMsg demoCfg 0 50))]).adviceHold 1 == 0),
   -- Round 8: opening accounts after genesis
   ("8.A opening needs a configured approver's co-signature: self-approval, a stranger, a forged approval — all refused",
      let m := openMsg demoCfg 333
      (go [.«open» 333 (sign 333 m) 333 (sign 333 m)]).accounts == demoCfg.accounts &&
      (go [.«open» 333 (sign 333 m) 900 (sign 900 m)]).accounts == demoCfg.accounts &&
      (go [.«open» 333 (sign 333 m) 1 (sign 333 m)]).accounts == demoCfg.accounts &&
      (go [openBy 333 1]).accounts == demoCfg.accounts ++ [333]),
   ("8.B opening needs the new key's own signature: an approver or a thief signing for it is refused",
      let m := openMsg demoCfg 333
      (go [.«open» 333 (sign 1 m) 1 (sign 1 m)]).accounts == demoCfg.accounts &&
      (go [.«open» 333 (sign mallory m) 1 (sign 1 m)]).accounts == demoCfg.accounts),
   ("8.C swapped signatures, or signatures for another id, open nothing",
      let m := openMsg demoCfg 333
      (go [.«open» 333 (sign 1 m) 1 (sign 333 m)]).accounts == demoCfg.accounts &&
      (go [.«open» 444 (sign 444 m) 1 (sign 1 m)]).accounts == demoCfg.accounts),
   ("8.D an existing account can't be opened again (which would wipe its balance)",
      let s := go [openBy alice 1, openBy mallory 2, openBy bob 3]
      s.accounts == demoCfg.accounts && s.bal alice == 1000000000 && s.bal mallory == 1000000000),
   ("8.E approver, clock and advisor ids can't become accounts; without an advisor its id is ordinary",
      (go [openBy 1 2, openBy 2 1, openBy 3 1, openBy clock 1, openBy advisor 1]).accounts == demoCfg.accounts &&
      (run demoAuth (genesis noAdvisorCfg bal0) [openIn noAdvisorCfg advisor 1]).accounts.contains advisor),
   ("8.F the cap holds: with room for two, the third open is refused",
      (go [openBy 333 1, openBy 444 2, openBy 555 3]).accounts == demoCfg.accounts ++ [333, 444]),
   ("8.G cap 0 means opening is off, and such a deployment keeps its old fingerprint",
      (run demoAuth (genesis closedCfg bal0) [openIn closedCfg 333 1]).accounts == closedCfg.accounts &&
      configHash closedCfg == hashList [1, 4, alice, bob, mallory, carol, 3, 1, 2, 3, clock, 3, 500, 300, advisor, 50] &&
      configHash closedCfg != configHash demoCfg),
   ("8.H an open signed for another deployment is refused, whole or in part",
      (go [openIn otherCfg 333 1]).accounts == demoCfg.accounts &&
      (go [.«open» 333 (sign 333 (openMsg demoCfg 333)) 1 (sign 1 (openMsg otherCfg 333))]).accounts == demoCfg.accounts),
   ("8.I a replayed open does nothing: it neither adds the id twice nor resets a funded account",
      let s := go [openBy 333 1, pay alice 333 1000 1, at' 200, .settle 0, openBy 333 1, openBy 333 2]
      s.accounts == demoCfg.accounts ++ [333] && s.bal 333 == 1000),
   ("8.J an opened account receives, pays and can be frozen; before opening it can do none of it",
      let s0 := go [pay alice 333 1000 1, freezeBy [1, 2] 333 0]
      let s := go [openBy 333 1, pay alice 333 1000 1, at' 200, .settle 0, pay 333 bob 400 1, at' 400, .settle 1]
      let s2 := run demoAuth s [pay 333 bob 100 2, freezeBy [1, 2] 333 0, at' 600, .settle 2]
      s0.queue.isEmpty && s0.frozen.isEmpty && s.bal 333 == 600 && s.bal bob == 400 &&
      s2.frozen.contains 333 && s2.bal 333 == 600 && s2.queue.length == 1),
   ("8.K opening creates no money, even when the new id carried a stray genesis balance",
      let s := run demoAuth (genesis demoCfg balStray) [openBy 333 1]
      s.bal 333 == 0 && total s.accounts s.bal == total demoCfg.accounts balStray && s.supply == total demoCfg.accounts balStray),
   ("8.L opening moves nothing else: queue, time, balances and freezes stay as they were",
      let s := go [pay alice bob 1000 1, freezeBy [1] mallory 0, at' 10]
      let s2 := run demoAuth s [openBy 333 1]
      s2.queue.length == s.queue.length && s2.now == s.now && s2.bal alice == s.bal alice &&
      isFrozen s2 mallory && s2.nextId == s.nextId),
   -- Round 9: velocity groups (bob and carol are group 5; everyone else, opened accounts too, group 0)
   ("9.A a busy group doesn't slow another: group 0's flood leaves group 5's small transfer unheld",
      let s := go [pay alice bob 1000 1, at' 10, .settle 0, pay mallory alice 900000000 1, pay bob carol 10 1,
                   pay alice carol 10 2]
      s.queue.any (fun e => e.payer == bob && e.hold == 0) &&
      s.queue.any (fun e => e.payer == alice && decide (holdFor 900000000 ≤ e.hold))),
   ("9.B splitting across one group's keys still waits for the group's total",
      let s := go [pay alice bob 300000000 1, pay mallory carol 300000000 1, at' 200, .settle 0, .settle 1,
                   pay bob alice 300000000 1, pay carol alice 300000000 1]
      decide (holdFor 300000000 < holdFor 600000000) &&
      s.queue.any (fun e => e.payer == carol && decide (holdFor 600000000 ≤ e.hold))),
   ("9.C an opened account is in group 0: its flow counts with group 0's, never group 5's",
      let s := go [openBy 333 1, pay alice 333 900000000 1, at' 100, .settle 0, pay 333 mallory 900000000 1]
      groupOf demoCfg 333 == 0 && groupOf demoCfg carol == 5 && groupOf demoCfg alice == 0 &&
      s.queue.any (fun e => e.payer == 333 && decide (holdFor 1800000000 ≤ e.hold))),
   ("9.D groups are in the fingerprint: regrouping voids every signature; no groups hashes as before",
      configHash ungroupedCfg != configHash demoCfg &&
      configHash ungroupedCfg == hashList [1, 4, alice, bob, mallory, carol, 3, 1, 2, 3, clock, 3, 500, 300, advisor, 50, 6] &&
      (go [.submit alice bob 100 1 (sign alice (payMsg ungroupedCfg alice bob 100 1))]).queue.isEmpty),
   -- Round 10: `pqOnly` (mallory, approver 3 and key 444 hold classical keys)
   ("10.A a valid classical signature moves nothing: no payment, no cancel; a post-quantum key still pays her",
      let s := goPq [payIn pqCfg mallory bob 1000 1, payIn pqCfg alice mallory 500 1, cancelIn pqCfg mallory 0,
                     tickIn pqCfg 200, .settle 0, payIn pqCfg mallory bob 1000 1]
      s.queue.isEmpty && s.bal mallory == 1000000500 && s.bal bob == 0 && s.now == 200 &&
      (go [pay mallory bob 1000 1]).queue.length == 1),
   ("10.B a classical approver can't freeze, release or help with either; two post-quantum ones can",
      let s := goPq [freezeIn pqCfg [3] alice 0, freezeIn pqCfg [1, 3] alice 0]
      let s2 := goPq [freezeIn pqCfg [1, 2] alice 0, releaseIn pqCfg [2, 3] alice 1]
      let s3 := run demoAuth s2 [releaseIn pqCfg [1, 2] alice 1]
      !isFrozen s alice && s2.frozen.contains alice && !isFrozen s3 alice && (go [freezeBy [3] alice 0]).tempFrozen.length == 1),
   ("10.C one classical signature spoils the whole event, even beside two good approvals",
      let s := goPq [freezeIn pqCfg [1, 2, 3] alice 0]
      s.frozen.isEmpty && s.captures alice == 0 && (goPq [freezeIn pqCfg [1, 2] alice 0]).frozen.contains alice),
   ("10.D opening needs both signatures post-quantum: a classical owner or a classical approver opens nothing",
      (goPq [openIn pqCfg 444 1, openIn pqCfg 333 3]).accounts == pqCfg.accounts &&
      (goPq [openIn pqCfg 333 1]).accounts == pqCfg.accounts ++ [333] &&
      (go [openBy 444 1, openBy 333 3]).accounts == demoCfg.accounts ++ [444, 333]),
   ("10.E a classical clock can't move time and a classical advisor can't hold: their valid signatures are refused",
      let c : Config := { pqCfg with clockKey := 444, advisorKey := 3 }
      let off : Config := { c with pqOnly := false }
      let es (c : Config) : List (Event Sig) :=
        [payIn c alice bob 1000 1, .tick 5 (sign 444 (tickMsg c 5)), .advise 0 50 (sign 3 (adviseMsg c 0 50))]
      let s := run demoAuth (genesis c bal0) (es c)
      let s2 := run demoAuth (genesis off bal0) (es off)
      s.queue.length == 1 && s.now == 0 && s.advised.isEmpty && s2.now == 5 && s2.adviceHold 0 == 55),
   ("10.F the setting is in the fingerprint: signatures don't carry over, and off hashes as before",
      configHash pqCfg != configHash demoCfg &&
      configHash demoCfg == hashList [1, 4, alice, bob, mallory, carol, 3, 1, 2, 3, clock, 3, 500, 300, advisor, 50, 6,
                                      2, bob, 5, carol, 5] &&
      (goPq [pay alice bob 100 1]).queue.isEmpty && (go [payIn pqCfg alice bob 100 1]).queue.isEmpty)]
end ZeptoverseAudit

def declarationFloor : Nat := 480

#eval show CommandElabM Unit from do
  let env ← getEnv
  let some modIdx := env.getModuleIdx? `Zeptoverse
    | throwError "⛔ ZEPTOVERSE AUDIT: module Zeptoverse is not loaded"
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let mut checked : Nat := 0
  let mut problems : Array String := #[]
  let consts := env.constants.fold (fun acc n ci => acc.push (n, ci)) (#[] : Array (Name × ConstantInfo))
  for (n, ci) in consts do
    unless env.getModuleIdxFor? n == some modIdx do continue
    checked := checked + 1
    if let .axiomInfo _ := ci then problems := problems.push s!"axiom declared: {n}"
    let autoCtorIdx := match n with
      | .str p "ctorIdx" => (env.find? p).any (fun c => c matches .inductInfo _)
      | _ => false
    if let some impl := Lean.Compiler.getImplementedBy? env n then
      unless autoCtorIdx && impl == n ++ `_impl do problems := problems.push s!"runtime swap: {n} ↦ {impl}"
    if Lean.isExtern env n then problems := problems.push s!"extern: {n}"
    if ci matches .thmInfo _ || ci matches .defnInfo _ then
      let axs ← liftCoreM (collectAxioms n)
      let bad := axs.filter (fun a => !allowed.contains a)
      unless bad.isEmpty do problems := problems.push s!"{n} uses {bad}"
  if checked < declarationFloor then
    problems := problems.push s!"only {checked} declarations (floor {declarationFloor}) — something was removed"
  for (name, ok) in ZeptoverseAudit.auditTests do
    unless ok do problems := problems.push s!"audit re-run failed: {name}"
  unless Zeptoverse.attackTestsOK == ZeptoverseAudit.auditTests.all (·.2) do
    problems := problems.push "attackTestsOK disagrees with the audit's own re-run — verdict tampered"
  unless (List.range 200).all (fun i => Zeptoverse.storm (UInt64.ofNat (i * 40503 + 987654321)) 200 &&
      Zeptoverse.pqStorm (UInt64.ofNat (i * 40503 + 123456789)) 200) do problems := problems.push "random storms failed (seeds the gate didn't use)"
  if problems.isEmpty then
    logInfo m!"✅ ZEPTOVERSE AUDIT (external): {checked} declarations verified; every guarantee pinned; {ZeptoverseAudit.auditTests.length} attack tests re-run; 400 fresh storms."
  else
    throwError m!"⛔ ZEPTOVERSE AUDIT BLOCKED:\n{problems.toList}"
