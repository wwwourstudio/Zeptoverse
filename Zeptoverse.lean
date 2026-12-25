/-
  Zeptoverse — one small, formally verified state machine that holds money and decides who may
  move it. Every guarantee is proved to hold after EVERY possible sequence of events.

  It is deliberately light: each event is a few list scans and at most two balance updates, so
  it runs on any CPU. Heavy work (proof generation, bulk hashing, batch signature checks) runs
  outside, on GPUs, and reaches Zeptoverse only as signed events.
-/
import Lean

set_option warningAsError true

namespace Zeptoverse

/-! ## Primitives -/

/-- Toy 64-bit mixer, stand-in for SHA3 / BLAKE3 (used only for the config fingerprint). -/
def mix (a b : Nat) : Nat := (a * 6364136223846793005 + b * 1442695040888963407 + 1) % 2 ^ 64

def hashList (xs : List Nat) : Nat := xs.foldl mix (mix 0 xs.length)

/-- xorshift64* — deterministic randomness for the random-storm tests. -/
def xorshiftStar (s : UInt64) : UInt64 :=
  let s := s ^^^ (s >>> 12)
  let s := s ^^^ (s <<< 25)
  s ^^^ (s >>> 27)

/-- The one question Zeptoverse asks a signature scheme: does this signature verify for this key
and this exact message? Unforgeability (ML-DSA, Ed25519, passkeys, Ethereum and
Bitcoin wallets) is the one assumption. -/
structure AuthScheme (Sig : Type) where
  verify : Nat → List Nat → Sig → Bool
  pq : Sig → Bool                  -- made with a post-quantum key (ML-DSA); used only when `Config.pqOnly` is on

/-! ## Velocity holds -/

def holdTiers : List Nat := (List.range 17).map fun k => 1000000 * 2 ^ k

def holdFor (w : Nat) : Nat := 6 * (holdTiers.filter (· ≤ w)).length

theorem filter_le_length_mono (l : List Nat) {a b : Nat} (h : a ≤ b) :
    (l.filter (· ≤ a)).length ≤ (l.filter (· ≤ b)).length := by
  induction l with
  | nil => simp
  | cons x xs ih =>
    simp only [List.filter_cons]
    by_cases ha : x ≤ a
    · have hb : x ≤ b := Nat.le_trans ha h
      simp [ha, hb]; omega
    · by_cases hb : x ≤ b
      · simp [ha, hb]; omega
      · simp [ha, hb]; omega

theorem heavier_waits_longer {w₁ w₂ : Nat} (h : w₁ ≤ w₂) : holdFor w₁ ≤ holdFor w₂ := by
  unfold holdFor
  exact Nat.mul_le_mul_left 6 (filter_le_length_mono _ h)

/-! ## Configuration -/

/-- At least two different approvers. -/
def validApprovers (l : List Nat) : Bool := l.any fun a => l.any fun b => a != b

def twoApprove (approvers approvals : List Nat) : Bool :=
  approvers.any fun a => approvers.any fun b => a != b && approvals.contains a && approvals.contains b

/-- Fixed at genesis; no event can change it. Genesis is rejected unless the accounts are
distinct and there are at least two different approvers. -/
structure Config where
  salt : Nat                       -- random per deployment, so no two gateways share a fingerprint
  accounts : List Nat
  accounts_nodup : accounts.Nodup
  approvers : List Nat
  approvers_ok : validApprovers approvers = true
  clockKey : Nat                   -- the only key that can move time
  maxQueued : Nat
  windowLen : Nat                  -- how far back velocity looks
  freezeLen : Nat                  -- how long a one-approver freeze lasts
  advisorKey : Nat                 -- the risk advisor (a model's signing key): it can only delay
  maxAdvice : Nat                  -- the longest delay one piece of advice can impose (0 = no advisor)
  maxAccounts : Nat                -- the most accounts there may ever be (0 = no opening after genesis)
  groups : List (Nat × Nat)        -- (account, group): velocity is counted per group; unlisted ids are group 0
  pqOnly : Bool                    -- on: an event carrying any signature that isn't post-quantum changes nothing

/-- Fingerprint of the whole configuration; every signed message carries it. A deployment with no
advisor (`maxAdvice = 0`) hashes exactly as before advice existed, one that can't open accounts
(`maxAccounts = 0`) exactly as before opening existed, one with no groups exactly as before
groups existed, and one that also takes classical signatures exactly as before `pqOnly` existed.
(The mark is a 0 at the end: `maxAdvice`, `maxAccounts` and a deployment's listed groups, the
other things that can come last, are at least 1.) -/
def configHash (c : Config) : Nat :=
  hashList ([c.salt, c.accounts.length] ++ c.accounts ++ [c.approvers.length] ++ c.approvers ++
            [c.clockKey, c.maxQueued, c.windowLen, c.freezeLen] ++
            (if c.maxAdvice = 0 then [] else [c.advisorKey, c.maxAdvice]) ++
            (if c.maxAccounts = 0 then [] else [c.maxAccounts]) ++
            (if c.groups.isEmpty then [] else c.groups.length :: c.groups.flatMap fun g => [g.1, g.2]) ++
            (if c.pqOnly then [0] else []))

/-- **A valid configuration can always release:** if every approver signs, two different ones did. -/
theorem config_can_release (c : Config) : twoApprove c.approvers c.approvers = true := by
  have h := c.approvers_ok
  simp only [validApprovers, List.any_eq_true, bne_iff_ne, ne_eq] at h
  obtain ⟨a, ha, b, hb, hab⟩ := h
  simp only [twoApprove, List.any_eq_true, Bool.and_eq_true, bne_iff_ne, ne_eq, List.contains_iff_mem]
  exact ⟨a, ha, b, hb, ⟨hab, ha⟩, hb⟩

/-! ## State and events -/

structure Entry (S : Type) where
  id : Nat
  payer : Nat
  payee : Nat
  amount : Nat
  nonce : Nat
  sig : S
  submittedAt : Nat
  hold : Nat

structure State (S : Type) where
  cfg : Config
  accounts : List Nat                -- genesis accounts, then opened ones in order (only grows)
  now : Nat
  bal : Nat → Nat
  supply : Nat
  nextId : Nat
  lastNonce : Nat → Nat              -- each payer's nonces must rise: O(1) replay check
  queue : List (Entry S)
  settled : List (Entry S × Nat)     -- with the time it settled (history; never scanned at run time)
  recent : List (Nat × Nat × Nat)    -- (payer, amount, settledAt) inside the velocity window only
  cancelled : List Nat
  frozen : List Nat                  -- lasting freezes (two approvers)
  tempFrozen : List (Nat × Nat)      -- one-approver freezes: (key, until)
  tempUsed : List Nat                -- keys that already had their one single-approver freeze
  captures : Nat → Nat               -- freeze count per key
  adviceHold : Nat → Nat             -- advice: transfer `id` may not settle before this time
  advised : List Nat                 -- transfers that already had their one piece of advice

inductive Event (S : Type)
  | submit (payer payee amount nonce : Nat) (sig : S)
  | cancel (id : Nat) (sig : S)
  | settle (id : Nat)
  | freeze (key : Nat) (approvals : List (Nat × S))
  | release (key : Nat) (approvals : List (Nat × S))
  | tick (newNow : Nat) (sig : S)
  | advise (id extra : Nat) (sig : S)
  | «open» (k : Nat) (sig : S) (approver : Nat) (approval : S)

/-! ## Signed messages: every one carries the configuration fingerprint -/

def payMsg (c : Config) (payer payee amount nonce : Nat) : List Nat := [1, configHash c, payer, payee, amount, nonce]
def cancelMsg (c : Config) (id : Nat) : List Nat := [2, configHash c, id]
def freezeMsg (c : Config) (k n : Nat) : List Nat := [3, configHash c, k, n]
def relMsg (c : Config) (k n : Nat) : List Nat := [4, configHash c, k, n]
def tickMsg (c : Config) (t : Nat) : List Nat := [5, configHash c, t]
def adviseMsg (c : Config) (id d : Nat) : List Nat := [6, configHash c, id, d]
def openMsg (c : Config) (k : Nat) : List Nat := [7, configHash c, k]

/-- **Every signed message is bound to one configuration.** -/
theorem pay_binds_config (c c' : Config) (p q a n : Nat) (h : payMsg c p q a n = payMsg c' p q a n) :
    configHash c = configHash c' := by
  simp [payMsg] at h; exact h

/-! ## Helpers -/

def upd (f : Nat → Nat) (a v : Nat) : Nat → Nat := fun x => if x = a then v else f x

def total (accts : List Nat) (f : Nat → Nat) : Nat := (accts.map f).sum

/-- Amount queued by payer `p` in a list of entries. -/
def qsum {S : Type} : List (Entry S) → Nat → Nat
  | [], _ => 0
  | x :: xs, p => (if x.payer == p then x.amount else 0) + qsum xs p

def queuedBy {S : Type} (s : State S) (p : Nat) : Nat := qsum s.queue p
def queuedAll {S : Type} (s : State S) : Nat := (s.queue.map (·.amount)).sum

/-- What `p` moved out within the velocity window. -/
def recentOut {S : Type} (s : State S) (p : Nat) : Nat :=
  ((s.recent.filter fun x => x.1 == p && decide (s.now < x.2.2 + s.cfg.windowLen)).map (·.2.1)).sum

def recentAll {S : Type} (s : State S) : Nat :=
  ((s.recent.filter fun x => decide (s.now < x.2.2 + s.cfg.windowLen)).map (·.2.1)).sum

/-- The velocity group of key `k`: the first one the configuration lists for it, else group 0.
Every key not listed, including every account opened later, shares group 0. -/
def groupOf (c : Config) (k : Nat) : Nat := ((c.groups.find? (·.1 == k)).map (·.2)).getD 0

/-- What group `g`'s keys moved out within the velocity window. -/
def recentGroup {S : Type} (s : State S) (g : Nat) : Nat :=
  ((s.recent.filter fun x => groupOf s.cfg x.1 == g && decide (s.now < x.2.2 + s.cfg.windowLen)).map (·.2.1)).sum

/-- What group `g`'s keys have queued. -/
def queuedGroup {S : Type} (s : State S) (g : Nat) : Nat :=
  ((s.queue.filter fun e => groupOf s.cfg e.payer == g).map (·.amount)).sum

/-- The hold, computed by Zeptoverse: what this payer moved recently + has queued + this transfer,
or the same for the payer's whole group, whichever is larger. Splitting over time or across the
group's keys doesn't shorten it, and the sender has no input into it. With no groups configured,
every key is in group 0 and the group term is everyone's (`hold_without_groups_is_global`). -/
def holdOf {S : Type} (s : State S) (p amt : Nat) : Nat :=
  max (holdFor (recentOut s p + queuedBy s p + amt))
      (holdFor (recentGroup s (groupOf s.cfg p) + queuedGroup s (groupOf s.cfg p) + amt))

def isFrozen {S : Type} (s : State S) (k : Nat) : Bool :=
  s.frozen.contains k || s.tempFrozen.any fun t => t.1 == k && decide (s.now < t.2)

def verifiedBy {S : Type} (A : AuthScheme S) (msg : List Nat) (approvals : List (Nat × S)) : List Nat :=
  approvals.filterMap fun a => if A.verify a.1 msg a.2 then some a.1 else none

def submitOK {S : Type} (A : AuthScheme S) (s : State S) (payer payee amount nonce : Nat) (sig : S) : Bool :=
  A.verify payer (payMsg s.cfg payer payee amount nonce) sig && decide (s.lastNonce payer < nonce) &&
  payer != payee && s.accounts.contains payer && s.accounts.contains payee &&
  decide (0 < amount) && !isFrozen s payer &&
  decide ((s.queue.filter (·.payer == payer)).length < s.cfg.maxQueued) &&
  decide (queuedBy s payer + amount ≤ s.bal payer)

/-- Only the payer's oldest queued transfer may settle. -/
def isOldest {S : Type} (s : State S) (e : Entry S) : Bool := s.queue.all fun x => x.payer != e.payer || decide (e.id ≤ x.id)

def settleOK {S : Type} (s : State S) (e : Entry S) : Bool :=
  decide (e.submittedAt + e.hold ≤ s.now) && !isFrozen s e.payer && decide (e.amount ≤ s.bal e.payer) && isOldest s e &&
  decide (s.adviceHold e.id ≤ s.now)

/-- Opening account `k`: a fresh id that is no approver, clock or (live) advisor key, under the cap,
signed by the new key and co-signed by one configured approver, both over this deployment. -/
def openOK {S : Type} (A : AuthScheme S) (s : State S) (k : Nat) (sig : S) (a : Nat) (ap : S) : Bool :=
  !s.accounts.contains k &&
  (!s.cfg.approvers.contains k && k != s.cfg.clockKey && (s.cfg.maxAdvice == 0 || k != s.cfg.advisorKey)) &&
  decide (s.accounts.length < s.cfg.maxAccounts) &&
  A.verify k (openMsg s.cfg k) sig &&
  (s.cfg.approvers.contains a && A.verify a (openMsg s.cfg k) ap)

/-- `openOK` is exactly acceptance conditions 1–5. -/
theorem openOK_iff {S : Type} (A : AuthScheme S) (s : State S) (k : Nat) (sig : S) (a : Nat) (ap : S) :
    openOK A s k sig a ap = true ↔
      k ∉ s.accounts ∧
      (k ∉ s.cfg.approvers ∧ k ≠ s.cfg.clockKey ∧ (s.cfg.maxAdvice = 0 ∨ k ≠ s.cfg.advisorKey)) ∧
      s.accounts.length < s.cfg.maxAccounts ∧
      A.verify k (openMsg s.cfg k) sig = true ∧
      (a ∈ s.cfg.approvers ∧ A.verify a (openMsg s.cfg k) ap = true) := by
  simp [openOK, and_assoc]

def newEntry {S : Type} (s : State S) (payer payee amount nonce : Nat) (sig : S) : Entry S :=
  ⟨s.nextId, payer, payee, amount, nonce, sig, s.now, holdOf s payer amount⟩

def afterSubmit {S : Type} (s : State S) (payer payee amount nonce : Nat) (sig : S) : State S :=
  { s with
    nextId := s.nextId + 1
    lastNonce := upd s.lastNonce payer nonce
    queue := newEntry s payer payee amount nonce sig :: s.queue }

/-! ## The step function -/

/-- What an event does once its signatures are of an accepted kind. -/
def applyEvent {S : Type} (A : AuthScheme S) (s : State S) : Event S → State S
  | .submit payer payee amount nonce sig =>
    if submitOK A s payer payee amount nonce sig then afterSubmit s payer payee amount nonce sig else s
  | .cancel id sig =>
    match s.queue.find? (·.id == id) with
    | some e =>
      if A.verify e.payer (cancelMsg s.cfg id) sig then
        { s with queue := s.queue.filter (·.id != id), cancelled := id :: s.cancelled }
      else s
    | none => s
  | .settle id =>
    match s.queue.find? (·.id == id) with
    | some e =>
      if settleOK s e then
        { s with bal := upd (upd s.bal e.payer (s.bal e.payer - e.amount)) e.payee (s.bal e.payee + e.amount),
                 queue := s.queue.filter (·.id != id), settled := (e, s.now) :: s.settled,
                 recent := (e.payer, e.amount, s.now) :: s.recent }
      else s
    | none => s
  | .freeze k approvals =>
    let v := (verifiedBy A (freezeMsg s.cfg k (s.captures k)) approvals).filter s.cfg.approvers.contains
    if !s.accounts.contains k then s
    else if twoApprove s.cfg.approvers v then
      { s with frozen := k :: s.frozen, captures := upd s.captures k (s.captures k + 1) }
    else if !v.isEmpty && !s.tempUsed.contains k then
      { s with tempFrozen := (k, s.now + s.cfg.freezeLen) :: s.tempFrozen, tempUsed := k :: s.tempUsed,
               captures := upd s.captures k (s.captures k + 1) }
    else s
  | .release k approvals =>
    if twoApprove s.cfg.approvers (verifiedBy A (relMsg s.cfg k (s.captures k)) approvals) then
      { s with frozen := s.frozen.filter (· != k), tempFrozen := s.tempFrozen.filter (·.1 != k),
               tempUsed := s.tempUsed.filter (· != k), captures := upd s.captures k (s.captures k + 1) }
    else s
  | .tick t sig =>
    if decide (s.now < t) && A.verify s.cfg.clockKey (tickMsg s.cfg t) sig then
      { s with now := t, recent := s.recent.filter (fun r => decide (t < r.2.2 + s.cfg.windowLen)),
               tempFrozen := s.tempFrozen.filter (fun x => decide (t < x.2)) }
    else s
  | .advise i d sig =>
    if s.queue.any (·.id == i) && decide (0 < d) && decide (d ≤ s.cfg.maxAdvice) && !s.advised.contains i &&
        A.verify s.cfg.advisorKey (adviseMsg s.cfg i d) sig then
      { s with adviceHold := upd s.adviceHold i (s.now + d), advised := i :: s.advised }
    else s
  | .«open» k sig a ap =>
    if openOK A s k sig a ap then { s with accounts := s.accounts ++ [k], bal := upd s.bal k 0 } else s

/-- Every signature an event carries, whoever made it. Settling carries none. -/
def signatures {S : Type} : Event S → List S
  | .submit _ _ _ _ sig => [sig]
  | .cancel _ sig => [sig]
  | .settle _ => []
  | .freeze _ approvals => approvals.map (·.2)
  | .release _ approvals => approvals.map (·.2)
  | .tick _ sig => [sig]
  | .advise _ _ sig => [sig]
  | .«open» _ sig _ approval => [sig, approval]

/-- With `pqOnly` on, every signature in the event must be post-quantum: one classical signature,
even an extra approval that wouldn't have counted, refuses the whole event. -/
def kindsOK {S : Type} (A : AuthScheme S) (c : Config) (e : Event S) : Bool := !c.pqOnly || (signatures e).all A.pq

def step {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) : State S :=
  if kindsOK A s.cfg e then applyEvent A s e else s

/-- A step does what the event does, or nothing. -/
theorem step_cases {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) :
    step A s e = s ∨ step A s e = applyEvent A s e := by
  unfold step; split
  · exact Or.inr rfl
  · exact Or.inl rfl

def run {S : Type} (A : AuthScheme S) : State S → List (Event S) → State S
  | s, [] => s
  | s, e :: es => run A (step A s e) es

def genesis {S : Type} (cfg : Config) (bal : Nat → Nat) : State S :=
  ⟨cfg, cfg.accounts, 0, bal, total cfg.accounts bal, 0, fun _ => 0, [], [], [], [], [], [], [], fun _ => 0, fun _ => 0, []⟩

/-! ## Ledger arithmetic -/

theorem total_upd_notmem (l : List Nat) (f : Nat → Nat) (a v : Nat) (h : a ∉ l) :
    total l (upd f a v) = total l f := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    have hx : x ≠ a := fun e => h (e ▸ List.mem_cons_self ..)
    have hxs : a ∉ xs := fun m => h (List.mem_cons_of_mem _ m)
    simp only [total, List.map_cons, List.sum_cons] at ih ⊢
    rw [ih hxs]
    simp [upd, hx]

theorem total_upd (l : List Nat) (hn : l.Nodup) (f : Nat → Nat) (a v : Nat) (h : a ∈ l) :
    total l (upd f a v) + f a = total l f + v := by
  induction l with
  | nil => simp at h
  | cons x xs ih =>
    rw [List.nodup_cons] at hn
    simp only [total, List.map_cons, List.sum_cons] at ih ⊢
    by_cases hx : x = a
    · subst hx
      have := total_upd_notmem xs f x v hn.1
      simp only [total] at this
      have hux : upd f x v x = v := by simp [upd]
      rw [hux, this]; omega
    · have ha : a ∈ xs := by
        rcases List.mem_cons.1 h with h | h
        · exact absurd h.symm hx
        · exact h
      have := ih hn.2 ha
      have hux : upd f a v x = f x := by simp [upd, hx]
      rw [hux]
      omega

theorem total_append_one (l : List Nat) (f : Nat → Nat) (k : Nat) : total (l ++ [k]) f = total l f + f k := by
  simp [total]

theorem transfer_conserves (l : List Nat) (hn : l.Nodup) (f : Nat → Nat) (p q amt : Nat)
    (hp : p ∈ l) (hq : q ∈ l) (hpq : p ≠ q) (hamt : amt ≤ f p) :
    total l (upd (upd f p (f p - amt)) q (f q + amt)) = total l f := by
  have h1 := total_upd l hn f p (f p - amt) hp
  have h2 := total_upd l hn (upd f p (f p - amt)) q (f q + amt) hq
  have hq' : upd f p (f p - amt) q = f q := by simp [upd, Ne.symm hpq]
  rw [hq'] at h2
  omega

/-! ## Queue arithmetic -/

theorem qsum_filter_le {S : Type} (l : List (Entry S)) (r : Entry S → Bool) (p : Nat) :
    qsum (l.filter r) p ≤ qsum l p := by
  induction l with
  | nil => simp [qsum]
  | cons x xs ih =>
    by_cases hr : r x = true
    · simp only [List.filter_cons, hr, ↓reduceIte, qsum]; omega
    · simp only [List.filter_cons, hr, qsum]; simp; omega

/-- Removing an entry `x` (and anything else `r` rejects) lowers its payer's queued total by at
least `x.amount`. -/
theorem qsum_remove {S : Type} (l : List (Entry S)) (r : Entry S → Bool) (x : Entry S)
    (hx : x ∈ l) (hr : r x = false) : qsum (l.filter r) x.payer + x.amount ≤ qsum l x.payer := by
  induction l with
  | nil => simp at hx
  | cons y ys ih =>
    rcases List.mem_cons.1 hx with rfl | hx
    · have := qsum_filter_le ys r x.payer
      simp only [List.filter_cons, hr, qsum]; simp; omega
    · have := ih hx
      by_cases hy : r y = true
      · simp only [List.filter_cons, hy, ↓reduceIte, qsum]; omega
      · simp only [List.filter_cons, hy, qsum]; simp; omega

theorem qsum_eq_zero {S : Type} (l : List (Entry S)) (p : Nat) (h : ∀ e ∈ l, e.payer ≠ p) : qsum l p = 0 := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    have hx : (x.payer == p) = false := by simpa using h x (List.mem_cons_self ..)
    simp only [qsum, hx]
    simpa using ih (fun e he => h e (List.mem_cons_of_mem _ he))

theorem amount_le_qsum {S : Type} (l : List (Entry S)) (x : Entry S) (hx : x ∈ l) : x.amount ≤ qsum l x.payer := by
  have := qsum_remove l (fun _ => false) x hx rfl
  omega

/-! ## The invariant -/

def entries {S : Type} (s : State S) : List (Entry S) := s.queue ++ s.settled.map Prod.fst

theorem mem_entries {S : Type} (s : State S) (x : Entry S) :
    x ∈ entries s ↔ x ∈ s.queue ∨ ∃ t, (x, t) ∈ s.settled := by
  simp only [entries, List.mem_append, List.mem_map]
  constructor
  · rintro (h | ⟨⟨a, t⟩, h, rfl⟩)
    · exact Or.inl h
    · exact Or.inr ⟨t, h⟩
  · rintro (h | ⟨t, h⟩)
    · exact Or.inl h
    · exact Or.inr ⟨(x, t), h, rfl⟩

/-- Everything that must be true in every reachable state. -/
structure Inv {S : Type} (A : AuthScheme S) (s : State S) : Prop where
  conserve : total s.accounts s.bal = s.supply
  qwf : ∀ e ∈ s.queue, e.payer ≠ e.payee ∧ e.payer ∈ s.accounts ∧ e.payee ∈ s.accounts
  qauth : ∀ e ∈ s.queue, A.verify e.payer (payMsg s.cfg e.payer e.payee e.amount e.nonce) e.sig = true
  qhold : ∀ e ∈ s.queue, holdFor e.amount ≤ e.hold
  qNotCancelled : ∀ e ∈ s.queue, e.id ∉ s.cancelled
  sauth : ∀ p ∈ s.settled, A.verify p.1.payer (payMsg s.cfg p.1.payer p.1.payee p.1.amount p.1.nonce) p.1.sig = true
  saged : ∀ p ∈ s.settled, p.1.submittedAt + p.1.hold ≤ p.2
  shold : ∀ p ∈ s.settled, holdFor p.1.amount ≤ p.1.hold
  sNotCancelled : ∀ p ∈ s.settled, p.1.id ∉ s.cancelled
  cancelledLt : ∀ c ∈ s.cancelled, c < s.nextId
  qsDisjoint : ∀ e ∈ s.queue, ∀ p ∈ s.settled, e.id ≠ p.1.id
  idLt : ∀ e ∈ entries s, e.id < s.nextId
  nonceLe : ∀ e ∈ entries s, e.nonce ≤ s.lastNonce e.payer
  noReplay : ∀ x ∈ entries s, ∀ y ∈ entries s, x.payer = y.payer → x.nonce = y.nonce → x.id = y.id
  idsUnique : ∀ x ∈ entries s, ∀ y ∈ entries s, x.id = y.id → x = y
  /-- Every payer can cover everything they have queued. -/
  solvent : ∀ p, qsum s.queue p ≤ s.bal p
  /-- No account is listed twice… -/
  nodup : s.accounts.Nodup
  /-- …the genesis accounts are all still there… -/
  cfgSub : s.cfg.accounts ⊆ s.accounts
  /-- …and only accounts are ever frozen. -/
  frozenIn : ∀ x ∈ s.frozen, x ∈ s.accounts
  tempIn : ∀ x ∈ s.tempFrozen, x.1 ∈ s.accounts

theorem inv_genesis {S : Type} (A : AuthScheme S) (cfg : Config) (bal : Nat → Nat) :
    Inv A (genesis (S := S) cfg bal) := by
  refine ⟨rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, cfg.accounts_nodup, List.Subset.refl _, ?_, ?_⟩ <;>
    simp [genesis, entries, qsum]

theorem find_mem {S : Type} {q : List (Entry S)} {id : Nat} {e : Entry S}
    (h : q.find? (·.id == id) = some e) : e ∈ q ∧ e.id = id :=
  ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

/-- No event changes the configuration… -/
theorem step_cfg {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) : (step A s e).cfg = s.cfg := by
  rcases step_cases A s e with hr | hr <;> rw [hr]
  cases e <;> simp only [applyEvent] <;> (repeat' split) <;> rfl

/-- …or the supply. -/
theorem step_supply {S : Type} (A : AuthScheme S) (s : State S) (e : Event S) :
    (step A s e).supply = s.supply := by
  rcases step_cases A s e with hr | hr <;> rw [hr]
  cases e <;> simp only [applyEvent] <;> (repeat' split) <;> rfl

/-- If a step only removes entries and keeps ids and nonces, the entry invariants carry over. -/
theorem entries_sub {S : Type} {A : AuthScheme S} {s s' : State S} (h : Inv A s)
    (hsub : ∀ x, x ∈ entries s' → x ∈ entries s) (hn : s'.nextId = s.nextId) (hu : s'.lastNonce = s.lastNonce) :
    (∀ e ∈ entries s', e.id < s'.nextId) ∧ (∀ e ∈ entries s', e.nonce ≤ s'.lastNonce e.payer) ∧
    (∀ x ∈ entries s', ∀ y ∈ entries s', x.payer = y.payer → x.nonce = y.nonce → x.id = y.id) ∧
    (∀ x ∈ entries s', ∀ y ∈ entries s', x.id = y.id → x = y) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro e he; rw [hn]; exact h.idLt e (hsub e he)
  · intro e he; rw [hu]; exact h.nonceLe e (hsub e he)
  · intro x hx y hy; exact h.noReplay x (hsub x hx) y (hsub y hy)
  · intro x hx y hy; exact h.idsUnique x (hsub x hx) y (hsub y hy)

/-! ### Each event preserves the invariant -/

section Preserve
variable {S : Type} (A : AuthScheme S) (s : State S) (h : Inv A s)
include h

theorem inv_submit (payer payee amount nonce : Nat) (sig : S) :
    Inv A (applyEvent A s (.submit payer payee amount nonce sig)) := by
  simp only [applyEvent]
  split
  case isFalse => exact h
  case isTrue hok =>
    simp only [submitOK, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, bne_iff_ne, ne_eq,
      List.contains_iff_mem] at hok
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨hv, hfresh⟩, hne⟩, hp⟩, hq⟩, _⟩, _⟩, _⟩, hfund⟩ := hok
    have hent : ∀ x, x ∈ entries (afterSubmit s payer payee amount nonce sig) ↔
        x = newEntry s payer payee amount nonce sig ∨ x ∈ entries s := by
      intro x; simp [entries, afterSubmit]
    simp only [afterSubmit] at hent
    unfold afterSubmit
    refine ⟨h.conserve, ?_, ?_, ?_, ?_, h.sauth, h.saged, h.shold, h.sNotCancelled, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
      h.nodup, h.cfgSub, h.frozenIn, h.tempIn⟩
    · intro e he
      rcases List.mem_cons.1 he with rfl | he
      · exact ⟨by simpa [newEntry] using hne, by simpa [newEntry] using hp, by simpa [newEntry] using hq⟩
      · exact h.qwf e he
    · intro e he
      rcases List.mem_cons.1 he with rfl | he
      · exact hv
      · exact h.qauth e he
    · intro e he
      rcases List.mem_cons.1 he with rfl | he
      · exact Nat.le_trans (heavier_waits_longer (Nat.le_add_left _ _)) (Nat.le_max_left _ _)
      · exact h.qhold e he
    · intro e he
      rcases List.mem_cons.1 he with rfl | he
      · intro hc; exact absurd (h.cancelledLt _ hc) (Nat.lt_irrefl _)
      · exact h.qNotCancelled e he
    · intro c hc; exact Nat.lt_succ_of_lt (h.cancelledLt c hc)
    · intro e he p hp'
      rcases List.mem_cons.1 he with rfl | he
      · have := h.idLt p.1 ((mem_entries s p.1).2 (Or.inr ⟨p.2, hp'⟩)); simp only [newEntry]; omega
      · exact h.qsDisjoint e he p hp'
    · intro x hx
      rcases (hent x).1 hx with rfl | hx
      · exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (h.idLt x hx)
    · intro x hx
      rcases (hent x).1 hx with rfl | hx
      · simp [newEntry, upd]
      · have := h.nonceLe x hx
        by_cases hxp : x.payer = payer
        · simp only [upd, hxp, ↓reduceIte]; rw [hxp] at this; omega
        · simp only [upd, hxp, ↓reduceIte]; exact this
    · intro x hx y hy hpay hnon
      rcases (hent x).1 hx with rfl | hx <;> rcases (hent y).1 hy with rfl | hy
      · rfl
      · exfalso; have := h.nonceLe y hy; simp only [newEntry] at hpay hnon; rw [← hpay, ← hnon] at this; omega
      · exfalso; have := h.nonceLe x hx; simp only [newEntry] at hpay hnon; rw [hpay, hnon] at this; omega
      · exact h.noReplay x hx y hy hpay hnon
    · intro x hx y hy hid
      rcases (hent x).1 hx with rfl | hx <;> rcases (hent y).1 hy with rfl | hy
      · rfl
      · exact absurd hid (Nat.ne_of_gt (h.idLt y hy))
      · exact absurd hid (Nat.ne_of_lt (h.idLt x hx))
      · exact h.idsUnique x hx y hy hid
    · intro p
      simp only [qsum, newEntry]
      by_cases hpp : payer = p
      · subst hpp; simp only [queuedBy] at hfund; simp; omega
      · simp [hpp]; exact h.solvent p

theorem inv_cancel (id : Nat) (sig : S) : Inv A (applyEvent A s (.cancel id sig)) := by
  simp only [applyEvent]
  cases hf : s.queue.find? (·.id == id) with
  | none => simpa using h
  | some e =>
    obtain ⟨he, hid⟩ := find_mem hf
    by_cases hv : A.verify e.payer (cancelMsg s.cfg id) sig = true
    · simp only [hv, ↓reduceIte]
      have hsub : ∀ x, x ∈ entries { s with queue := s.queue.filter (·.id != id), cancelled := id :: s.cancelled } →
          x ∈ entries s := by
        intro x hx
        simp only [entries, List.mem_append, List.mem_filter] at hx ⊢
        rcases hx with ⟨hx, _⟩ | hx
        · exact Or.inl hx
        · exact Or.inr hx
      obtain ⟨i1, i2, i3, i4⟩ := entries_sub h hsub rfl rfl
      refine ⟨h.conserve, ?_, ?_, ?_, ?_, h.sauth, h.saged, h.shold, ?_, ?_, ?_, i1, i2, i3, i4, ?_,
        h.nodup, h.cfgSub, h.frozenIn, h.tempIn⟩
      · intro x hx; exact h.qwf x (List.mem_filter.1 hx).1
      · intro x hx; exact h.qauth x (List.mem_filter.1 hx).1
      · intro x hx; exact h.qhold x (List.mem_filter.1 hx).1
      · intro x hx
        have ⟨hx, hne⟩ := List.mem_filter.1 hx
        simp only [bne_iff_ne, ne_eq] at hne
        intro hc
        rcases List.mem_cons.1 hc with hc | hc
        · exact hne hc
        · exact h.qNotCancelled x hx hc
      · intro p hp hc
        rcases List.mem_cons.1 hc with hc | hc
        · exact h.qsDisjoint e he p hp (by rw [hid, ← hc])
        · exact h.sNotCancelled p hp hc
      · intro c hc
        rcases List.mem_cons.1 hc with rfl | hc
        · rw [← hid]; exact h.idLt e ((mem_entries s e).2 (Or.inl he))
        · exact h.cancelledLt c hc
      · intro x hx p hp
        exact h.qsDisjoint x (List.mem_filter.1 hx).1 p hp
      · intro p; exact Nat.le_trans (qsum_filter_le _ _ _) (h.solvent p)
    · simp only [hv]; simpa using h

theorem inv_settle (id : Nat) : Inv A (applyEvent A s (.settle id)) := by
  simp only [applyEvent]
  cases hf : s.queue.find? (·.id == id) with
  | none => simpa using h
  | some e =>
    obtain ⟨he, hid⟩ := find_mem hf
    by_cases hok : settleOK s e = true
    · simp only [hok, ↓reduceIte]
      simp only [settleOK, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hok
      obtain ⟨⟨⟨⟨haged, _⟩, hamt⟩, _⟩, _⟩ := hok
      obtain ⟨hne, hp, hq⟩ := h.qwf e he
      have hsub : ∀ x, x ∈ entries { s with
          bal := upd (upd s.bal e.payer (s.bal e.payer - e.amount)) e.payee (s.bal e.payee + e.amount),
          queue := s.queue.filter (·.id != id), settled := (e, s.now) :: s.settled } → x ∈ entries s := by
        intro x hx
        simp only [entries, List.mem_append, List.mem_filter, List.map_cons, List.mem_cons] at hx ⊢
        rcases hx with ⟨hx, _⟩ | rfl | hx
        · exact Or.inl hx
        · exact Or.inl he
        · exact Or.inr hx
      obtain ⟨i1, i2, i3, i4⟩ := entries_sub h hsub rfl rfl
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, h.cancelledLt, ?_, i1, i2, i3, i4, ?_,
        h.nodup, h.cfgSub, h.frozenIn, h.tempIn⟩
      · rw [← h.conserve]
        exact transfer_conserves _ h.nodup s.bal _ _ _ hp hq hne hamt
      · intro x hx; exact h.qwf x (List.mem_filter.1 hx).1
      · intro x hx; exact h.qauth x (List.mem_filter.1 hx).1
      · intro x hx; exact h.qhold x (List.mem_filter.1 hx).1
      · intro x hx; exact h.qNotCancelled x (List.mem_filter.1 hx).1
      · intro p hp
        rcases List.mem_cons.1 hp with rfl | hp
        · exact h.qauth e he
        · exact h.sauth p hp
      · intro p hp
        rcases List.mem_cons.1 hp with rfl | hp
        · exact haged
        · exact h.saged p hp
      · intro p hp
        rcases List.mem_cons.1 hp with rfl | hp
        · exact h.qhold e he
        · exact h.shold p hp
      · intro p hp
        rcases List.mem_cons.1 hp with rfl | hp
        · exact h.qNotCancelled e he
        · exact h.sNotCancelled p hp
      · intro x hx p hp
        have ⟨hx, hne'⟩ := List.mem_filter.1 hx
        simp only [bne_iff_ne, ne_eq] at hne'
        rcases List.mem_cons.1 hp with rfl | hp
        · simpa [hid] using hne'
        · exact h.qsDisjoint x hx p hp
      · intro p
        have hr : (fun x : Entry S => x.id != id) e = false := by simp [hid]
        have hf1 := qsum_filter_le s.queue (fun x : Entry S => x.id != id) p
        have hs := h.solvent p
        by_cases hpq : p = e.payee
        · rw [hpq] at hf1 hs ⊢; simp only [upd, ↓reduceIte]; omega
        · by_cases hpp : p = e.payer
          · rw [hpp] at hs ⊢
            have hrm := qsum_remove s.queue (fun x : Entry S => x.id != id) e he hr
            simp only [upd, hne, ↓reduceIte]; omega
          · simp only [upd, hpq, hpp, ↓reduceIte]; exact Nat.le_trans hf1 hs
    · simp only [hok]; simpa using h

/-- Events that touch only time, freezes or capture counts keep the invariant. -/
theorem inv_keep (s' : State S) (hcfg : s'.cfg = s.cfg) (hbal : s'.bal = s.bal) (hsup : s'.supply = s.supply)
    (hn : s'.nextId = s.nextId) (hu : s'.lastNonce = s.lastNonce) (hq : s'.queue = s.queue)
    (hs : s'.settled = s.settled) (hc : s'.cancelled = s.cancelled) (hacc : s'.accounts = s.accounts)
    (hfz : ∀ x ∈ s'.frozen, x ∈ s.accounts) (htf : ∀ x ∈ s'.tempFrozen, x.1 ∈ s.accounts) : Inv A s' := by
  have he : entries s' = entries s := by simp [entries, hq, hs]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp only [hcfg, hbal, hsup, hn, hu, hq, hs, hc, he, hacc] <;>
    (first | exact h.conserve | exact h.qwf | exact h.qauth | exact h.qhold | exact h.qNotCancelled | exact h.sauth | exact h.saged | exact h.shold | exact h.sNotCancelled | exact h.cancelledLt | exact h.qsDisjoint | exact h.idLt | exact h.nonceLe | exact h.noReplay | exact h.idsUnique | exact h.solvent | exact h.nodup | exact h.cfgSub | exact hfz | exact htf)

theorem inv_freeze (k : Nat) (approvals : List (Nat × S)) : Inv A (applyEvent A s (.freeze k approvals)) := by
  simp only [applyEvent]
  split
  · exact h
  · rename_i hk
    have hk' : k ∈ s.accounts := by simpa using hk
    split
    · refine inv_keep A s h _ rfl rfl rfl rfl rfl rfl rfl rfl rfl (fun x hx => ?_) h.tempIn
      rcases List.mem_cons.1 hx with rfl | hx
      · exact hk'
      · exact h.frozenIn x hx
    · split
      · refine inv_keep A s h _ rfl rfl rfl rfl rfl rfl rfl rfl rfl h.frozenIn (fun x hx => ?_)
        rcases List.mem_cons.1 hx with rfl | hx
        · exact hk'
        · exact h.tempIn x hx
      · exact h

theorem inv_release (k : Nat) (approvals : List (Nat × S)) : Inv A (applyEvent A s (.release k approvals)) := by
  simp only [applyEvent]
  split
  · exact inv_keep A s h _ rfl rfl rfl rfl rfl rfl rfl rfl rfl
      (fun x hx => h.frozenIn x (List.mem_filter.1 hx).1) (fun x hx => h.tempIn x (List.mem_filter.1 hx).1)
  · exact h

theorem inv_tick (t : Nat) (sig : S) : Inv A (applyEvent A s (.tick t sig)) := by
  simp only [applyEvent]
  split
  · exact inv_keep A s h _ rfl rfl rfl rfl rfl rfl rfl rfl rfl h.frozenIn
      (fun x hx => h.tempIn x (List.mem_filter.1 hx).1)
  · exact h

theorem inv_advise (k d : Nat) (sig : S) : Inv A (applyEvent A s (.advise k d sig)) := by
  simp only [applyEvent]
  split
  · exact inv_keep A s h _ rfl rfl rfl rfl rfl rfl rfl rfl rfl h.frozenIn h.tempIn
  · exact h

/-- Opening grows the account list by a fresh id whose balance starts at 0: nothing else moves. -/
theorem inv_open (k : Nat) (sig : S) (a : Nat) (ap : S) : Inv A (applyEvent A s (.«open» k sig a ap)) := by
  simp only [applyEvent]
  split
  case isFalse => exact h
  case isTrue hok =>
    have hk : k ∉ s.accounts := ((openOK_iff A s k sig a ap).1 hok).1
    have hsub : ∀ x ∈ s.accounts, x ∈ s.accounts ++ [k] := fun x hx => List.mem_append_left _ hx
    have hq0 : qsum s.queue k = 0 :=
      qsum_eq_zero _ _ (fun e he hp => hk (hp ▸ (h.qwf e he).2.1))
    refine ⟨?_, ?_, h.qauth, h.qhold, h.qNotCancelled, h.sauth, h.saged, h.shold, h.sNotCancelled,
      h.cancelledLt, h.qsDisjoint, h.idLt, h.nonceLe, h.noReplay, h.idsUnique, ?_, ?_,
      fun x hx => hsub x (h.cfgSub hx), fun x hx => hsub x (h.frozenIn x hx), fun x hx => hsub _ (h.tempIn x hx)⟩
    · show total (s.accounts ++ [k]) (upd s.bal k 0) = s.supply
      rw [total_append_one, total_upd_notmem _ _ _ _ hk, ← h.conserve]
      simp [upd]
    · intro e he
      obtain ⟨h1, h2, h3⟩ := h.qwf e he
      exact ⟨h1, hsub _ h2, hsub _ h3⟩
    · intro p
      show qsum s.queue p ≤ upd s.bal k 0 p
      by_cases hp : p = k
      · subst hp; simp [hq0]
      · simp only [upd, hp, ↓reduceIte]; exact h.solvent p
    · show (s.accounts ++ [k]).Nodup
      refine List.nodup_append.2 ⟨h.nodup, by simp, fun x hx y hy hxy => hk ?_⟩
      rw [List.mem_singleton] at hy
      rw [← hy, ← hxy]; exact hx

/-- **Every event preserves the invariant.** -/
theorem inv_step (e : Event S) : Inv A (step A s e) := by
  rcases step_cases A s e with hr | hr <;> rw [hr]
  · exact h
  cases e with
  | submit payer payee amount nonce sig => exact inv_submit A s h payer payee amount nonce sig
  | cancel id sig => exact inv_cancel A s h id sig
  | settle id => exact inv_settle A s h id
  | freeze k approvals => exact inv_freeze A s h k approvals
  | release k approvals => exact inv_release A s h k approvals
  | tick t sig => exact inv_tick A s h t sig
  | advise k d sig => exact inv_advise A s h k d sig
  | «open» k sig a ap => exact inv_open A s h k sig a ap

end Preserve

/-- **…so it holds after every possible sequence of events.** -/
theorem inv_run {S : Type} (A : AuthScheme S) (s : State S) (h : Inv A s) (es : List (Event S)) :
    Inv A (run A s es) := by
  induction es generalizing s with
  | nil => exact h
  | cons e es ih => exact ih _ (inv_step A s h e)

theorem run_cfg {S : Type} (A : AuthScheme S) (s : State S) (es : List (Event S)) : (run A s es).cfg = s.cfg := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih => simp only [run]; rw [ih, step_cfg]

theorem run_supply {S : Type} (A : AuthScheme S) (s : State S) (es : List (Event S)) :
    (run A s es).supply = s.supply := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih => simp only [run]; rw [ih, step_supply]

/-! ## The guarantees

Each holds from genesis, after every possible sequence of events. Guarantees about a single
moment follow from the invariant; guarantees about change are proved for every transition and
then lifted to every transition of every sequence. -/

/-- Every (before, event, after) along a sequence of events. -/
def transitions {S : Type} (A : AuthScheme S) : State S → List (Event S) → List (State S × Event S × State S)
  | _, [] => []
  | s, e :: es => (s, e, step A s e) :: transitions A (step A s e) es

/-- A property of single transitions that holds whenever the invariant does, holds on every
transition of every sequence. -/
theorem every_transition {S : Type} (A : AuthScheme S) (P : State S → Event S → State S → Prop)
    (hP : ∀ s e, Inv A s → P s e (step A s e)) (s : State S) (h : Inv A s) (es : List (Event S)) :
    ∀ t ∈ transitions A s es, P t.1 t.2.1 t.2.2 := by
  induction es generalizing s with
  | nil => intro t ht; simp [transitions] at ht
  | cons e es ih =>
    intro t ht
    simp only [transitions, List.mem_cons] at ht
    rcases ht with rfl | ht
    · exact hP s e h
    · exact ih _ (inv_step A s h e) t ht

/-- Every state along a sequence keeps the starting configuration. -/
theorem transitions_cfg {S : Type} (A : AuthScheme S) (s : State S) (es : List (Event S)) :
    ∀ t ∈ transitions A s es, t.1.cfg = s.cfg := by
  induction es generalizing s with
  | nil => intro t ht; simp [transitions] at ht
  | cons e es ih =>
    intro t ht
    simp only [transitions, List.mem_cons] at ht
    rcases ht with rfl | ht
    · rfl
    · rw [ih _ t ht, step_cfg]

section Guarantees
variable {S : Type} (A : AuthScheme S) (cfg : Config) (bal0 : Nat → Nat)

/-- **1. Money is conserved.** After any sequence of events, the accounts — genesis ones and every
one opened since — hold exactly what the genesis accounts held at genesis. -/
theorem money_conserved (es : List (Event S)) :
    total (run A (genesis (S := S) cfg bal0) es).accounts (run A (genesis (S := S) cfg bal0) es).bal =
      total cfg.accounts bal0 := by
  have hc := (inv_run A _ (inv_genesis A cfg bal0) es).conserve
  rw [run_supply] at hc
  simpa [genesis] using hc

/-- **2. Money leaves an account only by its owner's transfer, oldest first.** If any event lowers
an account's balance, it settled a queued transfer from that account: signed by the owner over this
configuration's exact message, aged past its hold, never cancelled, not frozen, covered by the
balance, and the payer's oldest queued transfer. (A key that is not an account holds no money; the
only thing that can touch its leftover `bal` entry is opening it, which sets it to 0 — see 2′.) -/
theorem debit_only_by_owner (s : State S) (h : Inv A s) (e : Event S) (k : Nat) (hk : k ∈ s.accounts)
    (hd : (step A s e).bal k < s.bal k) :
    ∃ x ∈ s.queue, x.payer = k ∧ x.amount ≤ s.bal k ∧ (step A s e).bal k = s.bal k - x.amount ∧
      A.verify k (payMsg s.cfg k x.payee x.amount x.nonce) x.sig = true ∧
      x.submittedAt + x.hold ≤ s.now ∧ x.id ∉ s.cancelled ∧ isFrozen s k = false ∧ isOldest s x = true ∧
      s.adviceHold x.id ≤ s.now := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hd; exact absurd hd (Nat.lt_irrefl _)
  rw [hr] at hd ⊢
  cases e with
  | settle id =>
    simp only [applyEvent] at hd ⊢
    cases hf : s.queue.find? (·.id == id) with
    | none => simp [hf] at hd
    | some x =>
      obtain ⟨hx, _⟩ := find_mem hf
      simp only [hf] at hd ⊢
      by_cases hok : settleOK s x = true
      · simp only [hok, ↓reduceIte] at hd ⊢
        have hok' := hok
        simp only [settleOK, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hok'
        obtain ⟨⟨⟨⟨haged, hnf⟩, hamt⟩, hold⟩, hpause⟩ := hok'
        obtain ⟨hne, _, _⟩ := h.qwf x hx
        by_cases hkp : k = x.payer
        · subst hkp
          refine ⟨x, hx, rfl, hamt, ?_, h.qauth x hx, haged, h.qNotCancelled x hx, hnf, hold, hpause⟩
          simp [upd, hne]
        · exfalso
          by_cases hkq : k = x.payee
          · subst hkq; simp [upd] at hd; omega
          · simp [upd, hkp, hkq] at hd
      · simp [hok] at hd
  | submit => simp only [applyEvent] at hd; split at hd <;> simp [afterSubmit] at hd
  | cancel id sig =>
    simp only [applyEvent] at hd
    split at hd
    · split at hd <;> simp at hd
    · simp at hd
  | freeze => simp only [applyEvent] at hd; (repeat' split at hd) <;> simp at hd
  | release => simp only [applyEvent] at hd; split at hd <;> simp at hd
  | tick => simp only [applyEvent] at hd; split at hd <;> simp at hd
  | advise => simp only [applyEvent] at hd; split at hd <;> simp at hd
  | «open» k' sig a ap =>
    exfalso
    simp only [applyEvent] at hd
    split at hd
    · rename_i hok
      by_cases hkk : k = k'
      · subst hkk; exact ((openOK_iff A s k sig a ap).1 hok).1 hk
      · simp [upd, hkk] at hd
    · simp at hd

theorem debit_only_by_owner_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k ∈ t.1.accounts, t.2.2.bal k < t.1.bal k →
      ∃ x ∈ t.1.queue, x.payer = k ∧ x.amount ≤ t.1.bal k ∧ t.2.2.bal k = t.1.bal k - x.amount ∧
        A.verify k (payMsg t.1.cfg k x.payee x.amount x.nonce) x.sig = true ∧
        x.submittedAt + x.hold ≤ t.1.now ∧ x.id ∉ t.1.cancelled ∧ isFrozen t.1 k = false ∧
        isOldest t.1 x = true ∧ t.1.adviceHold x.id ≤ t.1.now :=
  every_transition A (fun a _ b => ∀ k ∈ a.accounts, b.bal k < a.bal k → ∃ x ∈ a.queue, x.payer = k ∧
      x.amount ≤ a.bal k ∧
      b.bal k = a.bal k - x.amount ∧ A.verify k (payMsg a.cfg k x.payee x.amount x.nonce) x.sig = true ∧
      x.submittedAt + x.hold ≤ a.now ∧ x.id ∉ a.cancelled ∧ isFrozen a k = false ∧ isOldest a x = true ∧
      a.adviceHold x.id ≤ a.now)
    (fun s e h k hk hd => debit_only_by_owner A s h e k hk hd) _ (inv_genesis A cfg bal0) es

/-- **2′. Off the account list, the only change is opening.** If an event lowers the `bal` entry of
a key that is not an account, that event opened the key and its balance is now 0. -/
theorem off_list_only_open_resets (s : State S) (h : Inv A s) (e : Event S) (k : Nat) (hk : k ∉ s.accounts)
    (hd : (step A s e).bal k < s.bal k) : k ∈ (step A s e).accounts ∧ (step A s e).bal k = 0 := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hd; exact absurd hd (Nat.lt_irrefl _)
  rw [hr] at hd ⊢
  cases e with
  | «open» k' sig a ap =>
    simp only [applyEvent] at hd ⊢
    split at hd
    · rename_i hok
      by_cases hkk : k = k'
      · subst hkk; simp [hok, upd]
      · simp [upd, hkk] at hd
    · simp at hd
  | settle id =>
    exfalso
    simp only [applyEvent] at hd
    split at hd
    · rename_i x hf
      obtain ⟨hx, _⟩ := find_mem hf
      obtain ⟨_, hp, hq⟩ := h.qwf x hx
      split at hd
      · have hkp : k ≠ x.payer := fun e => hk (e ▸ hp)
        have hkq : k ≠ x.payee := fun e => hk (e ▸ hq)
        simp [upd, hkp, hkq] at hd
      · simp at hd
    · simp at hd
  | submit => exfalso; simp only [applyEvent] at hd; split at hd <;> simp [afterSubmit] at hd
  | cancel => exfalso; simp only [applyEvent] at hd; (repeat' split at hd) <;> simp at hd
  | freeze => exfalso; simp only [applyEvent] at hd; (repeat' split at hd) <;> simp at hd
  | release => exfalso; simp only [applyEvent] at hd; split at hd <;> simp at hd
  | tick => exfalso; simp only [applyEvent] at hd; split at hd <;> simp at hd
  | advise => exfalso; simp only [applyEvent] at hd; split at hd <;> simp at hd

/-- **3. Every settled transfer was signed by its payer, waited out its hold, and was never
cancelled** — and its hold was at least what its own size requires. -/
theorem settled_were_authorized (es : List (Event S)) :
    ∀ p ∈ (run A (genesis (S := S) cfg bal0) es).settled,
      A.verify p.1.payer (payMsg cfg p.1.payer p.1.payee p.1.amount p.1.nonce) p.1.sig = true ∧
      p.1.submittedAt + p.1.hold ≤ p.2 ∧
      p.1.id ∉ (run A (genesis (S := S) cfg bal0) es).cancelled ∧
      holdFor p.1.amount ≤ p.1.hold := by
  intro p hp
  have hi := inv_run A _ (inv_genesis A cfg bal0) es
  have hcfg : (run A (genesis (S := S) cfg bal0) es).cfg = cfg := by rw [run_cfg]; rfl
  refine ⟨?_, hi.saged p hp, hi.sNotCancelled p hp, hi.shold p hp⟩
  have := hi.sauth p hp
  rw [hcfg] at this
  exact this

/-- **4. A freeze freezes:** while a key is frozen (lasting or temporary), no event lowers its balance. -/
theorem freeze_freezes (s : State S) (h : Inv A s) (e : Event S) (k : Nat) (hk : isFrozen s k = true) :
    s.bal k ≤ (step A s e).bal k := by
  have hka : k ∈ s.accounts := by
    simp only [isFrozen, Bool.or_eq_true, List.contains_iff_mem, List.any_eq_true, Bool.and_eq_true,
      beq_iff_eq] at hk
    rcases hk with hk | ⟨x, hx, hxk, _⟩
    · exact h.frozenIn k hk
    · exact hxk ▸ h.tempIn x hx
  apply Nat.le_of_not_lt
  intro hlt
  obtain ⟨_, _, _, _, _, _, _, _, hnf, _, _⟩ := debit_only_by_owner A s h e k hka hlt
  rw [hk] at hnf; exact Bool.noConfusion hnf

theorem freeze_freezes_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, isFrozen t.1 k = true → t.1.bal k ≤ t.2.2.bal k :=
  every_transition A (fun a _ b => ∀ k, isFrozen a k = true → a.bal k ≤ b.bal k)
    (fun s e h k hk => freeze_freezes A s h e k hk) _ (inv_genesis A cfg bal0) es

/-- **5a. Only two configured approvers can lift a lasting freeze.** -/
theorem release_needs_two_approvers (s : State S) (e : Event S) (k : Nat) (hk : k ∈ s.frozen)
    (hout : k ∉ (step A s e).frozen) :
    ∃ approvals, e = .release k approvals ∧
      twoApprove s.cfg.approvers (verifiedBy A (relMsg s.cfg k (s.captures k)) approvals) = true := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hout; exact absurd hk hout
  rw [hr] at hout
  cases e with
  | release k' approvals =>
    simp only [applyEvent] at hout
    split at hout
    · rename_i hok
      by_cases hkk : k' = k
      · subst hkk; exact ⟨approvals, rfl, hok⟩
      · exfalso; apply hout
        simp only [List.mem_filter, bne_iff_ne, ne_eq]
        exact ⟨hk, fun e => hkk e.symm⟩
    · exact absurd hk hout
  | submit => exfalso; apply hout; simp only [applyEvent]; split <;> simp [afterSubmit, hk]
  | cancel id sig =>
    exfalso; apply hout; simp only [applyEvent]
    split
    · split <;> simp [hk]
    · exact hk
  | settle id =>
    exfalso; apply hout; simp only [applyEvent]
    split
    · split <;> simp [hk]
    · exact hk
  | freeze k' approvals =>
    exfalso; apply hout; simp only [applyEvent]
    (repeat' split) <;> simp [hk]
  | tick => exfalso; apply hout; simp only [applyEvent]; split <;> simp [hk]
  | advise => exfalso; apply hout; simp only [applyEvent]; split <;> simp [hk]
  | «open» => exfalso; apply hout; simp only [applyEvent]; split <;> exact hk

/-- **5b. Only two configured approvers can impose a lasting freeze.** One approver alone can
freeze a key only temporarily (`freezeLen`), so a single stolen approver key can't lock an
account for good. -/
theorem lasting_freeze_needs_two (s : State S) (e : Event S) (k : Nat) (hk : k ∉ s.frozen)
    (hin : k ∈ (step A s e).frozen) :
    ∃ approvals, e = .freeze k approvals ∧
      twoApprove s.cfg.approvers ((verifiedBy A (freezeMsg s.cfg k (s.captures k)) approvals).filter
        s.cfg.approvers.contains) = true := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hin; exact absurd hin hk
  rw [hr] at hin
  cases e with
  | freeze k' approvals =>
    simp only [applyEvent] at hin
    split at hin
    · exact absurd hin hk
    · split at hin
      · rename_i hok
        rcases List.mem_cons.1 hin with rfl | hin
        · exact ⟨approvals, rfl, hok⟩
        · exact absurd hin hk
      · split at hin <;> exact absurd hin hk
  | submit => exfalso; apply hk; simp only [applyEvent] at hin; split at hin <;> simpa [afterSubmit] using hin
  | cancel id sig =>
    exfalso; apply hk; simp only [applyEvent] at hin
    split at hin
    · split at hin <;> simpa using hin
    · exact hin
  | settle id =>
    exfalso; apply hk; simp only [applyEvent] at hin
    split at hin
    · split at hin <;> simpa using hin
    · exact hin
  | release k' approvals =>
    exfalso; apply hk; simp only [applyEvent] at hin
    split at hin
    · exact (List.mem_filter.1 hin).1
    · exact hin
  | tick => exfalso; apply hk; simp only [applyEvent] at hin; split at hin <;> simpa using hin
  | advise => exfalso; apply hk; simp only [applyEvent] at hin; split at hin <;> simpa using hin
  | «open» => exfalso; apply hk; simp only [applyEvent] at hin; split at hin <;> exact hin

theorem release_needs_two_approvers_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k ∈ t.1.frozen, k ∉ t.2.2.frozen →
      ∃ approvals, t.2.1 = .release k approvals ∧
        twoApprove cfg.approvers (verifiedBy A (relMsg cfg k (t.1.captures k)) approvals) = true := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht k hk hout
  rw [hstep t ht] at hout
  obtain ⟨approvals, he, hok⟩ := release_needs_two_approvers A t.1 t.2.1 k hk hout
  rw [transitions_cfg A _ es t ht] at hok
  exact ⟨approvals, he, hok⟩

theorem lasting_freeze_needs_two_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, k ∉ t.1.frozen → k ∈ t.2.2.frozen →
      ∃ approvals, t.2.1 = .freeze k approvals ∧
        twoApprove cfg.approvers ((verifiedBy A (freezeMsg cfg k (t.1.captures k)) approvals).filter
          cfg.approvers.contains) = true := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht k hk hin
  rw [hstep t ht] at hin
  obtain ⟨approvals, he, hok⟩ := lasting_freeze_needs_two A t.1 t.2.1 k hk hin
  rw [transitions_cfg A _ es t ht] at hok
  exact ⟨approvals, he, hok⟩

/-- One approval is never enough for anything lasting. -/
theorem one_approval_never_enough (approvers : List Nat) (x : Nat) : twoApprove approvers [x] = false := by
  cases h : twoApprove approvers [x] with
  | false => rfl
  | true =>
    simp only [twoApprove, List.any_eq_true, Bool.and_eq_true, bne_iff_ne, ne_eq,
      List.contains_cons, List.contains_nil, Bool.or_false, beq_iff_eq] at h
    obtain ⟨a, _, b, _, ⟨hab, ha⟩, hb⟩ := h
    exact absurd (ha.trans hb.symm) hab

/-- **5c. A single approver gets one temporary freeze per key.** Once a key has had its
single-approver freeze, no event adds another temporary freeze on it until two approvers
release it. So one stolen approver key can lock an account for at most `freezeLen`. -/
theorem one_temp_freeze_per_key (s : State S) (e : Event S) (k : Nat) (hk : k ∈ s.tempUsed)
    (hnot : ∀ approvals, e = .release k approvals →
      twoApprove s.cfg.approvers (verifiedBy A (relMsg s.cfg k (s.captures k)) approvals) = false) :
    ∀ x ∈ (step A s e).tempFrozen, x.1 = k → x ∈ s.tempFrozen := by
  rcases step_cases A s e with hr | hr
  · rw [hr]; exact fun x hx _ => hx
  rw [hr]
  intro x hx hxk
  cases e with
  | freeze k' approvals =>
    simp only [applyEvent] at hx
    split at hx
    · exact hx
    · split at hx
      · exact hx
      · split at hx
        · rename_i hok
          rcases List.mem_cons.1 hx with rfl | hx
          · simp only at hxk; subst hxk; simp [hk] at hok
          · exact hx
        · exact hx
  | release k' approvals =>
    simp only [applyEvent] at hx
    split at hx
    · exact (List.mem_filter.1 hx).1
    · exact hx
  | submit => simp only [applyEvent] at hx; split at hx <;> simpa [afterSubmit] using hx
  | cancel => simp only [applyEvent] at hx; (repeat' split at hx) <;> simpa using hx
  | settle => simp only [applyEvent] at hx; (repeat' split at hx) <;> simpa using hx
  | tick =>
    simp only [applyEvent] at hx
    split at hx
    · exact (List.mem_filter.1 hx).1
    · exact hx
  | advise => simp only [applyEvent] at hx; split at hx <;> exact hx
  | «open» => simp only [applyEvent] at hx; split at hx <;> exact hx

/-- **6. Nothing replays.** No two transfers — queued or settled, after any sequence — share a
payer and nonce. -/
theorem nothing_replays (es : List (Event S)) :
    ∀ x ∈ entries (run A (genesis (S := S) cfg bal0) es), ∀ y ∈ entries (run A (genesis (S := S) cfg bal0) es),
      x.payer = y.payer → x.nonce = y.nonce → x = y := by
  have hi := inv_run A _ (inv_genesis A cfg bal0) es
  intro x hx y hy hp hn
  exact hi.idsUnique x hx y hy (hi.noReplay x hx y hy hp hn)

/-- Re-submitting a used (payer, nonce) changes nothing. -/
theorem replay_ignored (s : State S) (payer payee amount nonce : Nat) (sig : S)
    (hu : nonce ≤ s.lastNonce payer) : step A s (.submit payer payee amount nonce sig) = s := by
  have : submitOK A s payer payee amount nonce sig = false := by
    simp [submitOK, Nat.not_lt.2 hu]
  simp [step, applyEvent, this]

/-- **7. Only the clock key moves time, and only forward.** -/
theorem clock_only_by_clock_key (s : State S) (e : Event S) (hne : (step A s e).now ≠ s.now) :
    ∃ t sig, e = .tick t sig ∧ s.now < t ∧ A.verify s.cfg.clockKey (tickMsg s.cfg t) sig = true ∧
      (step A s e).now = t := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hne; exact absurd rfl hne
  rw [hr] at hne ⊢
  cases e with
  | tick t sig =>
    simp only [applyEvent] at hne ⊢
    split at hne
    · rename_i hok
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
      simp only [hok]
      exact ⟨t, sig, rfl, hok.1, hok.2, rfl⟩
    · exact absurd rfl hne
  | submit => exfalso; apply hne; simp only [applyEvent]; split <;> rfl
  | cancel => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | settle => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | freeze => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | release => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | advise => exfalso; apply hne; simp only [applyEvent]; split <;> rfl
  | «open» => exfalso; apply hne; simp only [applyEvent]; split <;> rfl

theorem clock_only_by_clock_key_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2.now ≠ t.1.now →
      ∃ n sig, t.2.1 = .tick n sig ∧ t.1.now < n ∧ A.verify cfg.clockKey (tickMsg cfg n) sig = true := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht hne
  rw [hstep t ht] at hne
  obtain ⟨n, sig, he, hlt, hv, _⟩ := clock_only_by_clock_key A t.1 t.2.1 hne
  rw [transitions_cfg A _ es t ht] at hv
  exact ⟨n, sig, he, hlt, hv⟩

/-- **8. Everyone stays solvent:** after any sequence, no payer has queued more than they hold. -/
theorem always_solvent (es : List (Event S)) (p : Nat) :
    queuedBy (run A (genesis (S := S) cfg bal0) es) p ≤ (run A (genesis (S := S) cfg bal0) es).bal p :=
  (inv_run A _ (inv_genesis A cfg bal0) es).solvent p

/-- **9. Honest transfers can't be starved.** In any reachable state, a payer's oldest queued
transfer that has waited out its hold and isn't frozen or held by advice settles — the funds are guaranteed to be
there. -/
theorem oldest_funded_settles (s : State S) (h : Inv A s) (e : Entry S) (he : e ∈ s.queue)
    (hold : isOldest s e = true) (haged : e.submittedAt + e.hold ≤ s.now) (hnf : isFrozen s e.payer = false)
    (hpause : s.adviceHold e.id ≤ s.now) :
    (step A s (.settle e.id)).settled = (e, s.now) :: s.settled := by
  have hamt : e.amount ≤ s.bal e.payer := Nat.le_trans (amount_le_qsum _ e he) (h.solvent _)
  have hok : settleOK s e = true := by simp [settleOK, haged, hnf, hamt, hold, hpause]
  have hsome : (s.queue.find? (·.id == e.id)).isSome := List.find?_isSome.2 ⟨e, he, by simp⟩
  cases hf : s.queue.find? (·.id == e.id) with
  | none => simp [hf] at hsome
  | some x =>
    obtain ⟨hx, hid⟩ := find_mem hf
    have hxe : x = e := h.idsUnique x ((mem_entries s x).2 (Or.inl hx)) e ((mem_entries s e).2 (Or.inl he)) hid
    subst hxe
    simp [step, kindsOK, signatures, applyEvent, hf, hok]

/-- **10. The hold counts what the payer already moved.** Splitting a large sum over time doesn't
shorten the wait: the hold covers recent outflow + queued + this transfer. -/
theorem hold_counts_recent (s : State S) (p amt : Nat) :
    holdFor (recentOut s p + queuedBy s p + amt) ≤ holdOf s p amt := Nat.le_max_left _ _

/-- **18. The hold counts the payer's whole group.** Splitting a sum across keys of one group
doesn't shorten the wait: the hold covers the group's recent outflow + queued + this transfer. -/
theorem hold_counts_group (s : State S) (p amt : Nat) :
    holdFor (recentGroup s (groupOf s.cfg p) + queuedGroup s (groupOf s.cfg p) + amt) ≤ holdOf s p amt :=
  Nat.le_max_right _ _

/-- A key the configuration doesn't list is in group 0. -/
theorem groupOf_unlisted (c : Config) (k : Nat) (h : ∀ g ∈ c.groups, g.1 ≠ k) : groupOf c k = 0 := by
  have : c.groups.find? (·.1 == k) = none := by
    rw [List.find?_eq_none]; intro g hg; simpa using h g hg
  simp [groupOf, this]

/-- **19. With no groups, the hold is exactly the global one:** a deployment that configures no
groups keeps the rule it had before groups existed (and its fingerprint, see `configHash`). -/
theorem hold_without_groups_is_global (s : State S) (p amt : Nat) (h : s.cfg.groups = []) :
    holdOf s p amt = max (holdFor (recentOut s p + queuedBy s p + amt))
                         (holdFor (recentAll s + queuedAll s + amt)) := by
  have hg : ∀ k, groupOf s.cfg k = 0 := fun k => groupOf_unlisted _ _ (by simp [h])
  have hq : s.queue.filter (fun e => groupOf s.cfg e.payer == 0) = s.queue :=
    List.filter_eq_self.2 (fun e _ => by simp [hg])
  have hq' : queuedGroup s 0 = queuedAll s := by unfold queuedGroup queuedAll; rw [hq]
  have hr : recentGroup s 0 = recentAll s := by simp [recentGroup, recentAll, hg]
  simp only [holdOf, hg, hq', hr]

/-- **11. Advice only delays.** An `advise` event moves no money, queues and cancels nothing,
freezes nobody and leaves time alone: the only thing it can do is hold one transfer back. -/
theorem advice_only_delays (s : State S) (i d : Nat) (sig : S) :
    let s' := step A s (.advise i d sig)
    s'.bal = s.bal ∧ s'.queue = s.queue ∧ s'.settled = s.settled ∧ s'.cancelled = s.cancelled ∧
      s'.frozen = s.frozen ∧ s'.tempFrozen = s.tempFrozen ∧ s'.now = s.now ∧ s'.lastNonce = s.lastNonce := by
  rcases step_cases A s (.advise i d sig) with hr | hr <;> rw [hr]
  · simp
  simp only [applyEvent]
  split <;> simp

/-- **12. Only the advisor holds a transfer, only that transfer, and only within its cap.** If an
event changes when transfer `i` may settle, it is signed advice naming `i` — a queued transfer
not advised before, 0 < d ≤ maxAdvice, over this deployment — setting the hold to exactly
`now + d`. Advice on one transfer never touches another. -/
theorem hold_only_by_advisor (s : State S) (e : Event S) (i : Nat)
    (hne : (step A s e).adviceHold i ≠ s.adviceHold i) :
    ∃ d sig, e = .advise i d sig ∧ s.queue.any (·.id == i) = true ∧ 0 < d ∧ d ≤ s.cfg.maxAdvice ∧
      i ∉ s.advised ∧ A.verify s.cfg.advisorKey (adviseMsg s.cfg i d) sig = true ∧
      (step A s e).adviceHold i = s.now + d := by
  rcases step_cases A s e with hr | hr
  · rw [hr] at hne; exact absurd rfl hne
  rw [hr] at hne ⊢
  cases e with
  | advise i' d sig =>
    by_cases hok : (s.queue.any (·.id == i') && decide (0 < d) && decide (d ≤ s.cfg.maxAdvice) &&
        !s.advised.contains i' && A.verify s.cfg.advisorKey (adviseMsg s.cfg i' d) sig) = true
    · have hs : applyEvent A s (.advise i' d sig) =
          { s with adviceHold := upd s.adviceHold i' (s.now + d), advised := i' :: s.advised } := by
        simp only [applyEvent, hok, ↓reduceIte]
      rw [hs] at hne ⊢
      by_cases hii : i' = i
      · subst hii
        have h' := hok
        simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at h'
        obtain ⟨⟨⟨⟨hq, hd0⟩, hdm⟩, hused⟩, hv⟩ := h'
        refine ⟨d, sig, rfl, hq, hd0, hdm, ?_, hv, by simp [upd]⟩
        intro hm
        rw [List.contains_iff_mem.2 hm] at hused
        exact Bool.noConfusion hused
      · exfalso; apply hne; simp [upd, Ne.symm hii]
    · exfalso; apply hne; simp only [applyEvent, hok]; rfl
  | submit => exfalso; apply hne; simp only [applyEvent]; split <;> rfl
  | cancel => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | settle => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | freeze => exfalso; apply hne; simp only [applyEvent]; (repeat' split) <;> rfl
  | release => exfalso; apply hne; simp only [applyEvent]; split <;> rfl
  | tick => exfalso; apply hne; simp only [applyEvent]; split <;> rfl
  | «open» => exfalso; apply hne; simp only [applyEvent]; split <;> rfl

theorem hold_only_by_advisor_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ i, t.2.2.adviceHold i ≠ t.1.adviceHold i →
      ∃ d sig, t.2.1 = .advise i d sig ∧ t.1.queue.any (·.id == i) = true ∧ 0 < d ∧ d ≤ cfg.maxAdvice ∧
        i ∉ t.1.advised ∧ A.verify cfg.advisorKey (adviseMsg cfg i d) sig = true ∧
        t.2.2.adviceHold i = t.1.now + d := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht i hne
  have hc := transitions_cfg A _ es t ht
  have hs := hstep t ht
  rw [hs] at hne ⊢
  obtain ⟨d, sig, he, hq, h0, hm, hu, hv, hp⟩ := hold_only_by_advisor A t.1 t.2.1 i hne
  rw [hc] at hm hv
  exact ⟨d, sig, he, hq, h0, hm, hu, hv, hp⟩

/-- **13. One piece of advice per transfer.** Once a transfer has been advised, more advice
changes nothing — so the advisor can't keep extending a hold: it delays each transfer by at
most `maxAdvice`, once. -/
theorem one_advice_per_transfer (s : State S) (i d : Nat) (sig : S) (hi : i ∈ s.advised) :
    step A s (.advise i d sig) = s := by
  simp [step, applyEvent, hi]

/-- No advice exists yet for transfers that haven't been submitted. -/
def freshClean {S : Type} (s : State S) : Prop := ∀ i, s.nextId ≤ i → s.adviceHold i = 0 ∧ i ∉ s.advised

theorem step_nextId_ge (s : State S) (e : Event S) : s.nextId ≤ (step A s e).nextId := by
  rcases step_cases A s e with hr | hr
  · rw [hr]; exact Nat.le_refl _
  rw [hr]
  cases e with
  | submit => simp only [applyEvent]; split <;> simp [afterSubmit]
  | cancel => simp only [applyEvent]; (repeat' split) <;> simp
  | settle => simp only [applyEvent]; (repeat' split) <;> simp
  | freeze => simp only [applyEvent]; (repeat' split) <;> simp
  | release => simp only [applyEvent]; split <;> simp
  | tick => simp only [applyEvent]; split <;> simp
  | advise => simp only [applyEvent]; split <;> simp
  | «open» => simp only [applyEvent]; split <;> simp

theorem step_advice_same (s : State S) (e : Event S) (hna : ∀ i d sig, e ≠ .advise i d sig) :
    (step A s e).adviceHold = s.adviceHold ∧ (step A s e).advised = s.advised := by
  rcases step_cases A s e with hr | hr
  · rw [hr]; exact ⟨rfl, rfl⟩
  rw [hr]
  cases e with
  | advise i d sig => exact absurd rfl (hna i d sig)
  | submit => simp only [applyEvent]; split <;> simp [afterSubmit]
  | cancel => simp only [applyEvent]; (repeat' split) <;> simp
  | settle => simp only [applyEvent]; (repeat' split) <;> simp
  | freeze => simp only [applyEvent]; (repeat' split) <;> simp
  | release => simp only [applyEvent]; split <;> simp
  | tick => simp only [applyEvent]; split <;> simp
  | «open» => simp only [applyEvent]; split <;> simp

theorem freshClean_step (s : State S) (h : Inv A s) (hc : freshClean s) (e : Event S) :
    freshClean (step A s e) := by
  intro i hi
  have hold0 := hc i (Nat.le_trans (step_nextId_ge A s e) hi)
  cases e with
  | advise i' d sig =>
    rcases step_cases A s (.advise i' d sig) with hr | hr
    · rw [hr]; exact hold0
    rw [hr] at hi ⊢
    have hn : (applyEvent A s (.advise i' d sig)).nextId = s.nextId := by simp only [applyEvent]; split <;> rfl
    rw [hn] at hi
    by_cases hok : (s.queue.any (·.id == i') && decide (0 < d) && decide (d ≤ s.cfg.maxAdvice) &&
        !s.advised.contains i' && A.verify s.cfg.advisorKey (adviseMsg s.cfg i' d) sig) = true
    · have hs : applyEvent A s (.advise i' d sig) =
          { s with adviceHold := upd s.adviceHold i' (s.now + d), advised := i' :: s.advised } := by
        simp only [applyEvent, hok, ↓reduceIte]
      rw [hs]
      have h' := hok
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h'
      obtain ⟨⟨⟨⟨hq, _⟩, _⟩, _⟩, _⟩ := h'
      obtain ⟨x, hx, hxid⟩ := List.any_eq_true.1 hq
      have hlt : x.id < s.nextId := h.idLt x ((mem_entries s x).2 (Or.inl hx))
      have hxi : x.id = i' := by simpa using hxid
      have hne : i' ≠ i := by omega
      refine ⟨by simp [upd, Ne.symm hne, hold0.1], ?_⟩
      simp only [List.mem_cons, not_or]
      exact ⟨Ne.symm hne, hold0.2⟩
    · have hs : applyEvent A s (.advise i' d sig) = s := by simp only [applyEvent, hok]; rfl
      rw [hs]; exact hold0
  | submit a b c n g =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.submit a b c n g) (by intros; simp)
    rw [h1, h2]; exact hold0
  | cancel a g =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.cancel a g) (by intros; simp)
    rw [h1, h2]; exact hold0
  | settle a =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.settle a) (by intros; simp)
    rw [h1, h2]; exact hold0
  | freeze a g =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.freeze a g) (by intros; simp)
    rw [h1, h2]; exact hold0
  | release a g =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.release a g) (by intros; simp)
    rw [h1, h2]; exact hold0
  | tick a g =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.tick a g) (by intros; simp)
    rw [h1, h2]; exact hold0
  | «open» a g b c =>
    obtain ⟨h1, h2⟩ := step_advice_same A s (.«open» a g b c) (by intros; simp)
    rw [h1, h2]; exact hold0

/-- **14. Advice can't be spent in advance.** After any sequence of events, a transfer that
hasn't been submitted yet carries no hold and hasn't been advised — so a decoy can't use up the
advisor: every new transfer arrives un-held and can still be advised on its own. -/
theorem advice_not_spent_in_advance (es : List (Event S)) :
    freshClean (run A (genesis (S := S) cfg bal0) es) := by
  suffices ∀ s, Inv A s → freshClean s → freshClean (run A s es) from
    this _ (inv_genesis A cfg bal0) (fun i _ => ⟨rfl, by simp [genesis]⟩)
  induction es with
  | nil => intro s _ hc; exact hc
  | cons e es ih =>
    intro s h hc
    exact ih _ (inv_step A s h e) (freshClean_step A s h hc e)

/-- Only `open` touches the account list. -/
theorem step_accounts (s : State S) (e : Event S) (hno : ∀ k sig a ap, e ≠ .«open» k sig a ap) :
    (step A s e).accounts = s.accounts := by
  rcases step_cases A s e with hr | hr
  · rw [hr]
  rw [hr]
  cases e with
  | «open» k sig a ap => exact absurd rfl (hno k sig a ap)
  | submit => simp only [applyEvent]; split <;> rfl
  | cancel => simp only [applyEvent]; (repeat' split) <;> rfl
  | settle => simp only [applyEvent]; (repeat' split) <;> rfl
  | freeze => simp only [applyEvent]; (repeat' split) <;> rfl
  | release => simp only [applyEvent]; split <;> rfl
  | tick => simp only [applyEvent]; split <;> rfl
  | advise => simp only [applyEvent]; split <;> rfl

/-- **15. Opening moves no money.** An `open` leaves every existing account's balance, the supply,
the queue, the settled history, cancellations, nonces, freezes and time exactly as they were; if it
adds the key, the new account holds 0. -/
theorem opening_moves_no_money (s : State S) (k : Nat) (sig : S) (a : Nat) (ap : S) :
    let s' := step A s (.«open» k sig a ap)
    (∀ x ∈ s.accounts, s'.bal x = s.bal x) ∧ s'.supply = s.supply ∧ s'.queue = s.queue ∧
      s'.settled = s.settled ∧ s'.cancelled = s.cancelled ∧ s'.lastNonce = s.lastNonce ∧
      s'.frozen = s.frozen ∧ s'.tempFrozen = s.tempFrozen ∧ s'.now = s.now ∧
      (s'.accounts = s.accounts ∨ (s'.accounts = s.accounts ++ [k] ∧ s'.bal k = 0)) := by
  rcases step_cases A s (.«open» k sig a ap) with hr | hr <;> simp only [hr]
  · simp
  simp only [applyEvent]
  split
  · rename_i hok
    have hk : k ∉ s.accounts := ((openOK_iff A s k sig a ap).1 hok).1
    refine ⟨fun x hx => ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Or.inr ⟨rfl, by simp [upd]⟩⟩
    have hxk : x ≠ k := fun e => hk (e ▸ hx)
    simp [upd, hxk]
  · exact ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Or.inl rfl⟩

/-- **16. Only the owner plus an approver open an account, within the cap.** If an event adds `k`
to the accounts, it is `open k` with all five conditions: `k` was not an account; it is no
approver, clock or live advisor key; the cap had room; the key `k` signed this deployment's open
message; and one configured approver co-signed it. The list grows by exactly `k`. -/
theorem open_needs_owner_and_approver (s : State S) (e : Event S) (k : Nat) (hk : k ∉ s.accounts)
    (hin : k ∈ (step A s e).accounts) :
    ∃ sig a ap, e = .«open» k sig a ap ∧ k ∉ s.accounts ∧
      (k ∉ s.cfg.approvers ∧ k ≠ s.cfg.clockKey ∧ (s.cfg.maxAdvice = 0 ∨ k ≠ s.cfg.advisorKey)) ∧
      s.accounts.length < s.cfg.maxAccounts ∧
      A.verify k (openMsg s.cfg k) sig = true ∧
      (a ∈ s.cfg.approvers ∧ A.verify a (openMsg s.cfg k) ap = true) ∧
      (step A s e).accounts = s.accounts ++ [k] := by
  by_cases ho : ∃ k' sig a ap, e = .«open» k' sig a ap
  · obtain ⟨k', sig, a, ap, rfl⟩ := ho
    rcases step_cases A s (.«open» k' sig a ap) with hr | hr
    · rw [hr] at hin; exact absurd hin hk
    rw [hr] at hin ⊢
    by_cases hok : openOK A s k' sig a ap = true
    · have hs : applyEvent A s (.«open» k' sig a ap) = { s with accounts := s.accounts ++ [k'], bal := upd s.bal k' 0 } := by
        simp only [applyEvent, hok, ↓reduceIte]
      rw [hs] at hin ⊢
      have hkk : k' = k := by
        rcases List.mem_append.1 hin with h1 | h1
        · exact absurd h1 hk
        · exact (List.mem_singleton.1 h1).symm
      subst hkk
      obtain ⟨c1, c2, c3, c4, c5⟩ := (openOK_iff A s k' sig a ap).1 hok
      exact ⟨sig, a, ap, rfl, c1, c2, c3, c4, c5, rfl⟩
    · have hs : applyEvent A s (.«open» k' sig a ap) = s := by simp only [applyEvent, hok]; rfl
      rw [hs] at hin; exact absurd hin hk
  · rw [step_accounts A s e (fun k sig a ap he => ho ⟨k, sig, a, ap, he⟩)] at hin
    exact absurd hin hk

/-- **17. Accounts are never removed.** -/
theorem accounts_never_removed (s : State S) (e : Event S) : s.accounts ⊆ (step A s e).accounts := by
  by_cases ho : ∃ k sig a ap, e = .«open» k sig a ap
  · obtain ⟨k, sig, a, ap, rfl⟩ := ho
    rcases step_cases A s (.«open» k sig a ap) with hr | hr <;> rw [hr]
    · exact List.Subset.refl _
    simp only [applyEvent]
    split
    · exact List.subset_append_left _ _
    · exact List.Subset.refl _
  · rw [step_accounts A s e (fun k sig a ap he => ho ⟨k, sig, a, ap, he⟩)]
    exact List.Subset.refl _

theorem open_needs_owner_and_approver_always (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, ∀ k, k ∉ t.1.accounts → k ∈ t.2.2.accounts →
      ∃ sig a ap, t.2.1 = .«open» k sig a ap ∧
        (k ∉ cfg.approvers ∧ k ≠ cfg.clockKey ∧ (cfg.maxAdvice = 0 ∨ k ≠ cfg.advisorKey)) ∧
        t.1.accounts.length < cfg.maxAccounts ∧
        A.verify k (openMsg cfg k) sig = true ∧
        (a ∈ cfg.approvers ∧ A.verify a (openMsg cfg k) ap = true) ∧
        t.2.2.accounts = t.1.accounts ++ [k] := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht k hk hin
  have hc := transitions_cfg A _ es t ht
  rw [hstep t ht] at hin ⊢
  obtain ⟨sig, a, ap, he, _, h2, h3, h4, h5, h6⟩ := open_needs_owner_and_approver A t.1 t.2.1 k hk hin
  rw [hc] at h2 h3 h4 h5
  exact ⟨sig, a, ap, he, h2, h3, h4, h5, h6⟩

theorem accounts_never_removed_always (es : List (Event S)) :
    (∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.1.accounts ⊆ t.2.2.accounts) ∧
      cfg.accounts ⊆ (run A (genesis (S := S) cfg bal0) es).accounts := by
  refine ⟨every_transition A (fun a e b => a.accounts ⊆ b.accounts) (fun s e _ => accounts_never_removed A s e) _
    (inv_genesis A cfg bal0) es, ?_⟩
  have := (inv_run A _ (inv_genesis A cfg bal0) es).cfgSub
  rwa [run_cfg] at this

/-- **20. With `pqOnly` on, one signature that isn't post-quantum refuses the event.** Whatever the
event is (a transfer, a cancel, an approval, the clock, advice, an open) and whatever else it
carries, the state stays exactly as it was. So no Ed25519, passkey or wallet key can pay, open an
account, approve, move time or advise. -/
theorem pq_only_refuses_classical (s : State S) (e : Event S) (hpq : s.cfg.pqOnly = true)
    (hc : ∃ sig ∈ signatures e, A.pq sig = false) : step A s e = s := by
  obtain ⟨sig, hm, hs⟩ := hc
  have hk : kindsOK A s.cfg e = false := by
    simp only [kindsOK, hpq, Bool.not_true, Bool.false_or, List.all_eq_false]
    exact ⟨sig, hm, by simp [hs]⟩
  simp [step, hk]

/-- The same, read forwards: an event that changed anything carried only post-quantum signatures. -/
theorem pq_only_applies_pq (s : State S) (e : Event S) (hpq : s.cfg.pqOnly = true) (hne : step A s e ≠ s) :
    ∀ sig ∈ signatures e, A.pq sig = true := by
  intro sig hm
  cases hs : A.pq sig with
  | true => rfl
  | false => exact absurd (pq_only_refuses_classical A s e hpq ⟨sig, hm, hs⟩) hne

theorem pq_only_refuses_classical_always (hpq : cfg.pqOnly = true) (es : List (Event S)) :
    ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es,
      (∃ sig ∈ signatures t.2.1, A.pq sig = false) → t.2.2 = t.1 := by
  have hstep : ∀ t ∈ transitions A (genesis (S := S) cfg bal0) es, t.2.2 = step A t.1 t.2.1 :=
    every_transition A (fun a e b => b = step A a e) (fun _ _ _ => rfl) _ (inv_genesis A cfg bal0) es
  intro t ht hc
  rw [hstep t ht]
  refine pq_only_refuses_classical A t.1 t.2.1 ?_ hc
  rw [transitions_cfg A _ es t ht]; exact hpq

/-- A transfer in the queue or the history was there before, or this event signed for it. -/
theorem entries_applyEvent (s : State S) (e : Event S) (x : Entry S) (hx : x ∈ entries (applyEvent A s e)) :
    x ∈ entries s ∨ x.sig ∈ signatures e := by
  rw [mem_entries] at hx
  cases e with
  | submit payer payee amount nonce sig =>
    simp only [applyEvent] at hx
    split at hx
    · simp only [afterSubmit, List.mem_cons] at hx
      rcases hx with (rfl | hx) | hx
      · exact Or.inr (by simp [signatures, newEntry])
      · exact Or.inl ((mem_entries s x).2 (Or.inl hx))
      · exact Or.inl ((mem_entries s x).2 (Or.inr hx))
    · exact Or.inl ((mem_entries s x).2 hx)
  | settle id =>
    left
    simp only [applyEvent] at hx
    split at hx
    · rename_i y hf
      obtain ⟨hy, _⟩ := find_mem hf
      split at hx
      · rcases hx with hx | ⟨t, hx⟩
        · exact (mem_entries s x).2 (Or.inl (List.mem_filter.1 hx).1)
        · rcases List.mem_cons.1 hx with hx | hx
          · rw [Prod.mk.injEq] at hx; exact (mem_entries s x).2 (Or.inl (hx.1 ▸ hy))
          · exact (mem_entries s x).2 (Or.inr ⟨t, hx⟩)
      · exact (mem_entries s x).2 hx
    · exact (mem_entries s x).2 hx
  | cancel id sig =>
    left
    simp only [applyEvent] at hx
    split at hx
    · split at hx
      · rcases hx with hx | hx
        · exact (mem_entries s x).2 (Or.inl (List.mem_filter.1 hx).1)
        · exact (mem_entries s x).2 (Or.inr hx)
      · exact (mem_entries s x).2 hx
    · exact (mem_entries s x).2 hx
  | freeze => left; simp only [applyEvent] at hx; (repeat' split at hx) <;> exact (mem_entries s x).2 hx
  | release => left; simp only [applyEvent] at hx; split at hx <;> exact (mem_entries s x).2 hx
  | tick => left; simp only [applyEvent] at hx; split at hx <;> exact (mem_entries s x).2 hx
  | advise => left; simp only [applyEvent] at hx; split at hx <;> exact (mem_entries s x).2 hx
  | «open» => left; simp only [applyEvent] at hx; split at hx <;> exact (mem_entries s x).2 hx

/-- **21. With `pqOnly` on, every transfer ever queued or settled carries a post-quantum
signature** — from genesis, after any sequence of events. -/
theorem pq_only_every_transfer (hpq : cfg.pqOnly = true) (es : List (Event S)) :
    ∀ x ∈ entries (run A (genesis (S := S) cfg bal0) es), A.pq x.sig = true := by
  suffices ∀ s : State S, s.cfg.pqOnly = true → (∀ x ∈ entries s, A.pq x.sig = true) →
      ∀ x ∈ entries (run A s es), A.pq x.sig = true from
    this _ hpq (by intro x hx; simp [entries, genesis] at hx)
  induction es with
  | nil => intro s _ h; exact h
  | cons e es ih =>
    intro s hc h
    refine ih _ (by rw [step_cfg]; exact hc) (fun x hx => ?_)
    by_cases hne : step A s e = s
    · rw [hne] at hx; exact h x hx
    · rcases step_cases A s e with hr | hr
      · exact absurd hr hne
      · rw [hr] at hx
        rcases entries_applyEvent A s e x hx with hx | hx
        · exact h x hx
        · exact pq_only_applies_pq A s e hc hne _ hx

/-- **22. With `pqOnly` off, nothing changed:** the kind of a signature is never looked at. -/
theorem pq_off_ignores_kind (s : State S) (e : Event S) (h : s.cfg.pqOnly = false) :
    step A s e = applyEvent A s e := by
  simp [step, kindsOK, h]

end Guarantees

/-! ## Edge validators

Two checks that sit in front of Zeptoverse, at the web edge. They don't touch money, so they
aren't part of Zeptoverse's guarantees, but they close two attacks from round 3. -/

/-- A write path is safe only if it is absolute, has no `.` or `..` segments, no empty segments
(`//`), no backslashes and no percent-encoding to smuggle any of those past this check. -/
def safePath (p : String) : Bool :=
  let segs := p.splitOn "/"
  p.startsWith "/" && !segs.contains ".." && !segs.contains "." && (segs.drop 1).all (· != "") &&
  !p.contains '\\' && !p.contains '%'

/-- **A safe path never climbs out of its directory.** -/
theorem safe_path_no_dotdot (p : String) (h : safePath p = true) : ".." ∉ p.splitOn "/" := by
  simp only [safePath, Bool.and_eq_true, Bool.not_eq_true'] at h
  intro hm
  have := h.1.1.1.1.2
  simp [hm] at this

/-- A proof pack is at most 3 MB and every entry is one byte. -/
def proofBytesOK (proof : List Nat) : Bool := decide (proof.length ≤ 3 * 1024 * 1024) && proof.all (· < 256)

theorem proof_entries_are_bytes (proof : List Nat) (h : proofBytesOK proof = true) : ∀ b ∈ proof, b < 256 := by
  simp only [proofBytesOK, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at h
  exact h.2

/-! ## Demo world -/

abbrev Sig := Nat × List Nat

/-- Demo scheme: a signature is (signer, message). Secret = public, so anyone can sign as anyone
here; in deployment this is ML-DSA, Ed25519, a passkey, or an Ethereum or Bitcoin wallet. The keys
666, 3 and 444 are classical (Ed25519, say), all others post-quantum; that matters only where
`pqOnly` is on. -/
def demoAuth : AuthScheme Sig := ⟨fun pk m s => decide (s = (pk, m)), fun s => ![666, 3, 444].contains s.1⟩

def alice : Nat := 111
def bob : Nat := 222
def mallory : Nat := 666
def carol : Nat := 777
def clock : Nat := 9000

def advisor : Nat := 8000

def demoCfg : Config := ⟨1, [alice, bob, mallory, carol], by decide, [1, 2, 3], by decide, clock, 3, 500, 300, advisor, 50, 6, [(bob, 5), (carol, 5)], false⟩

/-- The same deployment with a different salt: a different fingerprint. -/
def otherCfg : Config := ⟨2, [alice, bob, mallory, carol], by decide, [1, 2, 3], by decide, clock, 3, 500, 300, advisor, 50, 6, [(bob, 5), (carol, 5)], false⟩

/-- The demo deployment with no velocity groups: one group 0 for everyone, as before groups. -/
def ungroupedCfg : Config := ⟨1, [alice, bob, mallory, carol], by decide, [1, 2, 3], by decide, clock, 3, 500, 300, advisor, 50, 6, [], false⟩

/-- The demo deployment with opening switched off (`maxAccounts = 0`). -/
def closedCfg : Config := ⟨1, [alice, bob, mallory, carol], by decide, [1, 2, 3], by decide, clock, 3, 500, 300, advisor, 50, 0, [], false⟩

/-- The demo deployment without an advisor (`maxAdvice = 0`): the advisor id is then an ordinary key. -/
def noAdvisorCfg : Config := ⟨1, [alice, bob, mallory, carol], by decide, [1, 2, 3], by decide, clock, 3, 500, 300, advisor, 0, 6, [(bob, 5), (carol, 5)], false⟩

/-- The demo deployment with `pqOnly` on. Mallory, approver 3 and key 444 have classical keys. -/
def pqCfg : Config := { demoCfg with pqOnly := true }

def bal0 : Nat → Nat := fun k => if k = alice ∨ k = mallory then 1000000000 else 0

/-- Genesis balances with a stray entry on a key that is not an account. -/
def balStray : Nat → Nat := fun k => if k = 333 then 500000000 else bal0 k

def g0 : State Sig := genesis demoCfg bal0

def gpq : State Sig := genesis pqCfg bal0

def sign (pk : Nat) (m : List Nat) : Sig := (pk, m)

/-- A transfer the payer really signed, in deployment `c`. -/
def payIn (c : Config) (payer payee amount nonce : Nat) : Event Sig :=
  .submit payer payee amount nonce (sign payer (payMsg c payer payee amount nonce))

def cancelIn (c : Config) (signer id : Nat) : Event Sig := .cancel id (sign signer (cancelMsg c id))

def freezeIn (c : Config) (signers : List Nat) (k n : Nat) : Event Sig :=
  .freeze k (signers.map fun a => (a, sign a (freezeMsg c k n)))

def releaseIn (c : Config) (signers : List Nat) (k n : Nat) : Event Sig :=
  .release k (signers.map fun a => (a, sign a (relMsg c k n)))

/-- The clock service, signing the new time with the clock key. -/
def tickIn (c : Config) (t : Nat) : Event Sig := .tick t (sign clock (tickMsg c t))

/-- Advice from the risk advisor's key (or whoever `signer` is) on transfer `i`. -/
def adviseIn (c : Config) (signer i d : Nat) : Event Sig := .advise i d (sign signer (adviseMsg c i d))

def pay := payIn demoCfg
def cancelBy := cancelIn demoCfg
def freezeBy := freezeIn demoCfg
def releaseBy := releaseIn demoCfg
def at' := tickIn demoCfg
def adviseBy := adviseIn demoCfg

/-- Opening account `k` in deployment `c`: the new key signs, approver `a` co-signs. -/
def openIn (c : Config) (k a : Nat) : Event Sig := .«open» k (sign k (openMsg c k)) a (sign a (openMsg c k))

def openBy (k a : Nat) : Event Sig := openIn demoCfg k a

def go (es : List (Event Sig)) : State Sig := run demoAuth g0 es

def goPq (es : List (Event Sig)) : State Sig := run demoAuth gpq es

/-! ## The attacks, rerun against Zeptoverse

Every attack from eight red-team rounds. Each is a real sequence of events; each test passes only
if the attack fails. Times are absolute and signed by the clock key; 200 outlasts any hold (max 102). -/

def attackTests : List (String × Bool) :=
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

def attackTestsOK : Bool := attackTests.all (·.2)

/-! ## Random storms

Long random sequences of signed and forged events, opens included. After every step: money is
conserved, every payer can cover their queue, no frozen key loses money, accounts never shrink and
a newly opened account holds 0. -/

def stormEvent (r : UInt64) (s : State Sig) : Event Sig :=
  let n := r.toNat
  let accts := s.accounts ++ [555]           -- every account, plus one id that may not be open yet
  let pick (k : Nat) : Nat := accts.getD ((n / k) % accts.length) 0
  let amt := ((n / 7) % 6 + 1) * 10000000
  let qid := (s.queue.getD ((n / 19) % (s.queue.length + 1)) ⟨s.nextId, 0, 0, 0, 0, (0, []), 0, 0⟩).id
  match n % 17 with
  | 0 | 1 | 2 | 3 => payIn s.cfg (pick 11) (pick 13) amt (s.lastNonce (pick 11) + (n / 17) % 3)
  | 4 => .submit (pick 11) (pick 13) amt (s.lastNonce (pick 11) + 1) (sign mallory (payMsg s.cfg (pick 11) (pick 13) amt 0))
  | 5 | 6 | 7 | 8 => .settle qid
  | 9 => cancelIn s.cfg ([pick 23, (s.queue.find? (·.id == qid)).elim 0 (·.payer)].getD ((n / 43) % 2) 0) qid
  | 10 => freezeIn s.cfg ([[1], [1, 2], [900, 901], [2, 3]].getD ((n / 29) % 4) []) (pick 31) (s.captures (pick 31))
  | 11 => releaseIn s.cfg ([[1], [1, 2], [900, 901], [2, 3]].getD ((n / 29) % 4) []) (pick 31) (s.captures (pick 31))
  | 12 => .tick (s.now + 500) (sign mallory (tickMsg s.cfg (s.now + 500)))
  | 13 => adviseIn s.cfg ([advisor, advisor, mallory].getD ((n / 59) % 3) 0) qid ((n / 53) % 70)
  | 16 =>
    -- fresh ids, existing ones, approver / clock / advisor ids; forged and foreign signatures
    let k := [333, 444, 555, 4242, alice, 1, clock, advisor].getD ((n / 61) % 8) 0
    let a := [1, 2, 3, 900, k].getD ((n / 67) % 5) 0
    let m := openMsg s.cfg k
    match (n / 71) % 6 with
    | 0 => .«open» k (sign mallory m) a (sign a m)
    | 1 => .«open» k (sign k m) a (sign mallory m)
    | 2 => .«open» k (sign k (openMsg otherCfg k)) a (sign a (openMsg otherCfg k))
    | _ => .«open» k (sign k m) a (sign a m)
  | _ => tickIn s.cfg (s.now + (n / 41) % 60 + 1)

def stepOK (a b : State Sig) : Bool :=
  total b.accounts b.bal == total demoCfg.accounts bal0 &&
  b.accounts.all (fun p => decide (queuedBy b p ≤ b.bal p)) &&
  a.accounts.all (fun p => !isFrozen a p || decide (a.bal p ≤ b.bal p)) &&
  a.accounts.all b.accounts.contains &&                                  -- accounts never shrink
  b.accounts.all (fun k => a.accounts.contains k || b.bal k == 0) &&     -- a newly opened account holds 0
  decide b.accounts.Nodup && decide (b.accounts.length ≤ demoCfg.maxAccounts) &&
  (match b.settled with
   | x :: _ => b.settled.length == a.settled.length || decide (a.adviceHold x.1.id ≤ a.now)
   | [] => true) &&
  b.queue.all (fun e => decide (b.adviceHold e.id ≤ b.now + demoCfg.maxAdvice)) &&
  b.adviceHold b.nextId == 0 && !b.advised.contains b.nextId

/-- Nothing classical got in: with `pqOnly` on, an event with a classical signature changes nothing
that can be compared here, and no classically signed transfer is queued or settled. -/
def pqOK (a b : State Sig) (e : Event Sig) : Bool :=
  !a.cfg.pqOnly ||
  ((signatures e).all demoAuth.pq ||
    (b.now == a.now && b.nextId == a.nextId && b.queue.length == a.queue.length &&
     b.settled.length == a.settled.length && b.accounts == a.accounts && b.frozen == a.frozen &&
     b.tempFrozen == a.tempFrozen && b.advised == a.advised && b.cancelled == a.cancelled)) &&
  b.queue.all (fun x => demoAuth.pq x.sig) && (b.settled.take 1).all (fun x => demoAuth.pq x.1.sig)

def stormFrom (g : State Sig) (seed : UInt64) (len : Nat) : Bool := Id.run do
  let mut r := seed
  let mut s := g
  let mut ok := true
  for _ in [0:len] do
    r := xorshiftStar r
    let e := stormEvent r s
    let s' := step demoAuth s e
    ok := ok && stepOK s s' && pqOK s s' e
    s := s'
  return ok

def storm (seed : UInt64) (len : Nat) : Bool := stormFrom g0 seed len

/-- The same storms, a third of the signers' keys being classical, where only post-quantum counts. -/
def pqStorm (seed : UInt64) (len : Nat) : Bool := stormFrom gpq seed len

def stormsOK (count len : Nat) : Bool :=
  (List.range count).all fun i =>
    storm (UInt64.ofNat (i * 2654435761 + 12345)) len && pqStorm (UInt64.ofNat (i * 2654435761 + 54321)) len

open Lean Elab Command in
#eval show CommandElabM Unit from do
  let failing := attackTests.filter (!·.2)
  if failing.isEmpty && stormsOK 300 200 then
    logInfo m!"✅ ATTACK TESTS: all {attackTests.length} tests pass — every attack from ten red-team rounds fails; 300 random storms × 200 events, and 300 more with post-quantum keys only, no violation."
  else
    throwError m!"🚨 ATTACK TESTS FAILED — everything fails:\n{failing.map (·.1)}"

end Zeptoverse

/-! ## Master gate

Every declaration in this file: no unfinished proofs, no extra axioms, no declared axioms, no
swapped runtime code. And every attack test passes. -/

open Lean Elab Command in
#eval show CommandElabM Unit from do
  let env ← getEnv
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let mut checked : Nat := 0
  let mut problems : Array String := #[]
  for (n, ci) in env.constants.map₂.toList do
    if let .axiomInfo _ := ci then problems := problems.push s!"axiom declared: {n}"
    let autoCtorIdx := match n with
      | .str p "ctorIdx" => (env.find? p).any (fun c => c matches .inductInfo _)
      | _ => false
    if let some impl := Lean.Compiler.getImplementedBy? env n then
      unless autoCtorIdx && impl == n ++ `_impl do problems := problems.push s!"runtime swap: {n} ↦ {impl}"
    if Lean.isExtern env n then problems := problems.push s!"extern: {n}"
    if ci matches .thmInfo _ || ci matches .defnInfo _ then
      checked := checked + 1
      let axs ← liftCoreM (collectAxioms n)
      let bad := axs.filter (fun a => !allowed.contains a)
      unless bad.isEmpty do problems := problems.push s!"{n} uses {bad}"
  unless Zeptoverse.attackTestsOK do problems := problems.push "attack tests failed"
  unless Zeptoverse.stormsOK 100 200 do problems := problems.push "random storms failed"
  if problems.isEmpty then
    logInfo m!"✅ ZEPTOVERSE MASTER GATE: all {checked} declarations verified — standard axioms only, no swapped code, all attack tests and storms pass."
  else
    throwError m!"⛔ ZEPTOVERSE MASTER GATE BLOCKED:\n{problems.toList}"
