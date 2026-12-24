import Lean

/-!
Standalone test-only policy model. The Bool inputs stand for decisions of
independent signature/quorum verifiers, not proofs about cryptography.
The state is scoped to a single deployment, issuer and audience.
No payment execution, persistence, rollback resistance or key custody is modeled.
-/
namespace ZeptoverseAuthPolicy

structure State where
  epoch : Nat
  now : Nat
  used : List Nat
  deriving DecidableEq, Repr

structure Intent where
  keyEpoch : Nat
  nonce : Nat
  issuedAt : Nat
  expiresAt : Nat
  deriving DecidableEq, Repr

def permitted (s : State) (i : Intent) (verified : Bool) : Bool :=
  verified && (i.keyEpoch == s.epoch) &&
  decide (i.issuedAt ≤ s.now) && decide (s.now < i.expiresAt) &&
  !s.used.contains i.nonce

def consume (s : State) (i : Intent) (verified : Bool) : Option State :=
  if permitted s i verified then some { s with used := i.nonce :: s.used } else none

def rotate (s : State) (quorumVerified : Bool) : Option State :=
  if quorumVerified then some { s with epoch := s.epoch + 1 } else none

def tick (s : State) (next : Nat) : Option State :=
  if s.now ≤ next then some { s with now := next } else none

theorem consumed_nonce_denied (s : State) (i : Intent) (v : Bool)
    (h : i.nonce ∈ s.used) : consume s i v = none := by
  simp [consume, permitted, h]

theorem unauthenticated_denied (s : State) (i : Intent) :
    consume s i false = none := by simp [consume, permitted]

theorem expired_denied (s : State) (i : Intent) (v : Bool)
    (h : i.expiresAt ≤ s.now) : consume s i v = none := by
  have hnot : ¬ s.now < i.expiresAt := Nat.not_lt.mpr h
  simp [consume, permitted, hnot]

theorem stale_epoch_denied (s : State) (i : Intent) (v : Bool)
    (h : i.keyEpoch ≠ s.epoch) : consume s i v = none := by
  simp [consume, permitted, h]

theorem consumes_exact_nonce {s s' : State} {i : Intent} {v : Bool}
    (h : consume s i v = some s') :
    s'.used = i.nonce :: s.used ∧ s'.epoch = s.epoch ∧ s'.now = s.now := by
  unfold consume at h
  split at h
  · cases h
    exact ⟨rfl, rfl, rfl⟩
  · contradiction

theorem repeated_nonce_after_accept {s s' : State} {i : Intent} {v : Bool}
    (h : consume s i v = some s') (j : Intent) (w : Bool)
    (hn : j.nonce = i.nonce) : consume s' j w = none := by
  apply consumed_nonce_denied
  rw [(consumes_exact_nonce h).1, hn]
  simp

theorem rotation_requires_quorum (s : State) : rotate s false = none := by
  simp [rotate]

theorem rotate_preserves_history {s s' : State} {q : Bool} (h : rotate s q = some s') :
    s'.epoch = s.epoch + 1 ∧ s'.used = s.used ∧ s'.now = s.now := by
  unfold rotate at h
  split at h
  · cases h
    exact ⟨rfl, rfl, rfl⟩
  · contradiction

theorem retired_epoch_denied_after_rotation {s s' : State} {q : Bool}
    (h : rotate s q = some s') (i : Intent) (v : Bool) (hi : i.keyEpoch = s.epoch) :
    consume s' i v = none := by
  apply stale_epoch_denied
  rw [hi, (rotate_preserves_history h).1]
  omega

inductive Event where
  | accept (i : Intent) (v : Bool)
  | rotation (q : Bool)
  | clock (n : Nat)

def step (s : State) : Event → Option State
  | .accept i v => consume s i v
  | .rotation q => rotate s q
  | .clock n => tick s n

theorem step_persists {s s' : State} {e : Event} (h : step s e = some s') :
    (∀ n, n ∈ s.used → n ∈ s'.used) ∧ s.epoch ≤ s'.epoch ∧ s.now ≤ s'.now := by
  cases e with
  | accept i v =>
    have h' := consumes_exact_nonce (show consume s i v = some s' from h)
    rcases h' with ⟨hu, he, ht⟩
    exact ⟨fun n hn => by rw [hu]; simp [hn], by rw [he]; exact Nat.le_refl _, by rw [ht]; exact Nat.le_refl _⟩
  | rotation q =>
    have h' := rotate_preserves_history (show rotate s q = some s' from h)
    rcases h' with ⟨he, hu, ht⟩
    exact ⟨fun n hn => by rwa [hu], by rw [he]; omega, by rw [ht]; exact Nat.le_refl _⟩
  | clock n =>
    change tick s n = some s' at h
    unfold tick at h
    split at h
    · rename_i hn
      cases h
      exact ⟨fun _ hu => hu, Nat.le_refl _, hn⟩
    · contradiction

def run (s : State) : List Event → Option State
  | [] => some s
  | e :: es => do
    let s' ← step s e
    run s' es

theorem run_persists (es : List Event) {s s' : State}
    (h : run s es = some s') :
    (∀ n, n ∈ s.used → n ∈ s'.used) ∧ s.epoch ≤ s'.epoch ∧ s.now ≤ s'.now := by
  induction es generalizing s with
  | nil =>
    simp [run] at h
    subst s'
    exact ⟨fun _ hu => hu, Nat.le_refl _, Nat.le_refl _⟩
  | cons e es ih =>
    cases hs : step s e with
    | none => simp [run, hs] at h
    | some mid =>
      have hr : run mid es = some s' := by simpa [run, hs] using h
      rcases step_persists hs with ⟨hm, he, ht⟩
      rcases ih hr with ⟨hm', he', ht'⟩
      exact ⟨fun n hn => hm' n (hm n hn), Nat.le_trans he he', Nat.le_trans ht ht'⟩

theorem nonce_never_reappears (es : List Event) {s s' : State}
    (h : run s es = some s') (i : Intent) (v : Bool) (hn : i.nonce ∈ s.used) :
    consume s' i v = none :=
  consumed_nonce_denied s' i v ((run_persists es h).1 _ hn)

theorem future_intent_denied (s : State) (i : Intent) (v : Bool)
    (h : s.now < i.issuedAt) : consume s i v = none := by
  have hnot : ¬ i.issuedAt ≤ s.now := Nat.not_le.mpr h
  simp [consume, permitted, hnot]

theorem retired_epoch_stays_denied (es : List Event) {s mid s' : State} {q : Bool}
    (hr : rotate s q = some mid) (hs : run mid es = some s')
    (i : Intent) (v : Bool) (hi : i.keyEpoch = s.epoch) :
    consume s' i v = none := by
  apply stale_epoch_denied
  have he := (rotate_preserves_history hr).1
  have hm := (run_persists es hs).2.1
  omega

#print axioms consumed_nonce_denied
#print axioms unauthenticated_denied
#print axioms repeated_nonce_after_accept
#print axioms rotation_requires_quorum
#print axioms retired_epoch_denied_after_rotation
#print axioms run_persists
#print axioms nonce_never_reappears
#print axioms future_intent_denied
#print axioms retired_epoch_stays_denied

#print axioms expired_denied

#print axioms stale_epoch_denied

#print axioms consumes_exact_nonce

#print axioms rotate_preserves_history

#print axioms step_persists

end ZeptoverseAuthPolicy
