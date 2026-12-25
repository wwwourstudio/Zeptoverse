/- Exports random traces (events + the full state after every step) so other implementations
   of Zeptoverse can be checked against the proved machine, step by step. -/
import Zeptoverse
open Zeptoverse

def jl (xs : List String) : String := "[" ++ ",".intercalate xs ++ "]"
def jn (n : Nat) : String := toString n
def jsig (s : Sig) : String := jl [jn s.1, jl (s.2.map jn)]
def japp (l : List (Nat × Sig)) : String := jl (l.map fun a => jl [jn a.1, jsig a.2])

def jevent : Event Sig → String
  | .submit p q a n s => s!"\{\"t\":\"submit\",\"payer\":{p},\"payee\":{q},\"amount\":{a},\"nonce\":{n},\"sig\":{jsig s}}"
  | .cancel id s => s!"\{\"t\":\"cancel\",\"id\":{id},\"sig\":{jsig s}}"
  | .settle id => s!"\{\"t\":\"settle\",\"id\":{id}}"
  | .freeze k ap => s!"\{\"t\":\"freeze\",\"key\":{k},\"approvals\":{japp ap}}"
  | .release k ap => s!"\{\"t\":\"release\",\"key\":{k},\"approvals\":{japp ap}}"
  | .tick t s => s!"\{\"t\":\"tick\",\"time\":{t},\"sig\":{jsig s}}"
  | .advise i d s => s!"\{\"t\":\"advise\",\"id\":{i},\"extra\":{d},\"sig\":{jsig s}}"
  | .«open» k s a ap => s!"\{\"t\":\"open\",\"id\":{k},\"sig\":{jsig s},\"approver\":{a},\"approval\":{jsig ap}}"

def jentry (e : Entry Sig) : String :=
  jl [jn e.id, jn e.payer, jn e.payee, jn e.amount, jn e.nonce, jsig e.sig, jn e.submittedAt, jn e.hold]

def jstate (s : State Sig) : String :=
  let acc := s.accounts
  "{" ++ ",".intercalate [
    s!"\"now\":{s.now}", s!"\"nextId\":{s.nextId}", s!"\"supply\":{s.supply}",
    s!"\"accounts\":{jl (acc.map jn)}",
    s!"\"bal\":{jl (acc.map (jn ∘ s.bal))}", s!"\"lastNonce\":{jl (acc.map (jn ∘ s.lastNonce))}",
    s!"\"captures\":{jl (acc.map (jn ∘ s.captures))}",
    s!"\"queue\":{jl (s.queue.map jentry)}",
    s!"\"settled\":{jl (s.settled.map fun x => jl [jentry x.1, jn x.2])}",
    s!"\"recent\":{jl (s.recent.map fun r => jl [jn r.1, jn r.2.1, jn r.2.2])}",
    s!"\"cancelled\":{jl (s.cancelled.map jn)}", s!"\"frozen\":{jl (s.frozen.map jn)}",
    s!"\"tempFrozen\":{jl (s.tempFrozen.map fun x => jl [jn x.1, jn x.2])}",
    s!"\"tempUsed\":{jl (s.tempUsed.map jn)}",
    s!"\"advice\":{jl (s.queue.map fun e => jl [jn e.id, jn (s.adviceHold e.id), if s.advised.contains e.id then "1" else "0"])}"] ++ "}"

def main (args : List String) : IO Unit := do
  let count := (args.getD 0 "200").toNat!
  let len := (args.getD 1 "200").toNat!
  let out ← IO.FS.Handle.mk (args.getD 2 "vectors.jsonl") .write
  -- A fourth argument "pq": the deployment with `pqOnly` on, where the keys in `classical` can sign nothing.
  let g := if args.getD 3 "" == "pq" then gpq else g0
  let cfg := g.cfg
  out.putStrLn s!"\{\"fingerprint\":{configHash cfg},\"accounts\":{jl (cfg.accounts.map jn)},\"approvers\":{jl (cfg.approvers.map jn)},\"clockKey\":{cfg.clockKey},\"maxQueued\":{cfg.maxQueued},\"windowLen\":{cfg.windowLen},\"freezeLen\":{cfg.freezeLen},\"advisorKey\":{cfg.advisorKey},\"maxAdvice\":{cfg.maxAdvice},\"maxAccounts\":{cfg.maxAccounts},\"groups\":{jl (cfg.groups.map fun g => jl [jn g.1, jn g.2])},\"pqOnly\":{cfg.pqOnly},\"classical\":[666,3,444],\"salt\":{cfg.salt},\"genesis\":{jstate g}}"
  for i in [0:count] do
    let mut r : UInt64 := UInt64.ofNat (i * 7919 + 31337)
    let mut s := g
    out.putStrLn s!"\{\"storm\":{i}}"
    for _ in [0:len] do
      r := xorshiftStar r
      let e := stormEvent r s
      s := step demoAuth s e
      out.putStrLn s!"\{\"event\":{jevent e},\"state\":{jstate s}}"
