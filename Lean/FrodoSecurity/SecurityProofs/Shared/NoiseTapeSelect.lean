import SecurityProofs.Shared.NoiseTapeGame
import SecurityProofs.AppendixC.USelectSolver

/-! Expose every seed expansion needed by the one-user Figure 6 selector.
Its simulated Figure 4 adversary can also query the same expansion oracle. -/
namespace Frodo.Security.NoiseTapeSelect
open Games OracleComp OracleSpec NoiseTape UChallengeGame UKeySeparation UAfterChallengeST
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S K α : Type}
abbrev Src (p : Profile) (u : ℕ) (M S C K : Type) :=
  Source u M S C (Seed p) K ++ₒ Expand p
abbrev Out (p : Profile) (M S C : Type) := Calls p 1 M S C

def short (a : OracleComp (Short M S C (Seed p)) α) : OracleComp (Out p M S C) α :=
  simulateQ ⟨fun | query i x => OracleComp.lift (query (spec:=Out p M S C) (.inl i) x)⟩ a

def live (a : OracleComp (AdaptiveNoise.profileOracle p) α) : OracleComp (Out p M S C) α :=
  simulateQ ⟨fun | query i x => match i,x with
    | .inl d,s => OracleComp.lift (query (spec:=Out p M S C) (.inr d) s)
    | .inr n,t => OracleComp.lift (query (spec:=Out p M S C) (.inl (.inl (.inl n))) t)⟩ a

variable [Fintype M] [Nonempty M]

def keyRow (P : Model p Z PK SK C M) :
    OracleComp (AdaptiveNoise.profileOracle p) (PK × (SK × PK) × M) := do
  let (pk,sk) ← NoiseTape.keygen P
  let fb ← NoiseTape.draw (STU.draw M)
  return (pk,(sk,pk),fb)

def localKeys (P : Model p Z PK SK C M) : (u : ℕ) →
    OracleComp (AdaptiveNoise.profileOracle p) (Keys u PK SK M)
  | 0 => pure Fin.elim0
  | u+1 => do let k ← keyRow P; let ks ← localKeys P u; return Fin.cases k ks

variable [DecidableEq C] [DecidableEq S] [DecidableEq M] [Fintype S] [Nonempty S]

def localMessage (P : Model p Z PK SK C M) (key : PK × (SK × PK) × M) (ct : C × S) :
    OracleComp (Out p M S C) M := do
  match P.dec key.2.1.1 ct.1 with
  | none => return key.2.2
  | some m =>
    let s ← short (UEmbedSolver.getG (m,ct.2))
    let c ← live (NoiseTape.encrypt P key.2.1.2 m s)
    return if ct.1 = c then m else key.2.2

def genCt (P : Model p Z PK SK C M) (target : Fin u) (ks : Keys u PK SK M)
    (i : Fin u) : OracleComp (Out p M S C) (C × S) :=
  if i=target then short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inr (.inl ())) (0:Fin 1)))
  else do
    let m ← short (privateDraw (STU.draw M))
    let s ← short (privateDraw (STU.draw S))
    let seed ← short (UEmbedSolver.getG (m,s))
    let c ← live (NoiseTape.encrypt P (ks i).1 m seed)
    return (c,s)

variable [SelectableType K]

def record (P : Model p Z PK SK C M) (target : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Src p u M S C K) α) :
    Hist u cap (C × S) → List (Address M C S) →
    OracleComp (Out p M S C) (List (Address M C S) × Hist u cap (C × S)) :=
  A.construct' (fun _ h xs => pure (xs,h)) (fun i x _ next h xs => match i,x,next with
    | .inl (.inl (.inl n)),t,k => short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inl (.inl n)) t)) >>= fun v => k v h xs
    | .inl (.inl (.inr (.inl ()))),a,k => short (UEmbedSolver.getG a) >>= fun v => k v h xs
    | .inl (.inl (.inr (.inr ()))),a,k => do
        let yes : Bool ← short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inr (.inr ())) ((0:Fin 1),a)))
        k (T (a.2,if yes then none else some a.1)) h (if yes then a::xs else xs)
    | .inl (.inr (.inl ())),i,k => if room : (h.entries i).length < cap then do
        let ct ← genCt P target ks i
        let z ← short (privateDraw ($ᵗ K))
        k (ct,z) (h.record i ct room) xs
      else pure (xs,h)
    | .inl (.inr (.inr ())), (i,ct),k => if ct ∈ h.entries i then k none h xs
      else if i=target then k (some (T (ct,none))) h xs
      else do
        let m ← localMessage P (ks i) ct
        let v ← short (UEmbedSolver.known T (m,ct))
        k (some v) h xs
    | .inr d,seed,k => live (NoiseTape.sample d seed) >>= fun v => k v h xs)
    (fun h xs => pure (xs,h))

variable [Fintype C] [Fintype K] [Nonempty K]

def solverAt (P : Model p Z PK SK C M) (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Out p M S C) (Fin 1 × M) := do
  let ks ← live (localKeys P u)
  let T ← short (privateDraw (Games.uniform (UEmbedSolver.Rows M C S K)))
  let (xs,h) ← record P j ks T (A (UKeyEmbed.publicKeys ks j (pub 0))) (Hist.empty : Hist u cap (C × S)) []
  return (0,((xs.find? (UCandidateSelect.inTargets (h.entries j))).map Prod.fst).getD dummy)

def solver [NeZero u] (P : Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Out p M S C) (Fin 1 × M) := do
  let j ← short (privateDraw (Games.uniform (Fin u)))
  solverAt P j cap dummy A pub

end
end Frodo.Security.NoiseTapeSelect
