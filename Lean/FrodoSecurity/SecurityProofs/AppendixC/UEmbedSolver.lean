import SecurityProofs.AppendixC.UAfterChallengeST
import SecurityProofs.AppendixC.UQueryExtraction
import SecurityProofs.AppendixC.UKeySeparationBound

/-! A single external Figure 6 user stands in for a chosen user of Figure 4.
The simulation keeps each user's ciphertext blacklist and records every
explicit final-hash input, including queries made before later challenges. -/
namespace Frodo.Security.UEmbedSolver
open Games OracleComp OracleSpec UChallengeGame UKeySeparation UAfterChallengeST USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type}
abbrev Rows (M C S K : Type) := (C × S) × Option M → K

def getG (a : M × S) : OracleComp (Short M S C R) R :=
  OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) a)

def known (T : Rows M C S K) (a : Address M C S) : OracleComp (Short M S C R) K := do
  let yes : Bool ← OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),a))
  return T (a.2,if yes then none else some a.1)

variable [DecidableEq C] [DecidableEq S] [DecidableEq M]

/-- Compute the known user's checked-decryption-or-fallback message.
A failed base decryption omits the public re-encryption-coin query. -/
def localMessage (P : STU.Base PK SK C M R) (key : PK × (SK × PK) × M) (ct : C × S) :
    OracleComp (Short M S C R) M := do
  match P.dec key.2.1.1 ct.1 with
  | none => return key.2.2
  | some m =>
    let r ← getG (m,ct.2)
    return if ct.1 = P.enc key.2.1.2 m r then m else key.2.2

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

def genCt (P : STU.Base PK SK C M R) (target : Fin u) (ks : Keys u PK SK M)
    (i : Fin u) : OracleComp (Short M S C R) (C × S) :=
  if i = target then OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1))
  else do
    let m ← privateDraw (STU.draw M)
    let s ← privateDraw (STU.draw S)
    let r ← getG (m,s)
    return (P.enc (ks i).1 m r,s)

variable [SelectableType K]

/-- Run the transcript with a chosen row handler and public observation.
Different extraction strategies use the same challenge and decapsulation code. -/
def recordWith {I L Y : Type} {H : OracleSpec I} (P : STU.Base PK SK C M R) (target : Fin u) (ks : Keys u PK SK M)
    (forward : {X : Type} → OracleComp (Short M S C R) X → OracleComp H X)
    (read : Address M C S → OracleComp H K) (hiddenRow : C × S → OracleComp H K)
    (publicRead : Address M C S → L → (K → L → OracleComp H Y) → OracleComp H Y)
    (close : Hist u cap (C × S) → L → Y) (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (C × S) → L → OracleComp H Y :=
  A.construct' (fun _ h xs => pure (close h xs)) (fun i x _ next h xs => match i,x,next with
    | .inl (.inl n),t,k => forward (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t)) >>= fun y => k y h xs
    | .inl (.inr (.inl ())),a,k => forward (getG a) >>= fun y => k y h xs
    | .inl (.inr (.inr ())),a,k => publicRead a xs (fun y log => k y h log)
    | .inr (.inl ()),i,k => if room : (h.entries i).length < cap then do
        let ct ← forward (genCt P target ks i)
        let z ← forward (privateDraw ($ᵗ K))
        k (ct,z) (h.record i ct room) xs
      else pure (close h xs)
    | .inr (.inr ()),(i,ct),k => if ct ∈ h.entries i then k none h xs
      else if i = target then hiddenRow ct >>= fun y => k (some y) h xs
      else do
        let m ← forward (localMessage P (ks i) ct)
        let v ← read (m,ct)
        k (some v) h xs)
    (fun h xs => pure (close h xs))

def record (P : STU.Base PK SK C M R) (target : Fin u) (ks : Keys u PK SK M)
    (T : Rows M C S K) (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (C × S) → List M → OracleComp (Short M S C R) (List M) :=
  recordWith P target ks (fun {_} p => p) (known T) (fun ct => pure (T (ct,none)))
    (fun a xs next => known T a >>= fun v => next v (a.1::xs)) (fun _ xs => xs) A

variable [Fintype C] [Fintype K] [Nonempty K]

/-- At the end of the transcript the solver guesses one public F-query slot.
The externally generated public key replaces the local target public key. -/
def solverAt {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (target : Fin u) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let ks ← privateDraw (STEventTrace.keys (keyDraw P) u)
  let T ← privateDraw (Games.uniform (Rows M C S K))
  let xs ← record P target ks T (A (Function.update (fun i => (ks i).1) target (pub 0)))
    (Hist.empty : Hist u cap (C × S)) []
  let n ← privateDraw (Games.uniform (Fin q))
  return (0,xs.getD n dummy)

def solver {q u : ℕ} [NeZero q] [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let target ← privateDraw (Games.uniform (Fin u))
  solverAt (q:=q) P target cap dummy A pub

end
end Frodo.Security.UEmbedSolver
