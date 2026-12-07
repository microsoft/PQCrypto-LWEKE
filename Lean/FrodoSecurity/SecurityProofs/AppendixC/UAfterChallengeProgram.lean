import SecurityProofs.AppendixC.STEventBudget
import SecurityProofs.AppendixC.UOneChallenge

/-! Post-challenge Figure 8 oracle semantics for one user. The ideal simulation
stores a ciphertext reply in the extra (none) cell of every final-hash row.
A positive plaintext check routes a candidate to this same reply. -/
namespace Frodo.Security.UAfterChallenge
open Games OracleComp OracleSpec DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK M C K α : Type} [DecidableEq M] [DecidableEq C]
abbrev Post (M C K : Type) := unifSpec ++ₒ (((M × C) →ₒ K) ++ₒ (C →ₒ Option K))
abbrev Attack (PK M C K : Type) := PK → C → K → OracleComp (Post M C K) Bool
abbrev Table (M C K : Type) := (C × Option M) → K

def hashCost : ℕ ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inl ()) => 1
  | _ => 0

/-- The actual public hash and legal decapsulation oracle conditional on the
keys, challenge ciphertext, fallback secret, and the public table. -/
def raw (F : M × C → K) (dec : C → Option M) (s : M) (ct : C) (p : OracleComp (Post M C K) α) :
    ProbComp α :=
  p.construct' pure (fun i t _ next => match i,t,next with
    | .inl n,_,k => do k (← $[0..n])
    | .inr (.inl ()),a,k => k (F a)
    | .inr (.inr ()),c,k => k (if c = ct then none else some (F ((dec c).getD s,c)))) failure

abbrev Checks (M C α : Type) := PublicComp ((M × C) →ₒ Bool) α

/-- Recovery from public plaintext checks and a private table. The first
positive check on the challenge ciphertext is returned immediately. -/
def extract (T : Table M C K) (ct : C) (p : OracleComp (Post M C K) α) : Checks M C (Option M) :=
  p.construct' (fun _ => pure none) (fun i t _ next => match i,t,next with
    | .inl n,_,k => (liftM (query (spec:=PublicOracles ((M×C) →ₒ Bool)) (.inl n) ()) >>= fun y => k y)
    | .inr (.inl ()),(m,c),k => do
      let yes ← UChallenge.read (m,c)
      if yes && decide (c = ct) then return some m
      else k (T (c,if yes then none else some m))
    | .inr (.inr ()),c,k => k (if c = ct then none else some (T (c,none)))) (pure none)

abbrev score (dec : C → Option M) (T : Table M C K) (ct : C)
    (p : OracleComp (Post M C K) α) (m : M) : ℝ :=
  (probOutput (UChallenge.fixed (fun a : M×C => decide (dec a.2 = some a.1)) (extract T ct p)) (some m)).toReal

abbrev win (p : ProbComp Bool) := (probOutput p true).toReal


end
end Frodo.Security.UAfterChallenge
