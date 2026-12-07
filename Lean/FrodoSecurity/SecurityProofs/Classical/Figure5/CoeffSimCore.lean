import SecurityProofs.Figure5.SimRevealProfile

/-! Public coefficient reads augment the Figure 5 adversary interface.
Freezing the coefficient table preserves every other oracle request. -/
namespace Frodo.Security.Figure5CoeffSim
open OracleSpec OracleComp Games AdaptiveNoise Figure5Profile
open Frodo.KEM (Profile)
noncomputable section
open scoped Classical
set_option linter.unusedSectionVars false
abbrev Public (p : Profile) := PublicOracles (hashSpec (Field p) (Seed p) (Field p) (Field p))
abbrev Original (p : Profile) :=
  Figure5DecapGuess.Full (Field p) (Seed p) (Field p) (Field p) (Body p) (Salt p)
abbrev Source (p : Profile) := Original p ++ₒ NoiseTape.Expand p
abbrev Target (p : Profile) := Public p ++ₒ NoiseTape.Expand p
abbrev Observer (p : Profile) := Pub p → Body p × Salt p → Field p → OracleComp (Source p) Bool

def freeze {p : Profile} {O : OracleSpec I} (T : NoiseTape.Tables p)
    (A : OracleComp (O ++ₒ NoiseTape.Expand p) X) : OracleComp O X :=
  simulateQ (⟨fun | query (.inl i) x => OracleComp.lift (query i x)
                   | query (.inr d) s => pure (T d s)⟩ : QueryImpl _ _) A

theorem freeze_bind {p : Profile} {O : OracleSpec I} (T : NoiseTape.Tables p)
    (A : OracleComp (O ++ₒ NoiseTape.Expand p) X) (f : X → OracleComp (O ++ₒ NoiseTape.Expand p) Y) :
    freeze T (A >>= f) = (freeze T A >>= fun v => freeze T (f v)) := simulateQ_bind ..

def rowCost {I : Type} (k e : ℕ) : I ⊕ Domain → ℕ
  | .inr .key => k | .inr .enc => e | .inl _ => 0

def gCost : (((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) ⊕ Domain) → ℕ
  | .inl i => Figure5DecapGuess.gCost i | .inr _ => 0
def fCost : (((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) ⊕ Domain) → ℕ
  | .inl i => Figure5DecapGuess.fCost i | .inr _ => 0
def dCost : (((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) ⊕ Domain) → ℕ
  | .inl i => Figure5CrossReject.decapsCost i | .inr _ => 0

end
end Frodo.Security.Figure5CoeffSim
