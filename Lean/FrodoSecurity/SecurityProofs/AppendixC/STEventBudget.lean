import SecurityProofs.AppendixC.STCoinReplace
import SecurityProofs.AppendixC.USimulation

/-! Per-path accounting for the Figure 7 public re-encryption simulation. -/
namespace Frodo.Security.STEventTrace
open Games OracleComp OracleSpec STCoinReplace USimulation
noncomputable section
variable {M S R C PK SK α : Type} [DecidableEq C]

/-- Original direct calls to the shared G table. -/
def hashCost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr ()) => 1
  | _ => 0

/-- All public G reads made after compiling the PCO calls. -/
def ordinaryCost : ((ℕ ⊕ Unit) ⊕ Unit) → ℕ
  | .inl (.inr ()) => 1
  | _ => 0

/-- A direct hash call costs one public read and a plaintext check costs one
public read. The budget applies to every path, including prefixes ending in
abort, independently of the plaintext-check answer. -/
theorem compile_budget (P : STU.Base PK SK C M R) (pub : Fin u → PK)
    (A : OracleComp (Full u M S C R) α) {qG qP : ℕ}
    (gBound : Within hashCost A qG) (pBound : Within USimulation.pcoCost A qP) :
    Within ordinaryCost (compile P pub A) (qG + qP) := by
  induction A using OracleComp.inductionOn generalizing qG qP with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hg, kg⟩ := gBound
    obtain ⟨hp, kp⟩ := pBound
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _, fun y => ih y (kg y) (kp y)⟩
    · change 1 ≤ qG at hg
      refine ⟨by change 1 ≤ qG + qP; omega, fun y => ?_⟩
      apply Within.mono (ih y (kg y) (kp y))
      change (qG - 1) + (qP - 0) ≤ (qG + qP) - 1
      omega
    · exact ⟨Nat.zero_le _, fun y => ih y (kg y) (kp y)⟩
    · rcases x with ⟨j,m,c,s⟩
      change 1 ≤ qP at hp
      refine ⟨by change 1 ≤ qG + qP; omega, fun r => ?_⟩
      apply Within.mono (ih (decide (c = P.enc (pub j) m r)) (kg _) (kp _))
      change (qG - 0) + (qP - 1) ≤ (qG + qP) - 1
      omega

end
end Frodo.Security.STEventTrace
