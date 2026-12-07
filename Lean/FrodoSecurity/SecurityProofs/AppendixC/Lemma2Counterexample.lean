import SecurityProofs.AppendixC.ClassicalBound
import SecurityProofs.AppendixC.Lemma2Budget
import SecurityProofs.AppendixC.Lemma2Replay

/-! A finite obstruction to verifying Lemma 2 with its printed external query
budgets. All occurrences of advantage are the corresponding full game scores. -/
namespace Frodo.Security.Lemma2Model
open Games OracleComp OracleSpec
noncomputable section
attribute [local instance] decO selO

/-- One Figure 6 challenge, one plaintext check, and no public coin-derivation
queries. For every finite nonempty salt space and every exponent of at least
three bits, no legal IND-CPA adversary satisfies the published inequality. -/
theorem no_reduction (Salt : Type) [Fintype Salt] [Nonempty Salt] (bits : ℕ) (hb : 3 ≤ bits) :
    ¬ ∃ (B : (Fin 1 → Unit) →
        OracleComp (PublicOracles (Oracles Salt) ++ₒ cpaSpec 1 Bool Bool) Bool)
        (ok : probFailure (runROM (Games.indCPA (asPKE (Oracles Salt)) 1 1 B)) = 0),
      Games.searchAdvantage (runROM (Games.owPCA (STU.st (K:=Bool) (Salt:=Salt) base) 1 1 (search Salt))) ≤
        ClassicalROM.stBound 0 1 bits 2 (1/2)
          (Games.indAdvantage (runROM (Games.indCPA (asPKE (Oracles Salt)) 1 1 B)) ok) := by
  rintro ⟨B,ok,h⟩
  rw [figure6_success] at h
  apply (not_le_of_gt (printed_rhs bits hb B ok))
  simpa only [ClassicalROM.stBound,Nat.cast_zero,Nat.cast_one,zero_mul,mul_zero,zero_div,add_zero,zero_add] using h

/-- One witness meets the Figure 6 caps and Definition 8 at every user count,
and separates the actual Figure 6 score from the bound for every legal B. -/
theorem lemma2_counterexample (Salt : Type) [Fintype Salt] [Nonempty Salt]
    (bits : ℕ) (hb : 3 ≤ bits) :
    (∀ u, CorrectnessBudget.multiUserFailure (PMF.pure ((),()))
      (CorrectnessBudget.failAt
        (fun k m => (PMF.uniformOfFintype Bool).map (base.enc k.1 m))
        (fun k c => base.dec k.2 c)) u ≤ 1/2) ∧
    (∀ pk, USimulation.Within gCost (search Salt pk) 0 ∧ USimulation.Within pCost (search Salt pk) 1 ∧
      USimulation.Within challengeCost (search Salt pk) 1) ∧
    (∀ (B : (Fin 1 → Unit) →
        OracleComp (PublicOracles (Oracles Salt) ++ₒ cpaSpec 1 Bool Bool) Bool)
        (ok : probFailure (runROM (Games.indCPA (asPKE (Oracles Salt)) 1 1 B)) = 0),
      ClassicalROM.stBound 0 1 bits 2 (1/2)
          (Games.indAdvantage (runROM (Games.indCPA (asPKE (Oracles Salt)) 1 1 B)) ok) <
        Games.searchAdvantage (runROM (Games.owPCA (STU.st (K:=Bool) (Salt:=Salt) base) 1 1 (search Salt)))) := by
  refine ⟨delta_correct,counts Salt,?_⟩
  intro B ok
  exact lt_of_not_ge (fun h => no_reduction Salt bits hb ⟨B,ok,h⟩)

end
end Frodo.Security.Lemma2Model
