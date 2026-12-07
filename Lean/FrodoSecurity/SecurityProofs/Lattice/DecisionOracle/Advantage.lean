import SecurityProofs.Lattice.DecisionOracle.Law

/-! The ordinary distinguishing advantage of a measured binary oracle. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDBasisMetric BDDGridBudget BDDApprox BDDFiniteGaussian BDDCovariance BDDGrid
open scoped ENNReal Classical
noncomputable section
set_option maxHeartbeats 450000

/-- Difference of observed acceptance probabilities under the two DLWE experiments.
Each draws the ordinary challenge and hands it to the fresh oracle. -/
def advantage (q n m : ℕ) [NeZero q] (α : ℝ) (P : Input q n m (ZMod q) → PMF Bool) : ℝ :=
  ((BDDRandomRows.signal q n m α).toPMF.bind P).toMeasure.real {true} -
  ((BDDRandomRows.noise q n m).toPMF.bind P).toMeasure.real {true}

theorem direct_accept {S : Type*} [Fintype S] [MeasurableSpace S] [MeasurableSingletonClass S]
    (μ : Measure S) [IsProbabilityMeasure μ] (P : S→PMF Bool) :
    (μ.toPMF.bind P).toMeasure.real {true}=mean (tables P) (fun f => μ.real (accept f)) := by
  have h := call_as_mixture μ.toPMF (fun x => some x) P
  change μ.toPMF.bind P = (tables P).bind fun f => μ.toPMF.map f at h
  rw [h,probability_bind]
  congr 1;funext f
  exact true_bit μ f

private theorem mean_ext {S : Type*} {u v : Fintype S} {p : PMF S} {f g : S→ℝ}
    (h : ∀ s, f s=g s) : @mean S u p f=@mean S v p g := by
  cases Subsingleton.elim u v
  rw [funext h]

theorem advantage_mean (q n m : ℕ) [NeZero q] (α : ℝ) (P : Input q n m (ZMod q) → PMF Bool) :
    advantage q n m α P=mean (tables P) (fun f => BDDDecision.acceptance q n m α (accept f))-
      mean (tables P) (fun f => BDDResponse.null q n m (accept f)) := by
  let U := BDDRandomRows.signal q n m α
  let V := BDDRandomRows.noise q n m
  have us := direct_accept U P
  have vs := direct_accept V P
  have va (f : Input q n m (ZMod q) → Bool) : U.real (accept f)=BDDDecision.acceptance q n m α (accept f) :=
    BDDRandomRows.signal_probability q n m α (accept f)
  have vb (f : Input q n m (ZMod q) → Bool) : V.real (accept f)=BDDResponse.null q n m (accept f) := rfl
  exact congrArg₂ (fun x y : ℝ => x-y)
    (us.trans (mean_ext va))
    (vs.trans (mean_ext vb))

end
end Frodo.Security.Lattice.BDDOpaque
