import SecurityProofs.Classical.Figure5.OneFiniteLWE

/-! Coefficient-sampling work of the actual padded list tester used by the
one-challenge reduction. The original program's other private coins remain
live while the finite coefficient sampler is replayed on its bounded tape. -/
namespace Frodo.Security.Figure5OneTesterWork
open Frodo Ietf Figure5Profile AdaptiveNoise USimulation
open Figure5CoeffSim (gCost dCost rowCost)
open Figure5FiniteGaussian320 (coefficientBudget sample compiledTable radius)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

/-- For any fixed Gen table and corresponding primitives, the distribution
of the actual Boolean guess is reproduced using N independent 330-bit words.
The bound on threshold comparisons holds on each such tape. -/
theorem guess_work (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p)
    (g d k e : ℕ) (hg : ∀ pub,USimulation.Within gCost (A pub) g)
    (hd : ∀ pub,USimulation.Within dCost (A pub) d)
    (hk : ∀ pub,USimulation.Within (rowCost 1 0) (A pub) k)
    (he : ∀ pub,USimulation.Within (rowCost 0 1) (A pub) e)
    (st : Pub p × Field p) (ct : Body p) :
    let B := Figure5OnePadOracle.padded p g (Figure5CoeffOneCCA.list p base A)
    let N := coefficientBudget p k (e+d*g)
    let tree := expand (profileSeed p) (slots p.n) (B st.1 ct).run ∅
    (Figure5FreshPKE.tester p (Figure5OneFinite.finite p) g B).guess st ct =
      ((Hybrid.inds N fun _ => PMF.uniformOfFintype (Fin (2^330))).bind fun tape =>
        replay none tree N (fun i => Figure5FiniteGaussian320.sample p (tape i))).map
        (fun xs => decide (st.2 ∈ (xs.getD []).take g)) ∧
      ∀ tape : Fin N → Fin (2^330), (∑ i, Figure5FiniteGaussian.comparisons (compiledTable p) (tape i))≤
        N*(2*radius p+1) := by
  intro B N tree
  have rows := Figure5CoeffOneCCA.row_budgets p base A g d k e hg hd hk he
  have caps := NoiseTape.caps_of_within p (B st.1 ct) k (e+d*g)
    (Figure5OnePadOracle.budget p g _ _ _ _ k (rows.1 st.1 ct))
    (Figure5OnePadOracle.budget p g _ _ _ _ (e+d*g) (rows.2 st.1 ct))
  constructor
  · exact congrArg (PMF.map (fun xs : Option (List (Field p)) => decide (st.2 ∈ (xs.getD []).take g)))
      (Figure5FiniteGaussian320.coin_tape p (B st.1 ct) k (e+d*g) caps)
  · intro tape
    exact (Finset.sum_le_sum (fun i _ => Figure5FiniteGaussian320.comparisons p (tape i))).trans_eq (by simp)

end
end Frodo.Security.Figure5OneTesterWork
