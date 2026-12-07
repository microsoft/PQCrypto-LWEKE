import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedSeeded

/-! Keep the randomized clock in the tester, rather than taking absolute
values before averaging over its stop. The column and row advantages are
those of two actual mixtures with a common branching tester. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA Figure5Expansion Figure5MixtureSecurity
open Figure5SharedRows.Seeded (event truePublic trueBody)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 7000
set_option maxHeartbeats 700000
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5SharedExpansion.seededKernel_true from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedSeeded
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z] {u c a d : ℕ}

/-- The tester samples `j` itself and runs that instance. A uniform clock
stop is one instance of this theorem; the loss is not multiplied by the
number of possible positions. -/
theorem randomized_seeded_reference_gap {J : Type} [Fintype J] (μ : PMF J)
    (R : J → Reference p Z (PublicView p u c) a d)
    (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u) (m : Fin c → Field p) :
    let publish := fun rk re => let pk := truePublic base z rk; (pk,trueBody base recv m pk re)
    let test := fun k e => μ.bind (fun j => event base z recv m (seededKernel (R j) base) k e)
    |mean μ (fun j => sharedScore (R j) base publish) - Hybrid.win (test false false)| ≤
      (((u.choose 2 : ℝ)+(c.choose 2 : ℝ))*seedMass p + (c:ℝ)*(d:ℝ)*(2*Real.sqrt ((12*(a:ℝ)+16)*seedMass p))) +
      (|Hybrid.win (test true true) - Hybrid.win (test false true)| +
       |Hybrid.win (test false true) - Hybrid.win (test false false)|) := by
  intro pub mix
  let L : ℝ := ((u.choose 2 : ℝ)+(c.choose 2 : ℝ))*seedMass p + (c:ℝ)*(d:ℝ)*(2*Real.sqrt ((12*(a:ℝ)+16)*seedMass p))
  have exact_real (j : J) : Hybrid.win (event base z recv m (seededKernel (R j) base) true true) =
      independentScore (R j) base pub := by
    rw [Figure5SharedRows.Seeded.real_eq_raw]
    unfold Hybrid.win independentScore
    simp only [Figure5QuantumCPA.atom_bind]
    apply congrArg (mean (Hybrid.inds u (fun _ => Figure5SharedRows.rowLaw p .key))); funext rk
    apply congrArg (mean (Hybrid.inds c (fun _ => Figure5SharedRows.rowLaw p .enc))); funext re
    exact Figure5SharedExpansion.seededKernel_true (R j) base _ _
  have actual : Hybrid.win (mix true true) = mean μ (fun j => independentScore (R j) base pub) := by
    unfold mix Hybrid.win
    rw [Figure5QuantumCPA.atom_bind]
    apply congrArg (mean μ); funext j
    exact exact_real j
  have transfer : |mean μ (fun j => sharedScore (R j) base pub) - Hybrid.win (mix true true)| ≤ L := by
    rw [actual]
    have avg (f g : J → ℝ) : |mean μ f - mean μ g| ≤ mean μ (fun j => |f j-g j|) := by
      unfold mean
      rw [←Finset.sum_sub_distrib]
      simp_rw [←mul_sub]
      simpa only [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg] using
        (Finset.abs_sum_le_sum_abs (fun j => (μ j).toReal*(f j-g j)) Finset.univ)
    apply (avg _ _).trans
    exact (mean_mono μ fun j _ => shared_to_independent (R j) base pub).trans_eq (const_mean μ L)
  exact (abs_sub_le _ (Hybrid.win (mix true true)) _).trans (add_le_add transfer
    (abs_sub_le _ (Hybrid.win (mix false true)) _))

end
end Frodo.Security.Figure5SharedExpansion
