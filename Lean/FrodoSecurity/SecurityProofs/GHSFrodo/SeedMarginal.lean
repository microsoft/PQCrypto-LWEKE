import SecurityProofs.GHSFrodo.SeedSetup

/-! Projecting independent draws at a fixed user preserves the key law. -/
namespace Frodo.Security.GHSFrodo

theorem user_marginal {A : Type} [Fintype A] {u : ℕ} (μ : PMF A) (i : Fin u) :
    (Hybrid.inds u (fun _ => μ)).map (fun ks => ks i) = μ := by
  induction u with
  | zero => exact i.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) i
    · rw [Hybrid.inds, PMF.map_bind]
      simp only [PMF.map_comp, Function.comp_def, Fin.cons_zero]
      change (μ.bind fun a => (Hybrid.inds n (fun _ => μ)).map (Function.const _ a)) = μ
      simp only [PMF.map_const, PMF.bind_pure]
    · rw [Hybrid.inds, PMF.map_bind]
      simp only [PMF.map_comp, Function.comp_def, Fin.cons_succ, ih, PMF.bind_const]

end Frodo.Security.GHSFrodo
