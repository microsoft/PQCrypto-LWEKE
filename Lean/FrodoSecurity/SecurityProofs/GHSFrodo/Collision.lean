import SecurityProofs.GHSFrodo.SeedSetup
import SecurityProofs.Quantum.GHS5.Average
import SecurityProofs.Quantum.Figure5.QuantumRecovery

/-! Public-key collisions for explicit uniform public matrices. A collision
of whole keys requires a collision of their first components, regardless
of how the second components were computed. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE Figure5MixtureSecurity
open private SeedBounds.as_mean SeedBounds.one_collision from SecurityProofs.GHSFrodo.SeedBounds
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option synthInstance.maxSize 3000

private theorem projected_collision {PK SK A : Type} [Fintype PK] [Fintype SK]
    [Fintype A] [Nonempty A] (u : ℕ) (law : PMF (PK × SK)) (getA : PK → A)
    (uniform : law.map (fun p => getA p.1) = PMF.uniformOfFintype A) :
    GHS5.collision (Hybrid.inds u (fun _ => law)) ≤ (u.choose 2 : ℝ) / Fintype.card A := by
  let bad := fun a : Fin u → A => if ¬Function.Injective a then (1:ℝ) else 0
  have h : mean (PMF.uniformOfFintype (Fin u → A)) bad ≤ (u.choose 2 : ℝ) / Fintype.card A := by
    rw [mean, SeedBounds.as_mean]
    have low := SeedBounds.one_collision (Fin u) A
    rw [Fintype.card_fin] at low
    -- Specializing the general bound uses classical equality on the domain.
    have eq : (fun a b : Fin u => Classical.propDecidable (a = b)) =
        instDecidableEqFin u := Subsingleton.elim _ _
    rw [eq] at low
    exact low
  have hm := Hybrid.inds_map u (fun _ => law) (fun _ p => getA p.1)
  simp only [uniform, Hybrid.inds_uniform] at hm
  rw [← hm] at h
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Function.comp_apply,
    Figure5QuantumCPA.mean_pure] at h
  refine le_trans ?_ h
  apply mean_mono
  intro ks _
  by_cases good : Function.Injective (GHS5.pub ks)
  · simp [good, bad]
    split <;> norm_num
  · have no : ¬Function.Injective (fun i => getA (ks i).1) :=
      fun inj => good (fun _ _ eq => inj (congrArg getA eq))
    simp [good, bad, no]

variable {d n : ℕ} {W K L : Type}

/-- Public-key collisions with fresh independent noise words. -/
theorem setup_collision [Fintype W] [Nonempty W] (sample : W → Residue d) (n u : ℕ) :
    GHS5.collision (setup sample n u) ≤ (u.choose 2 : ℝ) / Fintype.card (Mat d n n) := by
  apply projected_collision u (keyLaw sample n) Prod.fst
  simp only [keyLaw, PMF.map_bind, PMF.map_comp, Function.comp_def, keyPair,
    drawA]
  simp only [PMF.map, Function.comp_def, PMF.bind_const, PMF.bind_pure]
  exact congrArg (fun i => @PMF.uniformOfFintype (Mat d n n) i inferInstance)
    (Subsingleton.elim _ _)

/-- The same bound holds conditionally on every expansion table, even if
the expansion is constant or two users draw identical noise seeds. -/
theorem shortKeys_collision [Fintype K] [Nonempty K] (sample : W → Residue d)
    (T : Table W K L n) (u : ℕ) :
    GHS5.collision (shortKeys sample T u) ≤ (u.choose 2 : ℝ) / Fintype.card (Mat d n n) := by
  unfold shortKeys
  apply projected_collision u _ Prod.fst
  simp only [PMF.map_bind, PMF.map_comp, Function.comp_def, keyPair,
    drawA]
  simp only [PMF.map, Function.comp_def, PMF.bind_const, PMF.bind_pure]
  exact congrArg (fun i => @PMF.uniformOfFintype (Mat d n n) i inferInstance)
    (Subsingleton.elim _ _)

end
end Frodo.Security.GHSFrodo
