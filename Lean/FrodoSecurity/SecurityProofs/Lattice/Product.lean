import SecurityProofs.Lattice.SmoothingTV

/-! Products of row laws given by integrable real densities; a common
pointwise component bounds every measurable decision on the entire batch. -/
namespace Frodo.Security.Lattice.BDDProduct
open MeasureTheory Set
open scoped BigOperators ENNReal
noncomputable section
variable {X : Type*} [MeasurableSpace X]

def weighted (μ : Measure X) (f : X → ℝ) := μ.withDensity (fun x => ENNReal.ofReal (f x))

theorem weighted_apply (μ : Measure X) (f : X → ℝ) (i : Integrable f μ) (pos : ∀ x, 0 ≤ f x)
    (S : Set X) (hs : MeasurableSet S) : weighted μ f S = ENNReal.ofReal (∫ x in S, f x ∂μ) := by
  rw [weighted,withDensity_apply _ hs,ofReal_integral_eq_lintegral_ofReal i.integrableOn
    (Filter.Eventually.of_forall pos)]

/-- The joint density of independent rows is their product. -/
theorem pi_weighted (μ : Measure X) [SigmaFinite μ] (f : X → ℝ) (i : Integrable f μ)
    (pos : ∀ x, 0 ≤ f x) (m : ℕ) :
    (Measure.pi fun _ : Fin m => weighted μ f) =
      weighted (Measure.pi fun _ : Fin m => μ) (fun x => ∏ j, f (x j)) := by
  haveI : SigmaFinite (weighted μ f) := SigmaFinite.withDensity_of_ne_top' (fun _ => ENNReal.ofReal_ne_top)
  apply Measure.pi_eq
  intro S hS
  let d := fun x : Fin m → X => ∏ j, f (x j)
  let P := Measure.pi (fun _ : Fin m => μ)
  have di : Integrable d P := by
    letI : MeasureSpace X := ⟨μ⟩
    haveI : SigmaFinite (volume : Measure X) := inferInstanceAs (SigmaFinite μ)
    exact Integrable.fintype_prod (fun _ : Fin m => i)
  have inprod : ∫ x in univ.pi S, d x ∂P = ∏ j, ∫ y in S j, f y ∂μ := by
    change (∫ x, d x ∂(Measure.pi _).restrict (univ.pi S)) = _
    rw [Measure.restrict_pi_pi]
    exact MeasureTheory.integral_fintype_prod_eq_prod (μ := fun j => μ.restrict (S j)) (f := fun _ => f)
  rw [weighted_apply _ _ di (fun _ => Finset.prod_nonneg (fun _ _ => pos _)) _ (MeasurableSet.univ_pi hS),
    inprod,ENNReal.ofReal_prod_of_nonneg (fun _ _ => integral_nonneg pos)]
  exact Finset.prod_congr rfl (fun j _ => (weighted_apply μ f i pos _ (hS j)).symm)

/-- Two normalized densities sharing at least c times the smaller-scale
law have a common component of mass c^m after m independent draws. -/
theorem batch_gap (μ : Measure X) [SigmaFinite μ] {f g : X → ℝ}
    (fi : Integrable f μ) (gi : Integrable g μ) (fp : ∀ x, 0 ≤ f x) (gp : ∀ x, 0 ≤ g x)
    (f1 : ∫ x, f x ∂μ = 1) (g1 : ∫ x, g x ∂μ = 1) {c : ℝ} (c0 : 0 ≤ c) (c1 : c ≤ 1)
    (overlap : ∀ x, c*f x ≤ g x) (m : ℕ) (S : Set (Fin m → X)) (hs : MeasurableSet S) :
    |(Measure.pi (fun _ : Fin m => weighted μ f)).real S -
      (Measure.pi (fun _ : Fin m => weighted μ g)).real S| ≤ (m:ℝ)*(1-c) := by
  letI : MeasureSpace X := ⟨μ⟩
  haveI : SigmaFinite (volume : Measure X) := inferInstanceAs (SigmaFinite μ)
  let P := Measure.pi fun _ : Fin m => μ
  let F := fun x : Fin m → X => ∏ j, f (x j)
  let G := fun x : Fin m → X => ∏ j, g (x j)
  have Fi : Integrable F P := Integrable.fintype_prod (fun _ : Fin m => fi)
  have Gi : Integrable G P := Integrable.fintype_prod (fun _ : Fin m => gi)
  have Fp (x : _) : 0 ≤ F x := Finset.prod_nonneg (fun _ _ => fp _)
  have Gp (x : _) : 0 ≤ G x := Finset.prod_nonneg (fun _ _ => gp _)
  have F1 : ∫ x, F x ∂P = 1 := by
    calc
      _ = (∫ y, f y ∂μ)^m := by simpa using integral_fintype_prod_eq_pow (ι := Fin m) f
      _ = _ := by rw [f1,one_pow]
  have G1 : ∫ x, G x ∂P = 1 := by
    calc
      _ = (∫ y, g y ∂μ)^m := by simpa using integral_fintype_prod_eq_pow (ι := Fin m) g
      _ = _ := by rw [g1,one_pow]
  have shared (x : Fin m → X) : c^m*F x ≤ G x := by
    have hle : ∀ s : Finset (Fin m), (∏ j ∈ s, c * f (x j)) ≤ ∏ j ∈ s, g (x j) := by
      intro s; classical
      induction s using Finset.induction_on with
      | empty => simp
      | insert a s ha ih =>
        rw [Finset.prod_insert ha, Finset.prod_insert ha]
        exact mul_le_mul (overlap (x a)) ih
          (Finset.prod_nonneg fun j _ => mul_nonneg c0 (fp (x j))) (gp (x a))
    simpa [F, G, Finset.prod_mul_distrib] using hle Finset.univ
  have share (A : Set (Fin m → X)) : c^m*(∫ x in A, F x ∂P) ≤ ∫ x in A, G x ∂P := by
    simpa only [integral_const_mul] using integral_mono (Fi.integrableOn.const_mul _) (Gi.integrableOn (s:=A)) shared
  have sf := integral_add_compl hs Fi
  have sg := integral_add_compl hs Gi
  rw [F1] at sf
  rw [G1] at sg
  have lower := share S
  have upper := share Sᶜ
  have csmall : 0 ≤ 1-c^m := sub_nonneg.mpr (pow_le_one₀ c0 c1)
  rw [pi_weighted μ f fi fp,pi_weighted μ g gi gp,measureReal_def,measureReal_def,
    weighted_apply _ _ Fi Fp _ hs,weighted_apply _ _ Gi Gp _ hs,
    ENNReal.toReal_ofReal (integral_nonneg Fp),ENNReal.toReal_ofReal (integral_nonneg Gp)]
  apply le_trans _ (BDDSmoothingTV.pow_loss m c0 c1)
  rw [abs_le]
  have scaled := congrArg (fun y : ℝ => c^m*y) sf
  constructor
  · nlinarith only [upper,sg,sf,scaled,mul_nonneg csmall (integral_nonneg Fp : 0 ≤ ∫ x in S, F x ∂P)]
  · nlinarith only [lower,sf,scaled,mul_nonneg csmall (integral_nonneg Fp : 0 ≤ ∫ x in Sᶜ, F x ∂P)]

end
end Frodo.Security.Lattice.BDDProduct
