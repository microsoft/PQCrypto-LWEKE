import SecurityProofs.Lattice.RankOne
import SecurityProofs.Lattice.Lipschitz
import Mathlib.MeasureTheory.Integral.IntervalIntegral.Periodic

/-! Wrapping a real Gaussian modulo one. Its density on a fundamental
interval is the translated lattice sum from Poisson smoothing. -/
namespace Frodo.Security.Lattice.BDDWrapped
open MeasureTheory Set BDDRankOne BDDLipschitz
open scoped BigOperators ENNReal NNReal
noncomputable section

def base (origin : ℝ) : Measure ℝ := volume.restrict (Ioc origin (origin+1))
instance (origin : ℝ) : IsProbabilityMeasure (base origin) := by
  constructor
  simp [base,Real.volume_Ioc]

private theorem tiles (origin : ℝ) (f : ℝ → ℝ≥0∞) (hf : Measurable f) :
    ∫⁻ x, f x = ∫⁻ x, ∑' n : ℤ, f ((n:ℝ)+x) ∂base origin := by
  let e : ℤ ≃ AddSubgroup.zmultiples (1:ℝ) :=
    Equiv.ofInjective (fun n : ℤ => n • (1:ℝ)) (zsmul_left_strictMono zero_lt_one).injective
  rw [lintegral_tsum (f:=fun (n : ℤ) (x : ℝ) => f ((n:ℝ)+x)) (fun n => (hf.comp (measurable_const.add measurable_id)).aemeasurable)]
  rw [(isAddFundamentalDomain_Ioc (T:=1) zero_lt_one origin (volume : Measure ℝ)).lintegral_eq_tsum'' f,←e.tsum_eq]
  apply tsum_congr
  intro n
  change ∫⁻ x, f (((n • (1:ℝ)):ℝ)+x) ∂base origin = _
  simp

private theorem density_summable {s : ℝ} (hs : 0 < s) (x : ℝ) :
    Summable (fun n : ℤ => BDDLipschitz.pdf s ((n:ℝ)+x)) := by
  let K := Real.exp (Real.pi*x^2/s^2)
  have h := (dual_summable (a := 1/(2*s^2)) (by positivity)).mul_left (s⁻¹*K)
  apply h.of_nonneg_of_le (fun n => by dsimp [BDDLipschitz.pdf]; positivity)
  intro n
  unfold BDDLipschitz.pdf dualWeight
  rw [mul_assoc]
  apply mul_le_mul_of_nonneg_left _ (inv_nonneg.mpr hs.le)
  dsimp only [K]
  rw [←Real.exp_add]
  apply Real.exp_le_exp.mpr
  have p : 0 ≤ Real.pi*((n:ℝ)+2*x)^2 := mul_nonneg Real.pi_pos.le (sq_nonneg _)
  calc
    _ ≤ (Real.pi*x^2-Real.pi*(n:ℝ)^2/2)/s^2 :=
      div_le_div_of_nonneg_right (by nlinarith only [p]) (sq_nonneg s)
    _ = _ := by field_simp [hs.ne']; ring

theorem density_eq {s : ℝ} (hs : 0 < s) (x : ℝ) :
    (∑' n : ℤ, ENNReal.ofReal (BDDLipschitz.pdf s ((n:ℝ)+x))) = ENNReal.ofReal (mass (s^2) (-x)) := by
  rw [←ENNReal.ofReal_tsum_of_nonneg (fun n => by unfold BDDLipschitz.pdf; positivity) (density_summable hs x)]
  congr 1
  unfold BDDLipschitz.pdf mass
  rw [←Real.sqrt_eq_rpow,Real.sqrt_sq hs.le]
  simp only [sub_neg_eq_add,one_div,←tsum_mul_left]
  apply tsum_congr
  intro n
  congr 2
  ring

/-- The identity holds for the actual pushforward measure on the torus.
The origin of the fundamental interval can be chosen for the rounding cells. -/
theorem wrapped_law {s : ℝ} (hs : 0 < s) (origin : ℝ) :
    (gaussian s).map ((↑) : ℝ → UnitAddCircle) =
      (BDDProduct.weighted (base origin) (fun x => mass (s^2) (-x))).map ((↑) : ℝ → UnitAddCircle) := by
  classical
  apply Measure.ext
  intro A hA
  let B := ((↑) : ℝ → UnitAddCircle) ⁻¹' A
  have hB : MeasurableSet B := AddCircle.measurable_mk' hA
  have inv (x : ℝ) (n : ℤ) : (n:ℝ)+x ∈ B ↔ x ∈ B := by
    change (((n:ℝ)+x : ℝ) : UnitAddCircle) ∈ A ↔ (x : UnitAddCircle) ∈ A
    rw [show (n:ℝ) = n • (1:ℝ) by simp, AddCircle.coe_add, AddCircle.coe_zsmul, AddCircle.coe_period,smul_zero,zero_add]
  simp only [Measure.map_apply AddCircle.measurable_mk' hA]
  change gaussian s B = BDDProduct.weighted (base origin) _ B
  rw [BDDLipschitz.gaussian_eq hs]
  simp only [BDDProduct.weighted,withDensity_apply _ hB]
  rw [←lintegral_indicator hB,←lintegral_indicator hB]
  let F := B.indicator fun y => ENNReal.ofReal (BDDLipschitz.pdf s y)
  have hm : Measurable F := by unfold F; apply Measurable.indicator _ hB; unfold BDDLipschitz.pdf; fun_prop
  rw [tiles origin F hm]
  apply lintegral_congr
  intro x
  by_cases hx : x ∈ B
  · simpa [F,hx,inv] using density_eq hs x
  · simp [F,hx,inv]

/-- The jointly wrapped responses of m independent Gaussians converge to
independent Haar responses. The bound is uniform over all decision events. -/
theorem batch_uniform {s : ℝ} (hs : 0 < s) (m : ℕ) (A : Set (Fin m → UnitAddCircle))
    (hA : MeasurableSet A) :
    |(Measure.pi (fun _ : Fin m => (gaussian s).map ((↑) : ℝ → UnitAddCircle))).real A -
      (Measure.pi (fun _ : Fin m => (volume : Measure UnitAddCircle))).real A| ≤ m*dualTail (s^2) := by
  let U := base 0
  let w := fun x : ℝ => mass (s^2) (-x)
  let δ := dualTail (s^2)
  let c := max 0 (1-δ)
  have band (x : ℝ) : |w x-1| ≤ δ := smoothing (sq_pos_of_pos hs) (-x)
  have wp (x : ℝ) : 0 ≤ w x := by unfold w mass; positivity
  have δp : 0 ≤ δ := le_trans (abs_nonneg _) (band 0)
  have wi : Integrable w U := by
    apply (integrable_const (1+δ)).mono' (((measurable_mass _).comp measurable_neg).aestronglyMeasurable)
    exact Filter.Eventually.of_forall fun x => by
      change |w x| ≤ _
      rw [abs_of_nonneg (wp _)]
      linarith [(abs_le.mp (band x)).2]
  have mass1 : BDDProduct.weighted U w univ = 1 := by
    have h := congrArg (fun p : Measure UnitAddCircle => p univ) (wrapped_law hs 0)
    simpa [Measure.map_apply AddCircle.measurable_mk' MeasurableSet.univ,U,w] using h.symm
  haveI : IsProbabilityMeasure (BDDProduct.weighted U w) := ⟨mass1⟩
  have norm : ∫ x, w x ∂U = 1 := by
    rw [BDDProduct.weighted_apply U w wi wp univ MeasurableSet.univ,setIntegral_univ,←ENNReal.ofReal_one] at mass1
    exact (ENNReal.ofReal_eq_ofReal_iff (integral_nonneg wp) zero_le_one).mp mass1
  have η : MeasurePreserving ((↑) : ℝ → UnitAddCircle) (BDDProduct.weighted U w) ((gaussian s).map _) :=
    ⟨AddCircle.measurable_mk',(wrapped_law hs 0).symm⟩
  have pp := measurePreserving_pi (fun _ : Fin m => (BDDProduct.weighted U w))
    (fun _ : Fin m => (gaussian s).map ((↑) : ℝ → UnitAddCircle)) (fun _ => η)
  have pu := measurePreserving_pi (fun _ : Fin m => U) (fun _ : Fin m => (volume : Measure UnitAddCircle))
    (fun _ => AddCircle.measurePreserving_mk 1 0)
  let E := (fun x : Fin m → ℝ => fun i => (x i : UnitAddCircle)) ⁻¹' A
  have hE : MeasurableSet E := pp.measurable hA
  have h := BDDProduct.batch_gap U (f := fun _ => 1) (g := w) (integrable_const _) wi (fun _ => zero_le_one) wp
    (by simp) norm (c:=c) (le_max_left _ _) (max_le zero_le_one (by linarith))
    (fun x => by rw [mul_one]; exact max_le (wp x) (by linarith [(abs_le.mp (band x)).1])) m E hE
  have one : BDDProduct.weighted U (fun _ => 1) = U := by simp [BDDProduct.weighted]
  rw [one,abs_sub_comm] at h
  have transport (P Q : Measure (Fin m → UnitAddCircle)) (P' Q' : Measure (Fin m → ℝ))
      (p : P' E = P A) (q : Q' E = Q A) : P.real A-Q.real A = P'.real E-Q'.real E := by
    simp only [measureReal_def,p,q]
  rw [transport _ _ _ _ (pp.measure_preimage hA.nullMeasurableSet) (pu.measure_preimage hA.nullMeasurableSet)]
  apply h.trans
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
  linarith only [le_max_right (0:ℝ) (1-δ)]


end
end Frodo.Security.Lattice.BDDWrapped
