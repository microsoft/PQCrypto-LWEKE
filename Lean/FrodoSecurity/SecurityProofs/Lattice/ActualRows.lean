import SecurityProofs.Lattice.RowLaw
import SecurityProofs.Lattice.RowFactor
import SecurityProofs.Lattice.DGSFiber
import SecurityProofs.Lattice.ResidualBand
import SecurityProofs.Lattice.NormalizedBatch

/-! The PRS row experiment, before rounding. A discrete Gaussian sampled on
the full DGS basis supplies both its modular row and the scalar projection
of the same point. Adding independent scalar noise yields a likelihood
against a uniform row and an independent Gaussian of the effective width. -/
namespace Frodo.Security.Lattice.BDDActualRows
open MeasureTheory BDDBasisMetric BDDMetricCoset BDDKernel BDDCovariance
open scoped ENNReal InnerProductSpace
noncomputable section

abbrev Row (q n : ℕ) := Fin n → ZMod q

def actual (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) (v : E n) : Measure (Row q n × ℝ) :=
  BDDRowLaw.observe (BDDDGSFiber.law D R hR) (BDDDGSFiber.row q)
    (fun k => ⟪D (ints k),v⟫_ℝ) s

instance (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) (v : E n) : IsProbabilityMeasure (actual q D hR s v) := by
  unfold actual
  infer_instance

def shift {q : ℕ} (D : E n ≃L[ℝ] E n) (R s : ℝ) (v : E n) (y : Row q n × ℝ) : E n :=
  BDDDGSFiber.rowShift D y.1 - center R s y.2 v

private theorem shift_measurable {q : ℕ} [NeZero q] (D : E n ≃L[ℝ] E n) (R s : ℝ) (v : E n) :
    Measurable (shift (q:=q) D R s v) := by
  apply ((Measurable.of_discrete (f:=BDDDGSFiber.rowShift D)).comp measurable_fst).sub
  unfold center
  fun_prop

def scale (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (R s : ℝ) (v : E n) : ℝ≥0∞ :=
  (Fintype.card (Row q n) : ℝ≥0∞) *
    (ENNReal.ofReal (Real.sqrt (variance R s v)/s) * (BDDDGSFiber.normalizer D R)⁻¹)

private theorem scale_bounds (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R s : ℝ}
    (hR : 0 < R) (hs : 0 < s) (v : E n) : 0 < scale q D R s v ∧ scale q D R s v ≠ ∞ := by
  have hσ : 0 < Real.sqrt (variance R s v) := Real.sqrt_pos.mpr (by unfold variance; positivity)
  have card : (0 : ℝ≥0∞) < Fintype.card (Row q n) := by exact_mod_cast Fintype.card_pos
  unfold scale
  exact ⟨ENNReal.mul_pos_iff.mpr ⟨card, ENNReal.mul_pos_iff.mpr ⟨ENNReal.ofReal_pos.mpr (div_pos hσ hs),
      ENNReal.inv_pos.mpr (BDDDGSFiber.normalizer_ne_top D R hR)⟩⟩,
    ENNReal.mul_ne_top (by simp) (ENNReal.mul_ne_top ENNReal.ofReal_ne_top
      (ENNReal.inv_ne_top.mpr (BDDDGSFiber.normalizer_pos D R).ne'))⟩

/-- The exact density of an actual row. This identity holds at every
positive pair of widths, independently of the smoothing promise. -/
theorem likelihood (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R s : ℝ}
    (hR : 0 < R) (hs : 0 < s) (v : E n) :
    actual q D hR s v = (BDDRowLaw.ideal (A:=Row q n) (Real.sqrt (variance R s v))).withDensity
      (fun y => scale q D R s v * cosetMass q R s D v (shift D R s v y)) := by
  classical
  let σ := Real.sqrt (variance R s v)
  have hσ : 0 < σ := Real.sqrt_pos.mpr (by unfold variance; positivity)
  apply BDDRowLaw.exact_law _ _ _ (BDDDGSFiber.fiberEquiv q n) BDDDGSFiber.row_fiber hs hσ
  · exact measurable_const.mul ((BDDResidualBand.measurable_mass _ _ _ D v).comp (shift_measurable D R s v))
  · intro a y
    let w := fun z => D (ints (BDDDGSFiber.fiberEquiv q n (a,z)))
    simp only [BDDDGSFiber.law_apply,BDDDGSFiber.weight]
    rw [BDDRowFactor.row_factor hR hs y v w (BDDDGSFiber.normalizer D R)]
    change _ = (PMF.uniformOfFintype (Row q n)) a * _ * _
    simp only [w,sub_eq_add_neg,BDDDGSFiber.fiber_cosetMass,shift,scale,PMF.uniformOfFintype_apply]
    let k : ℝ≥0∞ := Fintype.card (Row q n)
    have hk : k⁻¹ * k = 1 := ENNReal.inv_mul_cancel (by dsimp [k]; exact_mod_cast Fintype.card_ne_zero)
      (by simp [k])
    symm
    calc
      _ = (k⁻¹*k) * (ENNReal.ofReal (BDDLipschitz.pdf σ y) *
        (ENNReal.ofReal (σ/s)*(BDDDGSFiber.normalizer D R)⁻¹) *
        cosetMass q R s D v (BDDDGSFiber.rowShift D a + -center R s y v)) := by
          dsimp only [k,σ]
          ac_rfl
      _ = _ := by rw [hk,one_mul]

/-- The batch observable may use all rows jointly. The only lattice
assumption is the defining dual Gaussian mass bound at η. -/
theorem batch (q : ℕ) [NeZero q] {C α r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*(q:ℝ)*η ≤ r)
    (he : 0 ≤ ε) (he1 : ε < 1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) η ε) (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r)
    (m : ℕ) (event : Set (Fin m → Row q n × ℝ)) (hm : MeasurableSet event) :
    let s := α/C
    let v := (q:ℝ)⁻¹ • x
    let Q := BDDRowLaw.ideal (A:=Row q n) (Real.sqrt (variance R s v))
    |(Measure.pi (fun _ : Fin m => actual q D (hr.trans_le hR) s v)).real event -
      (Measure.pi (fun _ : Fin m => Q)).real event| ≤ m*(2*ε/(1+ε)) := by
  intro s v Q
  have hs : 0 < s := div_pos ha (zero_lt_one.trans hc)
  have hq : 0 < (q:ℝ) := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  have hR' := hr.trans_le hR
  let M := fun y : Row q n × ℝ => cosetMass q R s D v (shift D R s v y)
  let b := scale q D R s v
  obtain ⟨K,hK,finite,integ,band⟩ := BDDResidualBand.band Q hc ha hq hr hR hη width he1 D smooth x near
    (shift (q:=q) D R s v) (shift_measurable D R s v)
  have bounds := scale_bounds q D hR' hs v
  apply BDDNormalizedBatch.batch _ Q (fun y => (M y).toReal) integ (c:=b.toReal)
    (ENNReal.toReal_pos bounds.1.ne' bounds.2) hK he he1 band _ m event hm
  rw [likelihood q D hR' hs v]
  unfold BDDProduct.weighted
  congr 1
  funext y
  rw [ENNReal.ofReal_mul ENNReal.toReal_nonneg,ENNReal.ofReal_toReal bounds.2,
    ENNReal.ofReal_toReal (finite y)]

end
end Frodo.Security.Lattice.BDDActualRows
