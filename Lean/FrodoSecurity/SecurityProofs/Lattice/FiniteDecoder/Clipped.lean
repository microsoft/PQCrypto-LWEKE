import SecurityProofs.Lattice.FiniteDecoder.Finite

/-! A fixed coordinate budget for each DGS sample. A batch that exceeds
the budget immediately replies false, before reducing or multiplying any
of its sample coordinates. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDFiniteGaussian Set
open private integerProb width_pos from SecurityProofs.Lattice.FiniteDecoder.Finite
open scoped ENNReal symmDiff Classical
set_option maxHeartbeats 1200000
noncomputable section

def TooLarge (B : ℕ) (k : IVec n) : Prop := ∃ i, B ≤ (k i).natAbs

def safeRows (B : ℕ) (t : IntTapes q n m) : Bool := decide (∀ i j, ((t.2 i).1 j).natAbs<B)

theorem rejected {B : ℕ} (t : IntTapes q n m) : safeRows B t = false ↔ ∃ i, TooLarge B (t.2 i).1 := by
  simp [safeRows,TooLarge]

theorem rejected_mass (q m B : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0<R)
    (P : PMF ℤ) {e : ℝ} (h : (BDDDGSFiber.law D R hR).toMeasure.real {k | TooLarge B k} ≤ e) :
    (integerLaw q m D hR P).real {t | safeRows B t = false} ≤ m*e := by
  classical
  let ν := (BDDDGSFiber.law D R hR).toMeasure.prod P.toMeasure
  haveI : IsProbabilityMeasure ν := inferInstanceAs (IsProbabilityMeasure ((BDDDGSFiber.law D R hR).toMeasure.prod P.toMeasure))
  let S : Set (IVec n × ℤ) := {k | TooLarge B k.1}
  have risk : ν.real S ≤ e := by
    have se : S = {k | TooLarge B k} ×ˢ univ := by ext w; simp [S]
    have whole : P.toMeasure.real univ = 1 := by simp [Measure.real]
    rw [se,measureReal_prod_prod,whole,mul_one]
    exact h
  let V : Set (Fin m → IVec n × ℤ) := {w | ∃ i,w i∈S}
  have event : {t : IntTapes q n m | safeRows B t = false} = univ ×ˢ V := by
    ext t; simp [V,S,rejected]
  letI : IsProbabilityMeasure (uniformLaw (BDDActualRows.Row q n)) := uniformLaw_isProbability _
  have whole : (uniformLaw (BDDActualRows.Row q n)).real univ = 1 := by simp [Measure.real]
  rw [event,integerLaw,measureReal_prod_prod,whole,one_mul]
  simpa only [Fintype.card_fin] using BDDLocalization.union_coordinates ν (fun _ : Fin m => S) (fun _ => risk)

def wordOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ)
    (A : Set (Input q n m (ZMod q))) : Oracle n K := fun y i =>
  let P := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let law := integerLaw q m D (width_pos hr K i) P
  haveI : IsProbabilityMeasure law := by dsimp only [law]; infer_instance
  law.toPMF.map fun t => if safeRows B t then decide (outputs q (discretization T) D y s t ∈ A) else false

theorem word_error (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r s e : ℝ} (hr : 0<r)
    (hs : 0<s) (A : Set (Input q n m (ZMod q))) (pos : 0<T.bins)
    (tail : ∀ i,(BDDDGSFiber.law D ((multiplier K i:ℝ)*r) (width_pos hr K i)).toMeasure.real {k | TooLarge B k} ≤ e)
    (y : E n) (i : Fin (count K+1)) :
    |(wordOracle q m K B T D hr s A y i).toMeasure.real {true}-
      BDDPublicDecision.acceptance q m D (width_pos hr K i) s y A| ≤ m*(e+rowError T q s) := by
  classical
  let P := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let Q := integerLaw q m D (width_pos hr K i) P
  haveI : IsProbabilityMeasure Q := by dsimp only [Q]; infer_instance
  let a := fun t => decide (outputs q (discretization T) D y s t ∈ A)
  let b := fun t => if safeRows B t then a t else false
  have eq : a ⁻¹' {true} = outputs q (discretization T) D y s ⁻¹' A := by ext t; simp [a]
  have risk := rejected_mass q m B D (width_pos hr K i) P (tail i)
  have ab : |Q.real (b ⁻¹' {true})-Q.real (a ⁻¹' {true})| ≤ m*e := by
    apply (abs_measureReal_sub_le_measureReal_symmDiff (MeasurableSet.of_discrete.nullMeasurableSet)
      MeasurableSet.of_discrete.nullMeasurableSet).trans ((measureReal_mono ?_).trans risk)
    intro t ht
    by_contra! ok
    have hb : b t=a t := by simp [b,show safeRows B t=true by cases h : safeRows B t <;> simp_all]
    rcases mem_symmDiff.mp ht with ht|ht <;> exact ht.2 (by simpa only [Set.mem_preimage,hb] using ht.1)
  change |(Q.toPMF.map b).toMeasure.real {true}-_| ≤ _
  unfold Measure.real at ⊢
  rw [PMF.toMeasure_map_apply _ _ _ Measurable.of_discrete (measurableSet_singleton _),Measure.toPMF_toMeasure]
  have tr := abs_sub_le (Q.real (b ⁻¹' {true})) (Q.real (a ⁻¹' {true}))
    (BDDPublicDecision.acceptance q m D (width_pos hr K i) s y A)
  apply tr.trans
  rw [eq] at ab ⊢
  apply (add_le_add ab (finite_decision q m T.bins T.piSteps T.order T.radius T.coinBits T.extraBits pos D y
    (width_pos hr K i) hs A)).trans
  dsimp only [rowError,discretization];ring_nf;exact le_rfl
theorem word_bias (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r s e : ℝ} (hr : 0<r)
    (hs : 0<s) (A : Set (Input q n m (ZMod q))) (pos : 0<T.bins)
    (tail : ∀ i,(BDDDGSFiber.law D ((multiplier K i:ℝ)*r) (width_pos hr K i)).toMeasure.real {k | TooLarge B k} ≤ e)
    (quality : m*(e+rowError T q s) ≤ tolerance K/4) :
    AtRationalWidths q m K D hr s A (wordOracle q m K B T D hr s A) := by
  classical
  intro y i
  exact (word_error q m K B T D hr hs A pos tail y i).trans quality

end
end Frodo.Security.Lattice.BDDApprox
