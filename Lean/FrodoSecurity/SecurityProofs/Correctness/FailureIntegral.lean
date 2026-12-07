import SecurityProofs.Correctness.FailureLaw
import SecurityProofs.Correctness.SamplerLaw

/-! Integer atom laws used by the Table 4 decryption-failure certificate.
The central interval is sufficient for correct decoding even though modular
wraparound outside it can give additional correct outcomes. -/
namespace Frodo.Security.FailureIntegral
open FailureLaw Spreadness SamplerLaw MeasureTheory
open scoped ENNReal BigOperators
noncomputable section

def mass (p : PMF ℤ) (k : ℤ) : ℝ := (p k).toReal
def noise (l : Level) : PMF ℤ := (tableLaw l).map (signed l)
def total (l : Level) := addLaw (noise l) (sumProducts (noise l) (2 * dimension l))

def radius : Level → ℕ | .l640 | .l976 => 4096 | .l1344 => 2048
def offset (r : ℕ) : ℕ ↪ ℤ := ⟨fun i => (i : ℤ) - r, by intro a b h; change (a : ℤ)-r = b-r at h; omega⟩
@[simp] theorem offset_apply (r i : ℕ) : offset r i = (i : ℤ) - r := rfl
def window (r : ℕ) := (Finset.range (2*r)).map (offset r)
def goodSet (l : Level) := window (radius l)

private local instance ringEltCommRing (l : Level) : CommRing (RingElt l) :=
  Fin.instCommRing (2 ^ width l)

theorem mem_window (r : ℕ) (z : ℤ) : z ∈ window r ↔ -(r : ℤ) ≤ z ∧ z < r := by
  simp only [window, Finset.mem_map, Finset.mem_range, offset_apply]
  constructor
  · rintro ⟨i,hi,rfl⟩
    omega
  · intro h
    refine ⟨(z+r).toNat, ?_, ?_⟩ <;> omega

theorem sum_range_eq_good (l : Level) (f : ℤ → ℝ) :
    (∑ i ∈ Finset.range (2*radius l), f ((i:ℤ)-radius l)) = ∑ z ∈ goodSet l, f z := by
  simp [goodSet, window]

theorem noise_atom (l : Level) (k : ℤ) :
    mass (noise l) k = ∑ i : Fin (weights l).length,
      if signed l i = k then ((weights l).get i : ℝ) / 65536 else 0 := by
  classical
  unfold mass noise
  rw [PMF.map_apply, tsum_fintype, ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro i _
    by_cases h : signed l i = k
    · simp [h, tableLaw, ENNReal.toReal_div]
    · simp [h, Ne.symm h]
  · intro i _
    split_ifs <;> simp [PMF.apply_ne_top]

theorem product_atom (l : Level) (k : ℤ) :
    mass (prodLaw (noise l)) k = ∑ i : Fin (weights l).length, ∑ j : Fin (weights l).length,
      if signed l i * signed l j = k then ((weights l).get i : ℝ) * (weights l).get j / 65536^2 else 0 := by
  classical
  unfold mass prodLaw mix noise
  simp only [PMF.bind_map, PMF.map_comp, Function.comp_def, PMF.bind_apply, PMF.map_apply, tsum_fintype]
  rw [ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro i _
    rw [Finset.mul_sum, ENNReal.toReal_sum]
    · apply Finset.sum_congr rfl
      intro j _
      by_cases h : signed l i * signed l j = k
      · simp [h, tableLaw, ENNReal.toReal_mul, ENNReal.toReal_div]
        ring
      · simp [h, Ne.symm h]
    · intro j _
      apply ENNReal.mul_ne_top (PMF.apply_ne_top _ _)
      split_ifs <;> simp [PMF.apply_ne_top]
  · intro i _
    apply ENNReal.mul_ne_top (PMF.apply_ne_top _ _)
    apply ENNReal.sum_ne_top.mpr
    intro j _
    split_ifs <;> simp [PMF.apply_ne_top]

/-- The exact integer convolution before any finite-window truncation. -/
theorem add_atom (p q : PMF ℤ) (k : ℤ) :
    addLaw p q k = ∑' i, p i * q (k-i) := by
  rw [addLaw, mix, PMF.bind_apply]
  apply tsum_congr
  intro i
  congr 1
  rw [PMF.map_apply, tsum_eq_single (k-i)]
  · simp
  · intro j hj
    exact if_neg (fun e => hj (by omega))

theorem mass_add_lower (p q : PMF ℤ) (s : Finset ℤ) (k : ℤ) :
    (∑ i ∈ s, mass p i * mass q (k-i)) ≤ mass (addLaw p q) k := by
  unfold mass
  simp_rw [← ENNReal.toReal_mul]
  rw [← ENNReal.toReal_sum (fun i _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _))]
  apply ENNReal.toReal_mono (PMF.apply_ne_top _ _)
  rw [add_atom]
  exact ENNReal.sum_le_tsum _

theorem sum_range_mass (p : PMF ℤ) (r : ℕ) :
    (∑ i ∈ Finset.range (2*r), mass p ((i:ℤ)-r)) ≤ 1 := by
  have h : ∑ i ∈ window r, p i ≤ 1 := by
    rw [← p.tsum_coe]
    exact ENNReal.sum_le_tsum _
  have hr := ENNReal.toReal_mono (by simp) h
  rw [ENNReal.toReal_sum (fun i _ => p.apply_ne_top i)] at hr
  simpa [window, mass] using hr

theorem mass_add_range (p q : PMF ℤ) (r j : ℕ) :
    (∑ i ∈ Finset.range (2*r), mass p ((i:ℤ)-r) * mass q ((j:ℤ)-i)) ≤
      mass (addLaw p q) ((j:ℤ)-r) := by
  simpa [window] using mass_add_lower p q (window r) ((j:ℤ)-r)

private theorem map_mix_hom {R S : Type} [CommRing R] [CommRing S] (f : R →+* S)
    (op : R → R → R) (op' : S → S → S) (pres : ∀ x y, f (op x y) = op' (f x) (f y)) (p q : PMF R) :
    (mix op p q).map f = mix op' (p.map f) (q.map f) := by
  simp [mix, PMF.map_bind, PMF.map_comp, PMF.bind_map, Function.comp_def, pres]

theorem map_add {R S : Type} [CommRing R] [CommRing S] (f : R →+* S) (p q : PMF R) :
    (addLaw p q).map f = addLaw (p.map f) (q.map f) := map_mix_hom f _ _ f.map_add p q

theorem map_products {R S : Type} [CommRing R] [CommRing S] (f : R →+* S) (p : PMF R) (n : ℕ) :
    (sumProducts p n).map f = sumProducts (p.map f) n := by
  induction n with
  | zero => simp [sumProducts, PMF.pure_map]
  | succ n ih =>
    simp only [sumProducts, map_add, ih]
    rw [show (prodLaw p).map f = prodLaw (p.map f) from map_mix_hom f _ _ f.map_mul p p]

theorem noise_cast (l : Level) : (noise l).map (Int.castRingHom (RingElt l)) = errorLaw l := by
  simp only [noise, errorLaw, PMF.map_comp]
  apply congrArg (tableLaw l).map
  funext i
  revert i
  cases l <;> decide

theorem total_cast (l : Level) :
    (total l).map (Int.castRingHom (RingElt l)) = single (errorLaw l) (dimension l) := by
  rw [total, map_add, map_products, noise_cast, symmetric_single _ (table_symmetry l)]

private theorem outer_ne_top {α : Type} (p : PMF α) (s : Set α) : p.toOuterMeasure s ≠ ⊤ := by
  have h : p.toOuterMeasure Set.univ = 1 := by simp [PMF.toOuterMeasure_apply]
  have hu : p.toOuterMeasure Set.univ < ⊤ := by rw [h]; simp
  exact ((p.toOuterMeasure.mono (Set.subset_univ s)).trans_lt hu).ne

private theorem complement_mass (p : PMF ℤ) (s : Finset ℤ) :
    (p.toOuterMeasure (s : Set ℤ)ᶜ).toReal = 1 - ∑ i ∈ s, mass p i := by
  have h := measure_add_measure_compl (μ := p.toMeasure) (s.finite_toSet.measurableSet)
  rw [measure_univ, p.toMeasure_apply_eq_toOuterMeasure_apply s.finite_toSet.measurableSet,
    p.toMeasure_apply_eq_toOuterMeasure_apply s.finite_toSet.measurableSet.compl] at h
  have hh := congrArg ENNReal.toReal h
  rw [ENNReal.toReal_add (outer_ne_top _ _) (outer_ne_top _ _), PMF.toOuterMeasure_apply_finset,
    ENNReal.toReal_sum (fun i _ => p.apply_ne_top i), ENNReal.toReal_one] at hh
  unfold mass
  linarith

/-- Reducing any integer in the central half-open interval modulo q avoids
the bad residues. It includes the good negative tie and excludes the bad
positive tie. -/
theorem central_safe (l : Level) (z : ℤ) (hz : z ∈ goodSet l) :
    (Int.castRingHom (RingElt l)) z ∉ badResidues l := by
  obtain ⟨i,hi,rfl⟩ := Finset.mem_map.mp hz
  have hir : i < 2 * radius l := Finset.mem_range.mp hi
  let r := radius l
  let n := 2 ^ width l
  have hr : 2*r < n := by cases l <;> decide
  have hiv : ((i : Fin n).val : ℤ) = i := by simp [Fin.val_natCast, Nat.mod_eq_of_lt (show i<n by omega)]
  have hrv : ((r : Fin n).val : ℤ) = r := by simp [Fin.val_natCast, Nat.mod_eq_of_lt (show r<n by omega)]
  have sub := Fin.intCast_val_sub_eq_sub_add_ite (i : Fin n) (r : Fin n)
  rw [hiv, hrv] at sub
  have safe : ((i : Fin n) - r).val < r ∨ n-r ≤ ((i : Fin n) - r).val := by
    split at sub <;> omega
  intro bad
  change ((Int.castRingHom (Fin n)) ((i:ℤ)-r)) ∈ badResidues l at bad
  have cast : (Int.castRingHom (Fin n)) ((i:ℤ)-r) = (i : Fin n) - r := by simp
  rw [cast] at bad
  have widths : (Decoding.stride (width l) (messageBits l) : ℝ) / 2 = (r : ℝ) := by
    cases l <;> norm_num [r, radius, Decoding.stride, width, messageBits]
  change (Decoding.stride (width l) (messageBits l) : ℝ)/2 ≤ _ ∧ _ < _ at bad
  rw [widths] at bad
  have qeq : (2:ℝ)^width l = (n:ℝ) := by simp [n]
  rw [qeq] at bad
  rcases safe with lo | hi
  · exact (not_le_of_gt (by exact_mod_cast lo)) bad.1
  · have hi' : (n:ℝ) - r ≤ ((i : Fin n) - r).val := by
      rw [← Nat.cast_sub (show r ≤ n by omega)]
      exact_mod_cast hi
    exact (not_lt_of_ge hi') bad.2

abbrev honestFailure (l : Level) (msg : Fin 8 → Fin 8 → ℤ) :=
  (law (errorLaw l) (dimension l)).toOuterMeasure {a | ∃ i j,
    Decoding.dc (width l) (messageBits l)
      (Decoding.ec (width l) (messageBits l) (msg i j) + ((a i j).val:ℤ)) ≠
      (msg i j : ZMod (2^messageBits l))}

/-- A lower bound on the central integer success mass yields a matrix failure
upper bound in the independently sampled Frodo algebraic experiment. -/
theorem honest_bound (l : Level) (msg : Fin 8 → Fin 8 → ℤ) (b : ℝ)
    (h : b ≤ ∑ z ∈ goodSet l, mass (total l) z) :
    (honestFailure l msg).toReal ≤ 64 * (1-b) := by
  let f := Int.castRingHom (RingElt l)
  have hb := FailureLaw.profile_honest_failure l msg
  rw [← symmetric_single _ (table_symmetry l), ← total_cast, PMF.toOuterMeasure_map_apply] at hb
  have hreal := ENNReal.toReal_mono (ENNReal.mul_ne_top (by norm_num) (outer_ne_top _ _)) hb
  have sub : f ⁻¹' badResidues l ⊆ (goodSet l : Set ℤ)ᶜ :=
    fun z hz hg => central_safe l z hg hz
  have hh := ENNReal.toReal_mono (outer_ne_top _ _) ((total l).toOuterMeasure.mono sub)
  rw [complement_mass] at hh
  change (honestFailure l msg).toReal ≤ (64 * (total l).toOuterMeasure (f ⁻¹' badResidues l)).toReal at hreal
  rw [ENNReal.toReal_mul] at hreal
  rw [show (64 : ℝ≥0∞).toReal = 64 by norm_num] at hreal
  exact hreal.trans (mul_le_mul_of_nonneg_left (hh.trans (sub_le_sub_left h 1)) (by norm_num))

end
end Frodo.Security.FailureIntegral
