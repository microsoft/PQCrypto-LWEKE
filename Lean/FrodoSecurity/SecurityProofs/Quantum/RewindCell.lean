import SecurityProofs.Quantum.RewindAdaptive
import SecurityProofs.Quantum.ExtractCell

/-! The local overlap loss for issuing a challenge. An honest read decompresses,
copies the answer to a fresh register, and recompresses. Its substitute picks
a uniform answer and swaps the corresponding cell label with the empty one. -/
namespace Frodo.Security.QuantumPuncture.Rewind.CellRead
open QuantumExtract Finset
open scoped Classical ComplexConjugate
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {R H : Type} [Fintype R] [Nonempty R] [Fintype H]

def weight (R : Type) [Fintype R] : ℝ := (Real.sqrt (Fintype.card R : ℝ))⁻¹
local notation "a" => weight R

theorem nonneg : 0 ≤ a := by unfold weight; positivity

def occupied (x : Cell R) : Cell R := keep {none} x

def swap (r : R) : Unitary (Option R) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (Equiv.swap none (some r))

private def basis (r : R) : Cell R := EuclideanSpace.single (some r) 1

/-- The branch of T corresponding to response r. A decompressed empty cell
leaves the response register at its initial symbol z. -/
def honest (z r : R) (y : Cell R) : Cell R :=
  decompress R (decompress R y (some r) • basis r +
    if r = z then decompress R y none • empty R else 0)

def substitute (r : R) (x : Cell R) : Cell R := (a : ℂ) • swap r x

private theorem flat_norm : ‖flat R‖ = 1 := by
  rw [← decompress_empty, LinearIsometryEquiv.norm_map]
  simp [empty]

private theorem occ_norm (x : Cell R) : ‖occupied x‖ ≤ ‖x‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  unfold occupied
  linarith [mass_split {none} x, QROM.acceptMass_nonneg {none} x]

private theorem flat_inner (y : Cell R) :
    inner (𝕜:=ℂ) (flat R) y = (a : ℂ) * ∑ r, y (some r) := by
  rw [PiLp.inner_apply, Fintype.sum_option, Finset.mul_sum]
  simp [flat, RCLike.inner_apply, weight, mul_comm]

private theorem flat_bound (y : Cell R) :
    ‖inner (𝕜:=ℂ) (flat R) y‖ ≤ ‖occupied y‖ := by
  have eq : inner (𝕜:=ℂ) (flat R) y = inner (𝕜:=ℂ) (flat R) (occupied y) := by
    rw [flat_inner,flat_inner]
    simp [occupied, keep]
  rw [eq]
  exact (norm_inner_le_norm ..).trans_eq (by rw [flat_norm, one_mul])

private theorem sum_decompressed (y : Cell R) :
    (a : ℂ) * ∑ r, decompress R y (some r) = y none := by
  rw [← flat_inner, ← decompress_empty, LinearIsometryEquiv.inner_map_map]
  simp [empty, EuclideanSpace.inner_single_left]

private theorem decompressed_none (y : Cell R) :
    decompress R y none = inner (𝕜:=ℂ) (flat R) y := by
  rw [← LinearIsometryEquiv.inner_map_map (decompress R) (flat R) y, decompress_flat]
  simp [empty, EuclideanSpace.inner_single_left]

private theorem decompressed_some (y : Cell R) (r : R) :
    decompress R y (some r) =
      y (some r) + (a : ℂ) * (y none - inner (𝕜:=ℂ) (flat R) y) := by
  rw [decompress_apply, axis, inner_sub_left]
  simp [empty, EuclideanSpace.inner_single_left, flat, weight]
  ring

private theorem swapped (r : R) :
    swap r (decompress R (basis r)) =
      (1 - (a : ℂ)^2) • empty R - (a : ℂ) • flat R +
        ((a : ℂ)*(1+a)) • basis r := by
  ext o
  change decompress R (basis r) (Equiv.swap none (some r) o) = _
  cases o with
  | none =>
    rw [Equiv.swap_apply_left, decompressed_some, flat_inner]
    simp [basis, PiLp.single_apply, flat, empty]
    ring
  | some s =>
    by_cases h : s = r
    · subst s
      rw [Equiv.swap_apply_right, decompressed_none, flat_inner]
      simp [basis, PiLp.single_apply, flat, empty, weight]
      ring
    · rw [Equiv.swap_apply_of_ne_of_ne (by simp) (by simpa using h), decompressed_some, flat_inner]
      simp [h, basis, PiLp.single_apply, flat, empty, weight]

private theorem expand_basis (y : Cell R) :
    (∑ r, decompress R y (some r) • basis r) =
      occupied y + (y none - inner (𝕜:=ℂ) (flat R) y) • flat R := by
  ext i
  have apply_sum (f : R → Cell R) : (∑ r, f r) i = ∑ r, f r i := by
    have s := inner_sum (𝕜:=ℂ) univ f (EuclideanSpace.single i 1)
    simpa only [EuclideanSpace.inner_single_left, map_one, one_mul] using s
  rw [apply_sum]
  cases i with
  | none => simp [basis, occupied, keep, flat]
  | some j =>
    rw [sum_eq_single j]
    · rw [decompressed_some]
      simp [basis, occupied, keep, flat, weight]
      ring
    · intro k _ hk
      simp [basis, Ne.symm hk]
    · simp

def cross (z : R) (y : Cell R) : Cell R :=
  (a : ℂ) • ∑ r, swap r (honest z r y)

private theorem overlap_cross (z : R) (x y : Cell R) :
    ∑ r, overlap (substitute r x) (honest z r y) = overlap x (cross z y) := by
  have sym (r : R) : (swap r).symm = swap r := by
    simp [swap, LinearIsometryEquiv.piLpCongrLeft_symm]
  simp only [overlap, cross, inner_smul_right, inner_sum, Finset.mul_sum, Complex.re_sum,
    substitute, inner_smul_left, Complex.conj_ofReal, LinearIsometryEquiv.inner_map_eq_flip, sym]

private theorem cross_sum (z : R) (y : Cell R) :
    cross z y =
      y none • ((1-(a : ℂ)^2) • empty R - (a : ℂ) • flat R) +
      ((a : ℂ)*((a : ℂ)*(1+a))) •
        (occupied y + (y none - inner (𝕜:=ℂ) (flat R) y) • flat R) +
      ((a : ℂ) * inner (𝕜:=ℂ) (flat R) y) • swap z (flat R) := by
  have part (r : R) :
      swap r (honest z r y) =
        (decompress R y (some r) • ((1-(a : ℂ)^2) • empty R - (a : ℂ) • flat R) +
          ((a : ℂ)*(1+a)) • (decompress R y (some r) • basis r)) +
        if r = z then inner (𝕜:=ℂ) (flat R) y • swap r (flat R) else 0 := by
    unfold honest
    rw [map_add, map_smul, map_add, map_smul, swapped, smul_add, smul_comm _ _ (basis r)]
    split <;> simp [decompress_empty,decompressed_none]
  simp only [cross,part,sum_add_distrib, ←sum_smul, ←smul_sum, expand_basis]
  rw [sum_ite_eq', ite_eq_left (mem_univ _), smul_add, smul_add, smul_smul, sum_decompressed,
    smul_smul, smul_smul]

private theorem vacuum_loss (z : R) (y : Cell R) :
    ‖(y - cross z y) none‖ ≤ 2*a^2*‖y‖ := by
  have blank : swap z (flat R) none = (a : ℂ) := by
    change flat R (Equiv.swap none (some z) none) = _
    rw [Equiv.swap_apply_left]
    rfl
  have eq : (y - cross z y) none =
      (a : ℂ)^2 * (y none - inner (𝕜:=ℂ) (flat R) y) := by
    rw [cross_sum]
    simp only [PiLp.sub_apply, PiLp.add_apply, PiLp.smul_apply, smul_eq_mul, blank]
    simp [empty, flat, occupied, keep]
    ring
  rw [eq, norm_mul, norm_pow, Complex.norm_real, Real.norm_eq_abs, sq_abs]
  apply (mul_le_mul_of_nonneg_left (norm_sub_le _ _) (sq_nonneg _)).trans
  apply (mul_le_mul_of_nonneg_left
    (add_le_add (PiLp.norm_apply_le y none) ((flat_bound y).trans (occ_norm y))) (sq_nonneg _)).trans_eq
  ring

private def residual (c : ℝ) (y : Cell R) : Cell R :=
  ((1-c : ℝ) : ℂ) • occupied y +
    (c : ℂ) • (inner (𝕜:=ℂ) (flat R) y • flat R)

private theorem residual_norm (y : Cell R) (c : ℝ) (hc : 0 ≤ c) (hc' : c ≤ 1) :
    ‖residual c y‖ ≤ ‖occupied y‖ := by
  unfold residual
  apply (norm_add_le _ _).trans
  rw [norm_smul, norm_smul, norm_smul, flat_norm, mul_one, Complex.norm_real, Real.norm_eq_abs,
    abs_of_nonneg (sub_nonneg.mpr hc'), Complex.norm_real, Real.norm_eq_abs, abs_of_nonneg hc]
  linarith only [mul_le_mul_of_nonneg_left (flat_bound y) hc]

private theorem occupied_loss (z : R) (y : Cell R) (small : a ≤ 1/2) :
    ‖occupied (y - cross z y)‖ ≤ a*‖y‖ + (1+a)*‖occupied y‖ := by
  let c := a^2*(1+a)
  have ha : 0 ≤ a := nonneg
  have hc : 0 ≤ c := by unfold c; positivity
  have ca : c ≤ a := by
    unfold c
    nlinarith only [mul_nonneg (sq_nonneg a) (sub_nonneg.mpr small),
      mul_nonneg ha (sub_nonneg.mpr small),ha]
  have eq : occupied (y - cross z y) =
      (residual c y + (↑(a-c) * y none : ℂ) • flat R) -
        ((a : ℂ) * inner (𝕜:=ℂ) (flat R) y) • occupied (swap z (flat R)) := by
    rw [cross_sum]
    ext i
    cases i with
    | none => simp [residual, occupied, keep, flat]
    | some r =>
      simp [residual, occupied, keep, empty, c]
      ring
  have w : ‖occupied (swap z (flat R))‖ ≤ 1 :=
    (occ_norm _).trans_eq (by rw [LinearIsometryEquiv.norm_map, flat_norm])
  rw [eq]
  apply (norm_sub_le _ _).trans
  apply (add_le_add (norm_add_le _ _) le_rfl).trans
  rw [norm_smul, norm_mul, flat_norm, mul_one, norm_smul, norm_mul, Complex.norm_real,
    Real.norm_eq_abs, abs_of_nonneg (sub_nonneg.mpr ca), Complex.norm_real, Real.norm_eq_abs,
    abs_of_nonneg ha]
  have first := mul_le_mul (show a-c ≤ a by linarith) (PiLp.norm_apply_le y none)
    (norm_nonneg _) ha
  have last := mul_le_mul (mul_le_mul_of_nonneg_left (flat_bound y) ha) w
    (norm_nonneg _) (by positivity)
  linarith only [residual_norm y c hc (by linarith), first, last]

private theorem split_overlap (x y : Cell R) :
    overlap x y ≤ ‖x‖*‖y none‖ + ‖occupied x‖*‖occupied y‖ := by
  have split : inner (𝕜:=ℂ) x y = inner (𝕜:=ℂ) (x none) (y none) +
      inner (𝕜:=ℂ) (occupied x) (occupied y) := by
    rw [PiLp.inner_apply, PiLp.inner_apply, Fintype.sum_option, Fintype.sum_option]
    simp [occupied, keep]
  unfold overlap
  rw [split]
  apply (le_trans (le_abs_self _) (Complex.abs_re_le_norm _)).trans
  apply (norm_add_le _ _).trans
  exact add_le_add ((norm_inner_le_norm ..).trans
    (mul_le_mul_of_nonneg_right (PiLp.norm_apply_le x none) (norm_nonneg _))) (norm_inner_le_norm ..)

/-- Real overlap loss, with both inputs arbitrary and possibly unnormalized. -/
theorem cell (z : R) (x y : Cell R) (small : a ≤ 1/2) :
    overlap x y - ∑ r, overlap (substitute r x) (honest z r y) ≤
      2*a^2*‖x‖*‖y‖ + a*‖occupied x‖*‖y‖ + (1+a)*‖occupied x‖*‖occupied y‖ := by
  rw [overlap_cross, overlap, overlap, ← Complex.sub_re, ← inner_sub_right]
  apply (split_overlap x _).trans
  apply (add_le_add (mul_le_mul_of_nonneg_left (vacuum_loss z y) (norm_nonneg _))
    (mul_le_mul_of_nonneg_left (occupied_loss z y small) (norm_nonneg _))).trans_eq
  ring

theorem substitute_norm (x : Cell R) : ∑ r, ‖substitute r x‖^2 = ‖x‖^2 := by
  have count : (Fintype.card R : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  simp only [substitute, norm_smul, LinearIsometryEquiv.norm_map, mul_pow, Complex.norm_real,
    Real.norm_eq_abs, sq_abs, weight, inv_pow, Real.sq_sqrt (Nat.cast_nonneg _),
    sum_const, card_univ, nsmul_eq_mul, ← mul_assoc, mul_inv_cancel₀ count, one_mul]

theorem honest_norm (z : R) (y : Cell R) : ∑ r, ‖honest z r y‖^2 = ‖y‖^2 := by
  let v := decompress R y
  have piece (r : R) : ‖honest z r y‖^2 =
      ‖v (some r)‖^2 + if r = z then ‖v none‖^2 else 0 := by
    rw [honest, LinearIsometryEquiv.norm_map]
    change ‖v (some r) • basis r + (if r = z then v none • empty R else 0)‖^2 = _
    split
    · have orth : inner (𝕜:=ℂ) (v (some r) • basis r) (v none • empty R) = 0 := by
        rw [inner_smul_left,inner_smul_right]
        simp [basis, empty, EuclideanSpace.inner_single_left]
      rw [sq, norm_add_sq_eq_norm_sq_add_norm_sq_of_inner_eq_zero _ _ orth]
      simp [basis, empty, norm_smul, sq]
    · simp [basis, norm_smul]
  simp only [piece, sum_add_distrib, sum_ite_eq', mem_univ, ite_true]
  have total : ‖v‖^2 = ‖y‖^2 := by simp [v]
  rw [← total, PiLp.norm_sq_eq_of_L2 (fun _ : Option R => ℂ), Fintype.sum_option, add_comm]

/-- The spectator index can include an arbitrary workspace basis, the rest
of the database, and an orthogonal record of the classical history. -/
def readStep (z : R) (x y : H → Cell R) (h : ℝ) (small : a ≤ 1/2)
    (totalX : ∑ i, ‖x i‖^2 ≤ 1) (totalY : ∑ i, ‖y i‖^2 ≤ 1)
    (occupiedX : ∑ i, ‖occupied (x i)‖^2 ≤ h)
    (occupiedY : ∑ i, ‖occupied (y i)‖^2 ≤ h) :
    ReadStep H a h ((∑ i, overlap (x i) (y i)) -
      ∑ i, ∑ r, overlap (substitute r (x i)) (honest z r (y i))) where
  X i := ‖x i‖
  Y i := ‖y i‖
  x i := ‖occupied (x i)‖
  y i := ‖occupied (y i)‖
  totalX := totalX
  totalY := totalY
  occupiedX := occupiedX
  occupiedY := occupiedY
  cell := by
    rw [← sum_sub_distrib]
    exact sum_le_sum fun i _ => cell z (x i) (y i) small

end
end Frodo.Security.QuantumPuncture.Rewind.CellRead
