import ToMathlib.General
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.NormNum
import Mathlib.Algebra.Group.Fin.Basic

/-! Definition 5 and Remark 2 use ciphertext point probabilities. Here are two
experiments with different coin spaces: fresh independent coefficient draws and
uniform short seeds expanded by a fixed deterministic function. -/
namespace Frodo.Security.Spreadness
open scoped ENNReal BigOperators
noncomputable section

/-- A function preserves at least the probability mass of each one of its inputs at its image. -/
theorem atom_le_image {A B : Type*} [Fintype A] (μ : PMF A) (f : A → B) (r : A) :
    μ r ≤ μ.map f (f r) := by
  classical
  rw [PMF.map_apply, tsum_fintype]
  simpa using Finset.single_le_sum
    (f := fun a : A => if f r = f a then μ a else 0)
    (fun a _ => zero_le) (Finset.mem_univ r)

/-- If encryption uses only k uniform seed bits and the expander and key are fixed,
some ciphertext has mass ≥ 2⁻ᵏ, even when the output consists of thousands of bytes. -/
theorem fixed_seed_atom {C : Type*} (k : ℕ) (encrypt : Fin (2^k) → C) :
    ∃ c, ((2 : ℝ≥0∞)^k)⁻¹ ≤ (PMF.uniformOfFintype (Fin (2^k))).map encrypt c := by
  let r : Fin (2^k) := 0
  exact ⟨encrypt r, by simpa using atom_le_image (PMF.uniformOfFintype (Fin (2^k))) encrypt r⟩

theorem no_gamma_above_seed {C : Type*} (k γ : ℕ) (h : k < γ) (encrypt : Fin (2^k) → C) :
    ¬ ∀ c, (PMF.uniformOfFintype (Fin (2^k))).map encrypt c ≤ ((2 : ℝ≥0∞)^γ)⁻¹ := by
  obtain ⟨c, hc⟩ := fixed_seed_atom k encrypt
  intro spread
  have lt : (2 : ℝ≥0∞)^k < (2 : ℝ≥0∞)^γ := by
    exact_mod_cast Nat.pow_lt_pow_right (by decide : 1 < 2) h
  exact (not_le_of_gt (ENNReal.inv_lt_inv.mpr lt)) (hc.trans (spread c))

/-- Product distribution for the entries of an independent-noise block. -/
def noiseBlock {A I : Type*} [Fintype I] [Fintype A] (p : PMF A) : PMF (I → A) := by
  classical
  exact PMF.ofFintype (fun v => ∏ i, p (v i)) (by
    classical
    have law : ∑ x, p x = 1 := by simpa only [tsum_fintype] using p.tsum_coe
    simpa [law] using (Finset.prod_univ_sum (ι := I) (κ := fun _ => A)
      (fun _ => Finset.univ) (fun _ a => p a)).symm)

/-- HHM22's first-block argument. The offset may have *any* distribution. The
noise in the other summand is sampled independently entry by entry. -/
theorem first_block_atom {R I S : Type*} [Fintype I] [Fintype R] [AddGroup R] [Fintype S]
    (p : PMF R) (s : PMF S) (offset : S → I → R) (β : ℝ≥0∞) (cap : ∀ x, p x ≤ β)
    (b : I → R) :
    (s.bind fun t => (noiseBlock p).map (fun e i => offset t i + e i)) b ≤
      β ^ Fintype.card I := by
  classical
  have translated (t : S) :
      ((noiseBlock p).map (fun e i => offset t i + e i)) b =
        ∏ i, p (-offset t i + b i) := by
    rw [PMF.map_apply, tsum_fintype]
    let v : I → R := fun i => -offset t i + b i
    rw [Finset.sum_eq_single v]
    · simp [noiseBlock, v]
    · intro x _ hx
      rw [if_neg]
      intro he
      apply hx
      funext i
      simpa [v] using (congrArg (fun z : I → R => -offset t i + z i) he).symm
    · simp
  have pointwise (t : S) :
      ((noiseBlock p).map (fun e i => offset t i + e i)) b ≤ β ^ Fintype.card I := by
    rw [translated]
    simpa using Finset.prod_le_prod' (s := Finset.univ) (f := fun i => p (-offset t i + b i))
      (g := fun _ => β) (fun i _ => cap _)
  rw [PMF.bind_apply, tsum_fintype]
  calc
    _ ≤ ∑ t, s t * β ^ Fintype.card I :=
      Finset.sum_le_sum fun t _ => mul_le_mul_of_nonneg_left (pointwise t) zero_le
    _ = _ := by
      rw [← Finset.sum_mul]
      have law : ∑ t, s t = 1 := by simpa only [tsum_fintype] using s.tsum_coe
      rw [law, one_mul]

/-- The probability of a full ciphertext is at most that of its first block,
with no assumption about how the remaining blocks are correlated with it. -/
theorem full_cipher_bound {B C : Type*} [Fintype C] (law : PMF C) (first : C → B)
    (β : ℝ≥0∞) (bound : ∀ b, law.map first b ≤ β) (c : C) : law c ≤ β :=
  (atom_le_image law first c).trans (bound _)

/-- Table 3 gives the integer weights for 0, +1, +2, … . Each negative outcome
has the same weight as its positive counterpart. -/
inductive Level | l640 | l976 | l1344

def halfWeights : Level → List ℕ
  | .l640 => [9288,8720,7216,5264,3384,1918,958,422,164,56,17,4,1]
  | .l976 => [11278,10277,7774,4882,2545,1101,396,118,29,6,1]
  | .l1344 => [18286,14320,6876,2023,364,40,2]

def weights (l : Level) := (halfWeights l).tail.reverse ++ halfWeights l
def width : Level → ℕ | .l640 => 15 | _ => 16
def dimension : Level → ℕ | .l640 => 640 | .l976 => 976 | .l1344 => 1344
def cellBits : Level → ℕ | .l1344 => 1 | _ => 2
def gamma : Level → ℕ | .l640 => 10240 | .l976 => 15616 | .l1344 => 10752
def standardSeed : Level → ℕ | .l640 => 256 | .l976 => 384 | .l1344 => 512

theorem table_normalized (l : Level) :
    ∑ i : Fin (weights l).length, (weights l).get i = 65536 := by cases l <;> decide

theorem table_peak (l : Level) (i : Fin (weights l).length) :
    (weights l).get i * 2 ^ cellBits l ≤ 65536 := by
  revert i; cases l <;> decide

/-- Normalize Table 3 on its complete ordered support from −t to t. -/
def tableLaw (l : Level) : PMF (Fin (weights l).length) :=
  PMF.ofFintype (fun i => ((weights l).get i : ℝ≥0∞) / 65536) (by
    simp_rw [div_eq_mul_inv]
    rw [← Finset.sum_mul, ← Nat.cast_sum, table_normalized]
    exact ENNReal.mul_inv_cancel (by norm_num) (by norm_num))

private theorem table_cap (l : Level) (i : Fin (weights l).length) :
    tableLaw l i ≤ ((2 : ℝ≥0∞)^cellBits l)⁻¹ := by
  have h : ((weights l).get i : ℝ≥0∞) * (2 : ℝ≥0∞)^cellBits l ≤ 65536 := by
    exact_mod_cast table_peak l i
  change ((weights l).get i : ℝ≥0∞) / 65536 ≤ _
  rw [ENNReal.div_le_iff (by norm_num) (by norm_num)]
  rw [← ENNReal.le_div_iff_mul_le (Or.inl (by cases l <;> norm_num [cellBits])) (Or.inl (by cases l <;> norm_num [cellBits]))] at h
  simpa [div_eq_mul_inv, mul_comm] using h

abbrev RingElt (l : Level) := Fin (2^width l)
instance (l : Level) : NeZero (2^width l) := ⟨by cases l <;> decide⟩
def residue (l : Level) (i : Fin (weights l).length) : RingElt l :=
  i.castLE (by cases l <;> decide : (weights l).length ≤ 2^width l) -
    Fin.ofNat (2^width l) ((halfWeights l).length - 1)

theorem residue_injective (l : Level) : Function.Injective (residue l) := by
  intro i j h
  unfold residue at h
  have eqn := congrArg (fun x : RingElt l => x + Fin.ofNat (2^width l) ((halfWeights l).length - 1)) h
  simp only [sub_add_cancel] at eqn
  exact Fin.ext (congrArg (fun x : RingElt l => x.val) eqn)

def errorLaw (l : Level) : PMF (RingElt l) := (tableLaw l).map (residue l)

theorem errorLaw_cap (l : Level) (r : RingElt l) :
    errorLaw l r ≤ ((2 : ℝ≥0∞)^cellBits l)⁻¹ := by
  classical
  rw [errorLaw, PMF.map_apply, tsum_fintype]
  by_cases h : ∃ i, r = residue l i
  · obtain ⟨i, rfl⟩ := h
    simpa [Function.Injective.eq_iff (residue_injective l)] using table_cap l i
  · simp [not_exists.mp h]

/-- The three numerical spreadness exponents in Remark 2 for the independent
Table 3 coefficient experiment. The first component is S′ A + E′, with fresh E′. -/
theorem ideal_frodo_first_block (l : Level) {S : Type*} [Fintype S]
    (prior : PMF S) (offset : S → Fin 8 × Fin (dimension l) → RingElt l)
    (b : Fin 8 × Fin (dimension l) → RingElt l) :
    (prior.bind fun t => (noiseBlock (errorLaw l)).map (fun e i => offset t i + e i)) b
      ≤ ((2 : ℝ≥0∞)^gamma l)⁻¹ := by
  have h := first_block_atom (errorLaw l) prior offset _ (errorLaw_cap l) b
  have ex : cellBits l * (8 * dimension l) = gamma l := by cases l <;> decide
  simpa only [Fintype.card_prod, Fintype.card_fin, ← ENNReal.inv_pow, ← pow_mul, ex] using h

/-- Complete ideal ciphertext law. The continuation may use all preceding state
and error samples to compute its second block, exactly as FrodoPKE does. -/
def idealCipher (l : Level) {S Y : Type*} (prior : PMF S)
    (offset : S → Fin 8 × Fin (dimension l) → RingElt l)
    (second : S → (Fin 8 × Fin (dimension l) → RingElt l) → PMF Y) :
    PMF ((Fin 8 × Fin (dimension l) → RingElt l) × Y) :=
  prior.bind fun t => (noiseBlock (errorLaw l)).bind fun e =>
    (second t e).map (fun y => ((fun i => offset t i + e i), y))

theorem ideal_frodo_spread (l : Level) {S Y : Type*} [Fintype S] [Fintype Y]
    (prior : PMF S) (offset : S → Fin 8 × Fin (dimension l) → RingElt l)
    (second : S → (Fin 8 × Fin (dimension l) → RingElt l) → PMF Y) (c) :
    idealCipher l prior offset second c ≤ ((2 : ℝ≥0∞)^gamma l)⁻¹ := by
  classical
  apply full_cipher_bound (idealCipher l prior offset second) Prod.fst
  intro b
  simp only [idealCipher, PMF.map_bind, PMF.map_comp]
  change (prior.bind fun t => (noiseBlock (errorLaw l)).bind fun e =>
    (second t e).map (Function.const Y (fun i => offset t i + e i))) b ≤ _
  simp only [PMF.map_const]
  exact ideal_frodo_first_block l prior offset b

/-- For each of the three levels, even the longer standard seed is shorter than
the advertised ideal spreadness parameter. Ephemeral seeds have half the length. -/
theorem profile_seed_obstruction (l : Level) {C : Type*}
    (standard : Fin (2^standardSeed l) → C) (ephemeral : Fin (2^(standardSeed l / 2)) → C) :
    (¬ ∀ c, (PMF.uniformOfFintype _).map standard c ≤ ((2 : ℝ≥0∞)^gamma l)⁻¹) ∧
    (¬ ∀ c, (PMF.uniformOfFintype _).map ephemeral c ≤ ((2 : ℝ≥0∞)^gamma l)⁻¹) :=
  ⟨no_gamma_above_seed _ _ (by cases l <;> decide) standard,
   no_gamma_above_seed _ _ (by cases l <;> decide) ephemeral⟩

end
end Frodo.Security.Spreadness

