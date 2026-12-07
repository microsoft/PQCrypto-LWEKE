import Mathlib.Algebra.Order.Round
import Mathlib.Data.Real.Archimedean
import Mathlib.Data.ZMod.Basic
import Mathlib.Probability.ProbabilityMassFunction.Constructions
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

/-! Frodo §4.1, Lemma 1 and Appendix B. Inputs are arbitrary integer
representatives of coefficients mod q. The last theorem applies to any joint
noise law, so message independence does not assume independent matrix cells. -/
namespace Frodo.Security.Decoding
noncomputable section

def stride (D B : ℕ) : ℤ := (2 : ℤ)^(D-B)

def ec (D B : ℕ) (k : ℤ) := k * stride D B

def dc (D B : ℕ) (c : ℤ) : ZMod (2^B) := round ((c:ℝ) / (stride D B : ℝ))

private theorem stride_pos (D B : ℕ) : (0:ℝ) < stride D B := by
  unfold stride
  push_cast
  positivity

theorem dc_translate (D B : ℕ) (k e : ℤ) :
    dc D B (ec D B k + e) = dc D B e + (k : ZMod (2^B)) := by
  unfold dc ec
  push_cast
  rw [show ((k:ℝ) * (stride D B:ℝ) + e) / (stride D B:ℝ) =
      (e:ℝ) / (stride D B:ℝ) + k by field_simp [(stride_pos D B).ne']; ring,
    round_add_intCast, Int.cast_add]

/-- Changing the integer representative of a ciphertext cell modulo q leaves
its decoded B-bit symbol unchanged. -/
theorem dc_periodic {D B : ℕ} (hBD : B ≤ D) (c t : ℤ) :
    dc D B (c + t * (2:ℤ)^D) = dc D B c := by
  have hq : (2:ℤ)^D = 2^B * stride D B := by
    rw [stride, ← pow_add, Nat.add_sub_of_le hBD]
  have h : c + t * (2:ℤ)^D = ec D B (t * 2^B) + c := by rw [hq, ec]; ring
  rw [h, dc_translate]
  have modulus : (2 : ZMod (2^B))^B = 0 := by
    exact_mod_cast ZMod.natCast_self (2^B)
  simp [modulus]

/-- Lemma 1 with 2^(D−B)/2 = q/2^(B+1) and tie rounding floor(x+1/2). -/
theorem lemma1 {D B : ℕ} (_hBD : B ≤ D) (k e : ℤ)
    (lo : -(stride D B : ℝ) / 2 ≤ e) (hi : (e:ℝ) < (stride D B:ℝ) / 2) :
    dc D B (ec D B k + e) = (k : ZMod (2^B)) := by
  rw [dc_translate]
  have he : round ((e:ℝ) / (stride D B:ℝ)) = 0 := by
    rw [round_eq_zero_iff, Set.mem_Ico]
    constructor
    · apply (le_div_iff₀ (stride_pos D B)).mpr
      linarith
    · apply (div_lt_iff₀ (stride_pos D B)).mpr
      linarith
  simp [dc, he]

private theorem nonzero_round_mod (w : ℕ) (x : ℝ) (lo : 0 ≤ x) (hi : x < w) :
    (round x : ZMod w) ≠ 0 ↔ 1/2 ≤ x ∧ x < (w:ℝ) - 1/2 := by
  let t : ℤ := ⌊x + 1/2⌋
  have t0 : 0 ≤ t := Int.floor_nonneg.mpr (by linarith)
  have tw : t ≤ (w:ℤ) := by
    have h : t < (w:ℤ) + 1 := by apply Int.floor_lt.mpr; push_cast; linarith
    omega
  have cast_iff : (t : ZMod w) ≠ 0 ↔ 1 ≤ t ∧ t < (w:ℤ) := by
    constructor
    · intro nonzero
      have h0 : t ≠ 0 := fun h => nonzero (by rw [h]; simp)
      have hw : t ≠ (w:ℤ) := fun h => nonzero (by rw [h]; simp)
      omega
    · rintro ⟨h1,h2⟩ hz
      have := Int.le_of_dvd (by omega : 0 < t) ((ZMod.intCast_zmod_eq_zero_iff_dvd t w).mp hz)
      omega
  rw [round_eq, cast_iff]
  unfold t
  rw [Int.le_floor, Int.floor_lt]
  push_cast
  constructor <;> rintro ⟨h1,h2⟩ <;> constructor <;> linarith

/-- Exact failure predicate for the representative in [0,q). The lower
bad boundary is included and the upper boundary is excluded. -/
theorem bad_residue {D B : ℕ} (hBD : B ≤ D) (a : Fin (2^D)) :
    dc D B (a.val : ℤ) ≠ 0 ↔ (stride D B : ℝ)/2 ≤ a.val ∧
      (a.val:ℝ) < (2:ℝ)^D - (stride D B : ℝ)/2 := by
  have hs := stride_pos D B
  have hq : (2:ℝ)^D = (2:ℝ)^B * (stride D B:ℝ) := by
    unfold stride
    push_cast
    rw [← pow_add, Nat.add_sub_of_le hBD]
  have hu : (a.val:ℝ) < (2:ℝ)^D := by exact_mod_cast a.isLt
  have hi : (a.val:ℝ) / (stride D B:ℝ) < ((2^B:ℕ):ℝ) := by
    apply (div_lt_iff₀ hs).mpr
    push_cast
    linarith
  unfold dc
  push_cast
  have key := nonzero_round_mod (2^B) ((a.val:ℝ) / (stride D B:ℝ)) (by positivity) hi
  push_cast at key
  rw [key, le_div_iff₀ hs, div_lt_iff₀ hs]
  rw [hq]
  constructor <;> rintro ⟨h1,h2⟩ <;> constructor <;> linarith [sub_mul ((2:ℝ)^B) (1/2) (stride D B:ℝ)]

def correct {I : Type*} (D B : ℕ) (msg noise : I → ℤ) : Prop :=
  ∀ i, dc D B (ec D B (msg i) + noise i) = (msg i : ZMod (2^B))

theorem correct_iff {I : Type*} (D B : ℕ) (msg noise : I → ℤ) :
    correct D B msg noise ↔ ∀ i, dc D B (noise i) = 0 := by
  simp only [correct, dc_translate, add_eq_right]

/-- Definition 6's conditional success distribution is independent of the message
for any fixed key and any message-independent joint law of the combined error. -/
theorem message_independent {I : Type*} (D B : ℕ) (x y : I → ℤ) (μ : PMF (I → ℤ)) :
    μ.map (fun e => @decide (correct D B x e) (Classical.propDecidable _)) =
    μ.map (fun e => @decide (correct D B y e) (Classical.propDecidable _)) := by
  congr 1
  funext e
  simp [correct_iff]

end
end Frodo.Security.Decoding

