import Mathlib.Data.Nat.Choose.Bounds
import Mathlib.Data.Real.Basic
import Mathlib.Tactic.Ring
import Mathlib.Tactic.GCongr
import Mathlib.Tactic.NormNum

/-! Arithmetic of the corrected Figure 7 reduction. Salt occupancy and
message/salt pair collisions both range over all user/challenge slots. -/
namespace Frodo.Security.Lemma2

/-- The two real inputs `Bwin` and `Bhit` are the normalized base IND-CPA
advantages for message recovery and overlap detection, respectively. The
parameter `δ` is the expected single-key worst-message decryption failure. -/
noncomputable def correctedBound (u cap qG qP t : ℕ) (messages salts : ℕ) (δ Bwin Bhit : ℝ) : ℝ :=
  Bwin + Bhit + (cap : ℝ) / messages + ((qG + qP : ℕ) : ℝ) * t / messages +
    ((u * cap).choose (t + 1) : ℝ) / (salts : ℝ)^t +
    ((u * cap).choose 2 : ℝ) / ((messages : ℝ) * salts) +
    if qP = 0 then 0 else ((qG + qP + u * cap : ℕ) : ℝ) * u * δ

/-- At most one challenge rules out both types of collision, for every salt
alphabet size. The search and checking guesses share a single denominator. -/
theorem correctedBound_one_challenge (qG qP messages salts : ℕ) (δ Bwin Bhit : ℝ) :
    correctedBound 1 1 qG qP 1 messages salts δ Bwin Bhit =
      Bwin + Bhit + ((1 + qG + qP : ℕ) : ℝ) / messages +
      if qP = 0 then 0 else ((qG + qP + 1 : ℕ) : ℝ) * δ := by
  simp only [correctedBound, one_mul, Nat.choose_eq_zero_of_lt (by decide : 1 < 2),
    Nat.cast_zero, Nat.cast_one, mul_one, zero_div, add_zero, Nat.cast_add]
  ring

/-- A singleton salt alphabet permits setting the occupancy threshold to
all `u * cap` slots. The pair-collision term then counts message collisions. -/
theorem correctedBound_no_salt (u cap qG qP messages : ℕ) (δ Bwin Bhit : ℝ) :
    correctedBound u cap qG qP (u * cap) messages 1 δ Bwin Bhit =
      Bwin + Bhit +
      ((cap : ℝ) + ((qG + qP : ℕ) : ℝ) * (u * cap : ℕ) + ((u * cap).choose 2 : ℝ)) / messages +
      if qP = 0 then 0 else ((qG + qP + u * cap : ℕ) : ℝ) * u * δ := by
  simp only [correctedBound, Nat.choose_eq_zero_of_lt (Nat.lt_succ_self (u * cap)), Nat.cast_one,
    one_pow, Nat.cast_zero, zero_div, add_zero, mul_one]
  ring

/-- With a global limit of 2^64 challenge slots, bound the fourfold salt
occupancy term and the repeated (message,salt) term appearing at threshold 3. -/
theorem salt_terms_64 (slots mbits sbits fourExp pairExp : ℕ) (budget : slots ≤ 2^64)
    (four : sbits * 3 = 256 + fourExp) (pair : mbits + sbits = 127 + pairExp) :
    (slots.choose 4 : ℝ) / ((2:ℝ)^sbits)^3 ≤ 1 / (24 * (2:ℝ)^fourExp) ∧
    (slots.choose 2 : ℝ) / ((2:ℝ)^mbits * (2:ℝ)^sbits) ≤ 1 / (2:ℝ)^pairExp := by
  have hn : (slots : ℝ) ≤ (2:ℝ)^64 := by exact_mod_cast budget
  have hfour : (slots.choose 4 : ℝ) ≤ (slots : ℝ)^4 / 24 := by
    simpa only [show Nat.factorial 4 = 24 by decide, Nat.cast_ofNat] using
      Nat.choose_le_pow_div (α := ℝ) 4 slots
  have hpair : (slots.choose 2 : ℝ) ≤ (slots : ℝ)^2 / 2 := by
    simpa only [show Nat.factorial 2 = 2 by decide, Nat.cast_ofNat] using
      Nat.choose_le_pow_div (α := ℝ) 2 slots
  constructor
  · rw [← pow_mul, four, pow_add]
    calc
      _ ≤ (((2:ℝ)^64)^4 / 24) / ((2:ℝ)^256 * 2^fourExp) := by
        gcongr
        exact hfour.trans (by gcongr)
      _ = _ := by rw [← pow_mul]; ring_nf
  · rw [← pow_add, pair, pow_add]
    calc
      _ ≤ (((2:ℝ)^64)^2 / 2) / ((2:ℝ)^127 * 2^pairExp) := by
        gcongr
        exact hpair.trans (by gcongr)
      _ = _ := by rw [← pow_mul]; ring_nf

/-- Width-three terms for the three salted profile dimensions, with the same
global cap on all challenges. The exponents are in Table 2 dimension order. -/
theorem table2_salt_terms_64 (slots : ℕ) (budget : slots ≤ 2^64) :
    ((slots.choose 4 : ℝ) / ((2:ℝ)^256)^3 ≤ 1 / (24 * (2:ℝ)^512) ∧
     (slots.choose 2 : ℝ) / ((2:ℝ)^128 * (2:ℝ)^256) ≤ 1 / (2:ℝ)^257) ∧
    ((slots.choose 4 : ℝ) / ((2:ℝ)^384)^3 ≤ 1 / (24 * (2:ℝ)^896) ∧
     (slots.choose 2 : ℝ) / ((2:ℝ)^192 * (2:ℝ)^384) ≤ 1 / (2:ℝ)^449) ∧
    ((slots.choose 4 : ℝ) / ((2:ℝ)^512)^3 ≤ 1 / (24 * (2:ℝ)^1280) ∧
     (slots.choose 2 : ℝ) / ((2:ℝ)^256 * (2:ℝ)^512) ≤ 1 / (2:ℝ)^641) :=
  ⟨salt_terms_64 slots 128 256 512 257 budget rfl rfl,
   salt_terms_64 slots 192 384 896 449 budget rfl rfl,
   salt_terms_64 slots 256 512 1280 641 budget rfl rfl⟩

end Frodo.Security.Lemma2
