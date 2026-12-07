import Mathlib.Analysis.Real.Pi.Bounds
import Mathlib.Data.Nat.Sqrt
import Mathlib.Algebra.Order.Floor.Ring

/-! Fully rational upper bounds on sqrt(2π), using the half-angle bounds
for π and outward integer square roots. The precision control changes the
integer grid and the number of half-angle steps together. -/
namespace Frodo.Security.Figure5GaussianNormalizer

private def rad (d : ℕ) (q : ℚ) := ⌊q*d^2⌋₊

/-- Newton iteration is used only to propose an integer root.
The two bounds below validate the proposal by integer multiplication. -/
private def iterate (a : ℕ) : ℕ → ℕ → ℕ
  | 0, x => x
  | k+1, x =>
    let y := (x+a/x)/2
    if y < x then iterate a k y else x

private def propose (a d : ℕ) := iterate a (d+1) (4*d+1)
private def rootLo (a d : ℕ) := let x := propose a d; if x^2 ≤ a then x else 0
private def rootHi (a d : ℕ) := let x := propose a d+1; if a < x^2 then x else a+1

private theorem rootLo_ok (a d : ℕ) : (rootLo a d)^2 ≤ a := by
  unfold rootLo; dsimp only; split <;> simp_all
private theorem rootHi_ok (a d : ℕ) : a < (rootHi a d)^2 := by
  unfold rootHi; dsimp only; split
  · assumption
  · nlinarith

def low (d : ℕ) (q : ℚ) : ℚ := (rootLo (rad d q) d:ℚ)/d

def high (d : ℕ) (q : ℚ) : ℚ := (rootHi (rad d q) d:ℚ)/d

private theorem low_correct (d : ℕ) (hd : 0 < d) (q : ℚ) (hq : 0 ≤ q) :
    (low d q:ℝ) ≤ Real.sqrt q := by
  have dd : 0 < (d:ℚ) := by exact_mod_cast hd
  have hn : ((rad d q):ℚ) ≤ q*d^2 := Nat.floor_le (by positivity)
  have sq : ((rootLo (rad d q) d:ℚ))^2 ≤ rad d q := by exact_mod_cast rootLo_ok (rad d q) d
  apply Real.le_sqrt_of_sq_le
  exact_mod_cast (show (low d q)^2 ≤ q by
    unfold low
    rw [div_pow]
    exact (div_le_iff₀ (sq_pos_of_pos dd)).mpr (sq.trans hn))

private theorem high_correct (d : ℕ) (hd : 0 < d) (q : ℚ) :
    Real.sqrt q ≤ (high d q:ℝ) := by
  have dd : 0 < (d:ℚ) := by exact_mod_cast hd
  have hn : q*d^2 < (rad d q : ℚ)+1 := Nat.lt_floor_add_one _
  have sq : (rad d q : ℚ)+1 ≤ (rootHi (rad d q) d:ℚ)^2 := by exact_mod_cast rootHi_ok (rad d q) d
  apply Real.sqrt_le_iff.mpr
  constructor
  · exact_mod_cast (show 0 ≤ high d q by unfold high; positivity)
  · exact_mod_cast (show q ≤ (high d q)^2 by
      unfold high
      rw [div_pow]
      exact (le_div_iff₀ (sq_pos_of_pos dd)).mpr (hn.le.trans sq))

def series (d : ℕ) : ℕ → ℚ
  | 0 => 0
  | n+1 => low d (2+series d n)

private theorem series_correct (d : ℕ) (hd : 0 < d) (n : ℕ) :
    0 ≤ series d n ∧ (series d n:ℝ) ≤ Real.sqrtTwoAddSeries 0 n := by
  induction n with
  | zero => simp [series]
  | succ n ih =>
    rw [series]
    refine ⟨by unfold low; positivity,?_⟩
    apply (low_correct d hd _ (by linarith [ih.1])).trans
    apply Real.sqrt_le_sqrt
    push_cast
    linarith [ih.2]

def grid (n : ℕ) := 2^(4*n+16)

def piUpper (n : ℕ) : ℚ :=
  let d := grid n
  (2:ℚ)^(n+1)*high d (2-series d n) + 1/4^n

theorem pi_le (n : ℕ) : Real.pi ≤ (piUpper n:ℝ) := by
  have hd : 0 < grid n := by unfold grid; positivity
  apply (Real.pi_lt_sqrtTwoAddSeries n).le.trans
  unfold piUpper
  push_cast
  gcongr
  apply (Real.sqrt_le_sqrt ?_).trans (high_correct (grid n) hd _)
  push_cast
  linarith [(series_correct _ hd n).2]

def normalizer (n : ℕ) : ℚ := high (grid n) (2*piUpper n)

theorem normalizer_le (n : ℕ) : Real.sqrt (2*Real.pi) ≤ (normalizer n:ℝ) := by
  have hd : 0 < grid n := by unfold grid; positivity
  apply (Real.sqrt_le_sqrt ?_).trans (high_correct _ hd (2*piUpper n))
  push_cast
  linarith [pi_le n]

end Frodo.Security.Figure5GaussianNormalizer
