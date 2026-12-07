import SecurityProofs.Classical.Figure5.FiniteCoins
import SecurityProofs.Classical.Figure5.GaussianRect

/-! A finite-coin sampler for the three Frodo rounded-Gaussian widths.
Compile the rational bin enclosures into integer counts once. Online lookup
then uses one b-bit word and at most 2r+1 integer comparisons. -/
namespace Frodo.Security.Figure5FiniteGaussian
open Figure5FiniteLookup Figure5GaussianRect NoiseOWGaussian
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open AdaptiveNoise Figure5Profile
open Figure5CoeffRecovery (ListProg tester)
open scoped Classical ENNReal
attribute [local instance] Figure5Profile.bytesSampler

def centers (radius : ℕ) : Fin (2*radius+1) ↪ ℤ where
  toFun i := (i.val:ℤ) - radius
  inj' := by intro i j h; apply Fin.ext; dsimp at h; omega

def counts (b r : ℕ) (low : ℤ → ℚ) (i : Fin (2*r+1)) : ℕ :=
  ⌊(2:ℚ)^b * low (centers r i)⌋₊

def table (b r : ℕ) (low : ℤ → ℚ) : List (ℤ × ℕ) := entries (centers r) (counts b r low)

def draw (t : List (ℤ × ℕ)) {b : ℕ} (word : Fin (2^b)) := pick t word.val

def discrepancy (b r : ℕ) (low : ℤ → ℚ) : ℚ := error b (counts b r low)

def rectTable (p : Profile) (b r order depth : ℕ) : List (ℤ × ℕ) :=
  table b r (bin p order depth)

noncomputable def model (b r : ℕ) (low : ℤ → ℚ) : PMF ℤ :=
  (PMF.uniformOfFintype (Fin (2^b))).map (draw (table b r low))

private theorem count_le (b r : ℕ) (low : ℤ → ℚ) (pos : ∀ z, 0 ≤ low z) (i : Fin (2*r+1)) :
    (counts b r low i:ℝ)/(2:ℝ)^b ≤ (low (centers r i):ℝ) := by
  have bound : (counts b r low i:ℚ) ≤ (2:ℚ)^b * low (centers r i) := Nat.floor_le (mul_nonneg (by positivity) (pos _))
  apply (div_le_iff₀ (by positivity : (0:ℝ) < 2^b)).mpr
  rw [mul_comm]
  exact_mod_cast bound

theorem sample_gap (p : Profile) (b r : ℕ) (low : ℤ → ℚ) (pos : ∀ z, 0 ≤ low z)
    (valid : ∀ z, (low z : ℝ) ≤ ((NoiseOWGaussian.law (scale p)) z).toReal) (K : ℤ → PMF X) (x : X) :
    |(((model b r low).bind K) x).toReal - (((NoiseOWGaussian.law (scale p)).bind K) x).toReal| ≤
      (discrepancy b r low : ℝ) :=
  test_gap (NoiseOWGaussian.law (scale p)) b (centers r) (counts b r low)
    (fun i => (count_le b r low pos i).trans (valid _)) K x

/-- All parameters are executable and the theorem requires no numerical
integration premise. Increasing the represented range, coefficient precision,
subdivision depth or exponential approximation order gives a new checkable table. -/
theorem rect_gap (p : Profile) (b r order depth : ℕ) (K : ℤ → PMF X) (x : X) :
    |(((model b r (bin p order depth)).bind K) x).toReal - (((NoiseOWGaussian.law (scale p)).bind K) x).toReal| ≤
      (discrepancy b r (bin p order depth):ℝ) :=
  sample_gap p b r _ (bin_nonneg p order depth) (bin_le p order depth) K x

theorem model_ind (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (b r : ℕ) (low : ℤ → ℚ) (pos : ∀ z, 0 ≤ low z)
    (valid : ∀ z, (low z : ℝ) ≤ ((NoiseOWGaussian.law (scale p)) z).toReal)
    (k e : ℕ) (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    Figure5CoeffRecovery.gaussianAdvantage p base g B ≤
      2*|(game (profileSeed p) (slots p.n) (model b r low)
        (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B)) (some true)).toReal-1/2| +
      2*((((1+k)*(16*p.n)+(1+e)*(16*p.n+64)):ℕ):ℝ)*(discrepancy b r low:ℝ) := by
  have gap := sample_gap (X:=Option Bool) p b r low pos valid
  exact Figure5FiniteCoins.ind_le p base g B _ _ ((abs_nonneg _).trans (gap (fun _ => PMF.pure none) none))
    gap k e hk he

/-- Actual number of interval comparisons by online lookup. -/
def comparisons : List (ℤ × ℕ) → ℕ → ℕ
  | [], _ => 0
  | (_,w)::rest, u => if u < w then 1 else comparisons rest (u-w)+1

theorem comparisons_le (t : List (ℤ × ℕ)) (u : ℕ) : comparisons t u ≤ t.length := by
  induction t generalizing u with
  | nil => rfl
  | cons a t ih =>
    cases a
    simp only [comparisons,List.length_cons]
    split
    · omega
    · exact Nat.add_le_add_right (ih _) 1

theorem online_bound (b r : ℕ) (low : ℤ → ℚ) (u : Fin (2^b)) :
    comparisons (table b r low) u ≤ 2*r+1 := by simpa [table,entries] using comparisons_le (table b r low) u

end Frodo.Security.Figure5FiniteGaussian
