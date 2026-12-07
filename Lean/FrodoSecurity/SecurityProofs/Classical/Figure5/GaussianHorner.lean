import SecurityProofs.Classical.Figure5.FinitePrecision

/-! Integer Horner evaluation of the single Taylor integral used to certify a
whole Gaussian table. The certificate needs one integer comparison after the
recurrence, without a rational normalization for each polynomial term. -/
namespace Frodo.Security.Figure5GaussianHorner
open Frodo.KEM (Profile)
open Figure5GaussianTaylor (area coeff)
open Figure5GaussianRect (sd)
open Figure5FiniteTaylor (certificate)
open Figure5GaussianNormalizer (normalizer)

/-- Evaluate the finite series for the integral by processing its terms
backwards, maintaining the exact fraction as an integer pair. -/
def evalPair (t d : ℕ) : ℕ → ℤ → ℕ → ℤ × ℕ
  | 0, a, b => (a,b)
  | k+1, a, b =>
    let x := (k+1)*d
    let y := 2*k+1
    evalPair t d k ((x*b:ℕ) - (y*t:ℕ)*a) (y*x*b)

def exact (q : ℚ) : ℕ → ℚ → ℚ
  | 0, v => v
  | k+1, v => exact q k (1/(2*k+1:ℕ) - (q/(k+1:ℕ))*v)

private theorem evalPair_eq (t d : ℕ) (hd : 0 < d) (k : ℕ) (a : ℤ) (b : ℕ) (hb : 0 < b) :
    ((evalPair t d k a b).1:ℚ)/(evalPair t d k a b).2 = exact ((t:ℚ)/d) k ((a:ℚ)/b) := by
  induction k generalizing a b with
  | zero => rfl
  | succ k ih =>
    simp only [evalPair,exact]
    rw [ih _ _ (by positivity)]
    congr 1
    push_cast
    have hk : (0:ℚ) < k+1 := by positivity
    have hy : (0:ℚ) < 2*k+1 := by positivity
    field_simp

private def term (q : ℚ) (j : ℕ) : ℚ := (-q)^j / j.factorial

private theorem exact_eq (q : ℚ) (k : ℕ) (v : ℚ) :
    exact q k v = (∑ j ∈ Finset.range k, term q j / (2*j+1:ℕ)) + term q k*v := by
  induction k generalizing v with
  | zero => simp [exact,term]
  | succ k ih =>
    rw [exact,ih,Finset.sum_range_succ]
    unfold term
    push_cast
    rw [Nat.factorial_succ,Nat.cast_mul,Nat.cast_add_one,pow_succ]
    have hf : (0:ℚ) < k.factorial := by exact_mod_cast Nat.factorial_pos k
    have hk : (0:ℚ) < k+1 := by positivity
    have hy : (0:ℚ) < 2*k+1 := by positivity
    field_simp
    ring

theorem whole (p : Profile) (m : ℕ) (L : ℚ) :
    area p m (-L) L = 2*L * exact (L^2/(2*(sd p)^2)) (2*m+2) 0 := by
  rw [exact_eq,mul_zero,add_zero,Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro j _
  have odd : (-L)^(2*j+1) = -(L^(2*j+1)) := Odd.neg_pow ⟨j,by ring⟩ L
  rw [odd]
  unfold coeff term
  rw [show -(L^2/(2*(sd p)^2)) = (-1)*L^2/(2*(sd p)^2) by ring]
  simp only [div_pow,mul_pow,pow_succ,pow_mul]
  ring

/-- One test for the target upper bound on the table discrepancy. -/
theorem area_from_pair (p : Profile) (m r t d : ℕ) (hd : 0 < d)
    (ratio : ((r:ℚ)+1/2)^2/(2*(sd p)^2) = (t:ℚ)/d) :
    area p m (-((r:ℚ)+1/2)) ((r:ℚ)+1/2) =
      2*((r:ℚ)+1/2)*((evalPair t d (2*m+2) 0 1).1:ℚ)/(evalPair t d (2*m+2) 0 1).2 := by
  rw [whole,ratio,mul_div_assoc]
  simpa only [Int.cast_zero,Nat.cast_one,zero_div] using
    congrArg (fun x => 2*((r:ℚ)+1/2)*x) (evalPair_eq t d hd (2*m+2) 0 1 (by decide)).symm

end Frodo.Security.Figure5GaussianHorner
