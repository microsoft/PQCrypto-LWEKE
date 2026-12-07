import SecurityProofs.Classical.Figure5.FiniteTaylor

/-! Certifying the whole coefficient table only requires evaluating one
Taylor integral over its support. Clamping negative lower bounds increases
the retained mass, and each integer width loses less than one word. -/
namespace Frodo.Security.Figure5FiniteTaylor
open Frodo.KEM (Profile)
open Figure5GaussianTaylor (coeff area)
open Figure5GaussianRect (sd)
open Figure5GaussianNormalizer (normalizer)
open Figure5FiniteGaussian

private def primitive (p : Profile) (m : ℕ) (v : ℚ) : ℚ :=
  ∑ j ∈ Finset.range (2*m+2), coeff p j * (v^(2*j+1)/(2*j+1:ℕ))

private theorem area_eq (p : Profile) (m : ℕ) (v u : ℚ) : area p m v u = primitive p m u - primitive p m v := by
  simp only [area,primitive,sub_div,mul_sub,Finset.sum_sub_distrib]

private def edge (r j : ℕ) : ℚ := (j:ℚ)-r-1/2

private theorem area_sum (p : Profile) (r m : ℕ) :
    (∑ i : Fin (2*r+1), area p m ((centers r i:ℚ)-1/2) ((centers r i:ℚ)+1/2)) =
      area p m (-((r:ℚ)+1/2)) ((r:ℚ)+1/2) := by
  let F := fun j => primitive p m (edge r j)
  have E (i : Fin (2*r+1)) :
      area p m ((centers r i:ℚ)-1/2) ((centers r i:ℚ)+1/2) = F (i.val+1)-F i.val := by
    rw [area_eq]
    change primitive p m (((↑i.val : ℤ) - ↑r : ℤ) + (1/2:ℚ)) -
      primitive p m (((↑i.val : ℤ) - ↑r : ℤ) - (1/2:ℚ)) = F (i.val+1)-F i.val
    dsimp [F,edge]
    push_cast
    ring_nf
  simp only [E,Fin.sum_univ_eq_sum_range (fun i => F (i+1)-F i),Finset.sum_range_sub]
  unfold F edge
  rw [area_eq]
  push_cast
  ring_nf

def certificate (p : Profile) (b r m prec : ℕ) : ℚ :=
  1-area p m (-((r:ℚ)+1/2)) ((r:ℚ)+1/2)/(normalizer prec*sd p) + (2*r+1:ℕ)/(2:ℚ)^b

theorem discrepancy_le (p : Profile) (b r m prec : ℕ) :
    discrepancy b r (lower p m prec) ≤ certificate p b r m prec := by
  let w := counts b r (lower p m prec)
  let n := 2*r+1
  have one (i : Fin n) :
      (2:ℚ)^b * (area p m ((centers r i:ℚ)-1/2) ((centers r i:ℚ)+1/2)/(normalizer prec*sd p)) ≤ (w i : ℚ)+1 :=
    (mul_le_mul_of_nonneg_left (le_max_right 0 _) (by positivity)).trans (Nat.lt_floor_add_one _).le
  have sum := Finset.sum_le_sum (s:=Finset.univ) (fun i _ => one i)
  simp only [← Finset.mul_sum,← Finset.sum_div,area_sum,Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,
    Fintype.card_fin,nsmul_eq_mul,mul_one] at sum
  unfold certificate discrepancy Figure5FiniteLookup.error
  change 1-((∑ i, w i : ℕ):ℚ)/(2:ℚ)^b ≤ _
  push_cast
  dsimp [n] at sum
  rw [area_sum] at sum
  push_cast at sum
  have div := (le_div_iff₀ (by positivity : (0:ℚ) < 2^b)).mpr ((mul_comm _ _).trans_le sum)
  rw [add_div] at div
  linarith

end Frodo.Security.Figure5FiniteTaylor
