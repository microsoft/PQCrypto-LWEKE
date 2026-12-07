import Mathlib.Probability.ProbabilityMassFunction.Constructions
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Tactic.NormNum

/-! Finite games underlying Definition 8 and Appendix C.1 of Glabush et al. -/
namespace Frodo.Security.CorrectnessBudget
open scoped BigOperators ENNReal
noncomputable section

/-- The expected value of a nonnegative score under a finite probability law. -/
def mean {K : Type*} [Fintype K] (p : PMF K) (score : K → ℝ≥0∞) : ℝ≥0∞ :=
  ∑ k, p k * score k

private theorem mean_map {A K : Type*} [Fintype A] [Fintype K]
    (p : PMF A) (f : A → K) (score : K → ℝ≥0∞) :
    mean (p.map f) score = mean p (fun a => score (f a)) := by
  classical
  simp only [mean, PMF.map_apply, tsum_fintype, Finset.sum_mul]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro a _
  simp [ite_mul]

/-- Independent key-generation calls, producing a vector indexed by user. -/
def sampleKeys {K : Type*} (keygen : PMF K) : (u : ℕ) → PMF (Fin u → K)
  | 0 => PMF.pure Fin.elim0
  | u+1 => keygen.bind fun k => (sampleKeys keygen u).map (Fin.cons k)

theorem sampleKeys_marginal {K : Type*} (keygen : PMF K) {u : ℕ} (j : Fin u) :
    (sampleKeys keygen u).map (fun ks => ks j) = keygen := by
  induction u with
  | zero => exact Fin.elim0 j
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) j
    · simp only [sampleKeys, PMF.map_bind, PMF.map_comp]
      change (keygen.bind (fun k => (sampleKeys keygen n).map (Function.const _ k))) = keygen
      simp [PMF.map_const]
    · simp only [sampleKeys, PMF.map_bind, PMF.map_comp]
      change (keygen.bind (fun _ => (sampleKeys keygen n).map (fun ks => ks j))) = keygen
      simp [ih j]

/-- One-key failure for a fixed message with randomized encryption and deterministic decryption.
Here k can store both the public and secret key. -/
def failAt {K M C : Type*} [Fintype C] [DecidableEq M]
    (enc : K → M → PMF C) (dec : K → C → Option M) (k : K) (m : M) : ℝ≥0∞ :=
  mean (enc k m) fun c => if dec k c = some m then 0 else 1

/-- Worst conditional message failure for a fixed key. -/
def worstMessage {K M : Type*} [Fintype M] (fail : K → M → ℝ≥0∞) (k : K) : ℝ≥0∞ :=
  Finset.univ.sup (fail k)

/-- Definition 8, with independent keys and with both maxima inside the expectation. -/
def multiUserFailure {K M : Type*} [Fintype K] [Fintype M]
    (keygen : PMF K) (fail : K → M → ℝ≥0∞) (u : ℕ) : ℝ≥0∞ :=
  mean (sampleKeys keygen u) fun ks => Finset.univ.sup fun j => worstMessage fail (ks j)

/-- Section 2.2. A one-key expected worst-message bound extends to u users. -/
theorem multiUserFailure_le {K M : Type*} [Fintype K] [Fintype M]
    (keygen : PMF K) (fail : K → M → ℝ≥0∞) (u : ℕ) (δ : ℝ≥0∞)
    (oneKey : mean keygen (worstMessage fail) ≤ δ) :
    multiUserFailure keygen fail u ≤ (u : ℝ≥0∞) * δ := by
  classical
  let p := sampleKeys keygen u
  let w := worstMessage fail
  calc
    _ ≤ ∑ ks, p ks * ∑ j, w (ks j) := by
      apply Finset.sum_le_sum
      intro ks _
      refine mul_le_mul_of_nonneg_left ?_ zero_le
      apply Finset.sup_le
      intro j hj
      exact Finset.single_le_sum (f := fun i : Fin u => w (ks i)) (fun i _ => zero_le) hj
    _ = ∑ j, mean p (fun ks => w (ks j)) := by
      simp only [Finset.mul_sum, mean]
      rw [Finset.sum_comm]
    _ = ∑ _j : Fin u, mean keygen w := by
      apply Finset.sum_congr rfl
      intro j _
      rw [← mean_map p (fun ks => ks j) w, sampleKeys_marginal]
    _ ≤ ∑ _j : Fin u, δ := Finset.sum_le_sum fun _ _ => oneKey
    _ = _ := by simp [nsmul_eq_mul]

/-! Two-user test for the scope of the sample budget in Corollary 1.
Each key contains one public tag drawn from X. Encryption and decryption are the
identity on Boolean messages. After one challenge to user zero, guess its visible
message if both public tags are true, and the complementary message otherwise.
The OW-PCA success event is precisely the intersection of the two tag events. -/
namespace TwoTags

def guess (x y challenge : Bool) : Bool := if x && y then challenge else !challenge

def win (x y m : Bool) : ℚ := if guess x y m = m then 1 else 0

/-- Success probability for two independent tags and a uniform challenge message. -/
def success (law : Bool → ℚ) : ℚ :=
  ∑ x : Bool, ∑ y : Bool, law x * law y * ((win x y false + win x y true) / 2)

def alwaysTrue (b : Bool) : ℚ := if b then 1 else 0
def fair (_b : Bool) : ℚ := 1/2

/-- The one-draw order-two likelihood moment, equal to exp(D₂(P‖Q)). -/
def moment : ℚ := ∑ x : Bool, alwaysTrue x ^ 2 / fair x

/-- Exact game probabilities and the one-draw moment. -/
theorem exact_values :
    success alwaysTrue = 1 ∧ success fair = 1/4 ∧ moment = 2 := by
  norm_num [success, moment, Fintype.sum_bool, win, guess, alwaysTrue, fair]

/-- At order two the probability-preservation inequality squares to
Pr_P[S]² ≤ Pr_Q[S] (exp D₂)^s. The experiment uses two calls to KeyGen. -/
theorem global_draw_count_required :
    ¬(success alwaysTrue ^ 2 ≤ success fair * moment ^ 1) ∧
    success alwaysTrue ^ 2 = success fair * moment ^ 2 := by
  rcases exact_values with ⟨hP, hQ, hM⟩
  norm_num [hP, hQ, hM]

end TwoTags

end
end Frodo.Security.CorrectnessBudget

