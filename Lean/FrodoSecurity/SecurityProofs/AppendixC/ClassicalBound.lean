import SecurityProofs.Shared.Renyi

/-! # Composition in the classical random-oracle reduction

The reduction maps and their quantitative guarantees are explicit premises.
The U and ST bounds are the claims in Appendix C, Lemmas 4 and 2.
FrodoLemma2Counterexample proves the printed ST bound fails for a generic PKE
under the external query budgets in Lemma 2.
The intermediate OW-PCA success probability is the expectation of the
*same* conditional win kernel on P or Q noise tapes. This file proves the
distribution change from Lemma 3 and the composition in Equation (3).
-/
namespace Frodo.Security.ClassicalROM
open Renyi
noncomputable section

/-- Lemma 2's upper bound on the OW-PCA success probability. -/
def stBound (qG nC lambdaBits : ℕ) (M δ pkeAdv : ℝ) : ℝ :=
  6 * qG / M + 1 / (2:ℝ)^lambdaBits + nC / M + qG * δ + 2 * pkeAdv

/-- Within-user collisions across the salted challenges. The counts are
natural numbers, so the expression is also well defined for zero challenges. -/
def collision (nU nC saltBits : ℕ) (M : ℝ) : ℝ :=
  (nU : ℝ) * nC * ((nC-1 : ℕ) : ℝ) / (M * (2:ℝ)^saltBits)

/-- Success probability in the intermediate search experiment on an iid tape. -/
def searchSuccess {X : Type*} (μ : X → ℝ) (s : ℕ)
    (accept : (Fin s → X) → ℝ) : ℝ :=
  ∑' x, tapeMass s μ x * accept x

/-- Equation (3), conditional on the actual reductions of Lemmas 2 and 4
and a representation of their OW-PCA game by a common conditional kernel.
qG and qF can be different and are both bounded above by qRO. -/
theorem equation3_of_reductions {X CCA PCA CPA : Type*}
    (s nU nC saltBits lambdaBits qRO : ℕ) (M δ a : ℝ)
    (hM : 0 < M) (hδ : 0 ≤ δ) (ha : 1 < a)
    (P Q : X → ℝ) (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hP : HasSum P 1) (hQ : HasSum Q 1) (hac : ∀ x, Q x = 0 → P x = 0)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a))
    (kemAdv : CCA → ℝ) (pkeAdv : CPA → ℝ) (acc : PCA → (Fin s → X) → ℝ)
    (hw : ∀ B x, 0 ≤ acc B x) (hw1 : ∀ B x, acc B x ≤ 1)
    (toPCA : CCA → PCA) (toCPA : PCA → CPA) (qF : CCA → ℕ) (qG : PCA → ℕ)
    (hqF : ∀ A, qF A ≤ qRO) (hqG : ∀ A, qG (toPCA A) ≤ qRO)
    (hU : ∀ A, kemAdv A ≤ 2 * (collision nU nC saltBits M
        + (qF A:ℝ)/M + δ + searchSuccess P s (acc (toPCA A))))
    (hST : ∀ B, searchSuccess Q s (acc B) ≤ stBound (qG B) nC lambdaBits M δ (pkeAdv (toCPA B)))
    (A : CCA) :
    kemAdv A ≤ 2 * ((stBound qRO nC lambdaBits M δ (pkeAdv (toCPA (toPCA A))) *
      Real.exp ((s:ℝ) * fullDivergence P Q a)) ^ (1 - 1/a)
      + δ + (qRO:ℝ)/M + collision nU nC saltBits M) := by
  let B := toPCA A
  have hqg : (qG B : ℝ) ≤ qRO := by exact_mod_cast hqG A
  have hqf : (qF A : ℝ) ≤ qRO := by exact_mod_cast hqF A
  have hst : searchSuccess Q s (acc B) ≤ stBound qRO nC lambdaBits M δ (pkeAdv (toCPA B)) := by
    apply (hST B).trans
    unfold stBound
    gcongr
  have hswap := lemma3 s P Q a ha hp hq hP hQ hac hm (acc B) (hw B) (hw1 B)
  have hpositive : 0 ≤ searchSuccess Q s (acc B) := tsum_nonneg
    (fun x => mul_nonneg (Finset.prod_nonneg (fun i _ => hq (x i))) (hw B x))
  have exponent : 0 ≤ 1 - 1 / a := by
    rw [one_div]
    exact sub_nonneg.mpr (inv_le_one_of_one_le₀ ha.le)
  have hpca : searchSuccess P s (acc B) ≤
      (stBound qRO nC lambdaBits M δ (pkeAdv (toCPA B)) *
        Real.exp ((s:ℝ) * fullDivergence P Q a)) ^ (1 - 1/a) :=
    hswap.trans (Real.rpow_le_rpow (mul_nonneg hpositive (Real.exp_pos _).le)
      (mul_le_mul_of_nonneg_right hst (Real.exp_pos _).le) exponent)
  have hf := div_le_div_of_nonneg_right hqf hM.le
  have hu := hU A
  change kemAdv A ≤ 2 * (_ + _ + δ + searchSuccess P s (acc B)) at hu
  change kemAdv A ≤ 2 * (_ + δ + _ + _) 
  linarith only [hu, hpca, hf]

/-- The P = Q case uses the identical OW-PCA game on both sides. The sample
budget and Rényi parameters disappear completely, including for multi-user
games. The two cryptographic reduction guarantees remain explicit. -/
theorem same_noise_of_reductions {CCA PCA CPA : Type*}
    (nU nC saltBits lambdaBits qRO : ℕ) (M δ : ℝ) (hM : 0 < M) (hδ : 0 ≤ δ)
    (kemAdv : CCA → ℝ) (owAdv : PCA → ℝ) (pkeAdv : CPA → ℝ)
    (toPCA : CCA → PCA) (toCPA : PCA → CPA) (qF : CCA → ℕ) (qG : PCA → ℕ)
    (hqF : ∀ A, qF A ≤ qRO) (hqG : ∀ A, qG (toPCA A) ≤ qRO)
    (hU : ∀ A, kemAdv A ≤ 2 * (collision nU nC saltBits M
        + (qF A:ℝ)/M + δ + owAdv (toPCA A)))
    (hST : ∀ B, owAdv B ≤ stBound (qG B) nC lambdaBits M δ (pkeAdv (toCPA B)))
    (A : CCA) :
    kemAdv A ≤ 2 * (stBound qRO nC lambdaBits M δ (pkeAdv (toCPA (toPCA A)))
      + δ + (qRO:ℝ)/M + collision nU nC saltBits M) := by
  have hqg : (qG (toPCA A) : ℝ) ≤ qRO := by exact_mod_cast hqG A
  have hqf : (qF A : ℝ) ≤ qRO := by exact_mod_cast hqF A
  have hst : owAdv (toPCA A) ≤ stBound qRO nC lambdaBits M δ (pkeAdv (toCPA (toPCA A))) := by
    apply (hST (toPCA A)).trans
    unfold stBound
    gcongr
  have hf := div_le_div_of_nonneg_right hqf hM.le
  linarith only [hU A, hst, hf]

end
end Frodo.Security.ClassicalROM
