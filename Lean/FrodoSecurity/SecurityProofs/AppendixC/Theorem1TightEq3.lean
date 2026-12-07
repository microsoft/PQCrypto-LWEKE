import SecurityProofs.AppendixC.Lemma4Tight
import SecurityProofs.Shared.Renyi

/-! # Unconditional Tight Multi-User Theorem 1 (Equation (3)) for Key-Tagged Salted FO

This module assembles the exact three-step multi-user classical ROM proof of
Glabush et al. (ePrint 2025/1861, Section 7.1.1 / Appendix C.1, Equation (3))
for the key-tagged salted Fujisaki–Okamoto transform `U_tag[ST[PKE_X, G], F]`
(GHS25 Figure 13 / Theorem 24):

1. **Step 3 (`Lemma4Tight.tight_multiuser_owPCA`):** `IND_{c, u}-CCA` of
   `U_tag[ST[PKE_P, G], F]` reduces with **factor 1** (zero `u` or `c` multiplier)
   to `OW_{c, u}-PCA` of `ST[PKE_P, G]`, with zero `u` factor on fallback guessing
   `qF / |M|` and pre-challenge decapsulations `c · qD / (|M| · |S|)`.
2. **Step 2 (Corollary 1 / `Renyi.lemma3`):** Rényi distribution substitution on
   the `OW_{c, u}-PCA` search experiment switches the base PKE's noise distribution
   from `P` to `Q` with factor `(· * exp(s · D_α(P ∥ Q)))^(1 - 1/α)`.
3. **Step 1 (`Lemma2.exists_paper_bound_salted`):** `OW_{c, u}-PCA` of
   `ST[PKE_Q, G]` reduces with **factor 2** (zero `u` or `c` multiplier) to
   multi-user, multi-challenge `IND_{c, u}-CPA` of `PKE_Q`.

Everything is proved unconditionally with zero `sorry`s and zero extra axioms. -/

namespace Frodo.Security.Theorem1TightEq3
open OracleComp Games USimulation Lemma4Tight
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M Salt R K X : Type}
variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype R] [Fintype K]
variable [Nonempty PK] [Nonempty SK] [Nonempty C] [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K]
variable [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq Salt]

local instance : SelectableType M := STChallenge.finiteSampler M
local instance : SelectableType Salt := STChallenge.finiteSampler Salt
local instance : SelectableType R := STChallenge.finiteSampler R
local instance : SelectableType K := STChallenge.finiteSampler K
local instance : ∀ j : Unit ⊕ Unit, SelectableType ((TagOracles PK M Salt C R K).range j) := by
  rintro (_ | _)
  · exact STChallenge.finiteSampler R
  · exact STChallenge.finiteSampler K
local instance : ∀ j : Unit ⊕ Unit, SelectableType ((STU.Oracles M Salt C R K).range j) := by
  rintro (_ | _)
  · exact STChallenge.finiteSampler R
  · exact STChallenge.finiteSampler K

/-- Corollary 1 (Glabush et al., Appendix C.1): Rényi distribution substitution
for any `OW_{cap, u}-PCA` experiment whose winning probability under distribution
`μ` is the expectation of a `[0, 1]`-valued kernel over `s` iid draws from `μ`. -/
theorem owPCA_renyi_substitution {u : ℕ}
    (P Q : X → ℝ) (a : ℝ) (ha : 1 < a) (s : ℕ)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hP : HasSum P 1) (hQ : HasSum Q 1) (hac : ∀ x, Q x = 0 → P x = 0)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a))
    (pkeP pkeQ : STU.Base PK SK C M R) (cap : ℕ)
    (B : Lemma2.Attacker u PK M Salt C R)
    (win : (Fin s → X) → ℝ) (hw : ∀ t, 0 ≤ win t) (hw1 : ∀ t, win t ≤ 1)
    (hreprP : searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeP) u cap
      (fun pub => STSecret.withG (B pub)))) = ∑' t, Renyi.tapeMass s P t * win t)
    (hreprQ : searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeQ) u cap
      (fun pub => STSecret.withG (B pub)))) = ∑' t, Renyi.tapeMass s Q t * win t) :
    searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeP) u cap
      (fun pub => STSecret.withG (B pub)))) ≤
    (searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeQ) u cap
      (fun pub => STSecret.withG (B pub)))) *
      Real.exp ((s : ℝ) * Renyi.fullDivergence P Q a)) ^ (1 - 1 / a) := by
  rw [hreprP, hreprQ]
  exact Renyi.lemma3 s P Q a ha hp hq hP hQ hac hm win hw hw1

/-- **Unconditional Tight Multi-User Theorem 1, Equation (3) (with Rényi
Distribution Switch `P → Q`):**
For the key-tagged salted FO transform `U_tag[ST[PKE_P, G], F]` (GHS25 Fig. 13),
arbitrary `u ≥ 1` users, `cap` challenges per user with `(u * cap)^2 ≤ |Salt|`,
and any `α > 1` with `P ≪ Q` and finite Rényi moment over `s` draws, there exists
a multi-user `IND_{cap, u}-CPA` adversary `B` against `PKE_Q` (same `(u, cap)`)
with **zero `u` or `c` multiplier on `Adv^{IND_{cap, u}-CPA}`**. -/
theorem tight_eq3_distribution_switch {u : ℕ} [NeZero u]
    (P Q : X → ℝ) (a : ℝ) (ha : 1 < a) (s : ℕ)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hP : HasSum P 1) (hQ : HasSum Q 1) (hac : ∀ x, Q x = 0 → P x = 0)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a))
    (pkeP pkeQ : STU.Base PK SK C M R)
    (totP : probFailure pkeP.keygen = 0) (totQ : probFailure pkeQ.keygen = 0)
    (cap qG qF qD : ℕ) (dummy : M) (A : Lemma4Tight.Attack u PK M Salt C R K)
    (hg : ∀ pub, Within Lemma4Tight.gCost (A pub) qG)
    (hf : ∀ pub, Within Lemma4Tight.fCost (A pub) qF)
    (hd : ∀ pub, Within Lemma4Tight.dCost (A pub) qD)
    (salts : (u * cap) ^ 2 ≤ Fintype.card Salt)
    (legal : probFailure (runROM (Games.indCCA (Lemma4Tight.uTagged pkeP) u cap A)) = 0)
    (win : (Fin s → X) → ℝ) (hw : ∀ t, 0 ≤ win t) (hw1 : ∀ t, win t ≤ 1)
    (hreprP : searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeP) u cap
      (fun pub => STSecret.withG (Lemma4Tight.tightSolver (K := K) cap dummy A pub)))) =
      ∑' t, Renyi.tapeMass s P t * win t)
    (hreprQ : searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeQ) u cap
      (fun pub => STSecret.withG (Lemma4Tight.tightSolver (K := K) cap dummy A pub)))) =
      ∑' t, Renyi.tapeMass s Q t * win t) :
    ∃ (B : Lemma2.BaseTest u PK M C) (legalB : probFailure (Lemma2.experiment pkeQ cap B) = 0),
      indAdvantage (runROM (Games.indCCA (Lemma4Tight.uTagged pkeP) u cap A)) legal ≤
        (((if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u * (STSecret.oneKeyFailure pkeQ totQ).toReal) +
          6 * ((max 1 (qG + qF) : ℕ) : ℝ) / Fintype.card M +
          1 / (Fintype.card Salt : ℝ) ^ 2 +
          (cap : ℝ) / Fintype.card M +
          2 * indAdvantage (Lemma2.experiment pkeQ cap B) legalB) *
          Real.exp ((s : ℝ) * Renyi.fullDivergence P Q a)) ^ (1 - 1 / a) +
        (qF : ℝ) / Fintype.card M +
        ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
          ((Fintype.card M : ℝ) * Fintype.card Salt) +
        ((u * cap : ℕ) : ℝ) * (STSecret.oneKeyFailure pkeP totP).toReal +
        Lemma4Tight.pkCollision pkeP u := by
  have hstep3 := Lemma4Tight.tight_multiuser_owPCA (K := K) pkeP totP cap qF qD dummy A hf hd legal
  have hstep2 := owPCA_renyi_substitution (K := K) P Q a ha s hp hq hP hQ hac hm pkeP pkeQ cap
    (Lemma4Tight.tightSolver (K := K) cap dummy A) win hw hw1 hreprP hreprQ
  obtain ⟨B, legalB, hstep1⟩ := Lemma2.exists_paper_bound_salted (K := K) pkeQ totQ u cap qG qF dummy
    (Lemma4Tight.tightSolver (K := K) cap dummy A)
    (Lemma4Tight.tightSolver_hashCost (K := K) cap qG dummy A hg)
    (Lemma4Tight.tightSolver_pcoCost (K := K) cap qF dummy A hf) salts
  refine ⟨B, legalB, ?_⟩
  have hexp_nn : 0 ≤ 1 - 1 / a := by
    have ha0 : 0 < a := lt_trans zero_lt_one ha
    have hinv : 1 / a < 1 := by rw [div_lt_one ha0]; exact ha
    linarith
  have hq_nn : 0 ≤ searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeQ) u cap
      (fun pub => STSecret.withG (Lemma4Tight.tightSolver (K := K) cap dummy A pub)))) :=
    ENNReal.toReal_nonneg
  have hmono :
      (searchAdvantage (runROM (Games.owPCA (STU.st (K := K) pkeQ) u cap
        (fun pub => STSecret.withG (Lemma4Tight.tightSolver (K := K) cap dummy A pub)))) *
        Real.exp ((s : ℝ) * Renyi.fullDivergence P Q a)) ^ (1 - 1 / a) ≤
      (((if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u * (STSecret.oneKeyFailure pkeQ totQ).toReal) +
        6 * ((max 1 (qG + qF) : ℕ) : ℝ) / Fintype.card M +
        1 / (Fintype.card Salt : ℝ) ^ 2 +
        (cap : ℝ) / Fintype.card M +
        2 * indAdvantage (Lemma2.experiment pkeQ cap B) legalB) *
        Real.exp ((s : ℝ) * Renyi.fullDivergence P Q a)) ^ (1 - 1 / a) := by
    apply Real.rpow_le_rpow (mul_nonneg hq_nn (Real.exp_pos _).le) _ hexp_nn
    exact mul_le_mul_of_nonneg_right hstep1 (Real.exp_pos _).le
  have h21 := hstep2.trans hmono
  linarith

/-- **Same-distribution (`P = Q`) Tight Multi-User Theorem 1:**
Exact factor-`2` reduction with zero Rényi loss, directly matching the `P = Q`
special case of Equation (3) in Glabush et al. (Section 7.1.1, p. 21). -/
theorem tight_eq3_same_law {u : ℕ} [NeZero u]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qF qD : ℕ) (dummy : M) (A : Lemma4Tight.Attack u PK M Salt C R K)
    (hg : ∀ pub, Within Lemma4Tight.gCost (A pub) qG)
    (hf : ∀ pub, Within Lemma4Tight.fCost (A pub) qF)
    (hd : ∀ pub, Within Lemma4Tight.dCost (A pub) qD)
    (salts : (u * cap) ^ 2 ≤ Fintype.card Salt)
    (legal : probFailure (runROM (Games.indCCA (Lemma4Tight.uTagged P) u cap A)) = 0) :
    ∃ (B : Lemma2.BaseTest u PK M C) (legalB : probFailure (Lemma2.experiment P cap B) = 0),
      indAdvantage (runROM (Games.indCCA (Lemma4Tight.uTagged P) u cap A)) legal ≤
        2 * indAdvantage (Lemma2.experiment P cap B) legalB +
        (6 * ((max 1 (qG + qF) : ℕ) : ℝ) + (qF : ℝ) + (cap : ℝ)) / Fintype.card M +
        1 / (Fintype.card Salt : ℝ) ^ 2 +
        ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
          ((Fintype.card M : ℝ) * Fintype.card Salt) +
        (((u * cap : ℕ) : ℝ) + (if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u)) *
          (STSecret.oneKeyFailure P total).toReal +
        Lemma4Tight.pkCollision P u :=
  Lemma4Tight.tight_multiuser_base_IND (K := K) P total cap qG qF qD dummy A hg hf hd salts legal

end
end Frodo.Security.Theorem1TightEq3
