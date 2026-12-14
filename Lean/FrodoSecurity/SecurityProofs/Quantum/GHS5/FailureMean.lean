import SecurityProofs.Quantum.GHS5.FailurePrice

/-! Average a failure estimate over the key law, private tapes, and bit.
The squared amplitude bound keeps the mean worst-message failure rate
and the mean peak salt occupancy separate. -/
namespace Frodo.Security.GHS5
open QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5500

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

private theorem mean_root_square {I : Type} [Fintype I] (μ : PMF I) (f : I → ℝ)
    (δ a b : ℝ) (hn : ∀ i, 0 ≤ f i) (cap : mean μ f ≤ δ) (ha : 0 ≤ a) (hb : 0 ≤ b) :
    mean μ (fun i => (a * Real.sqrt (f i) + b)^2) ≤ (a * Real.sqrt δ + b)^2 := by
  have pos : 0 ≤ δ :=
    (Finset.sum_nonneg fun i _ => mul_nonneg ENNReal.toReal_nonneg (hn i)).trans cap
  have expand (x : ℝ) (hx : 0 ≤ x) :
      (a * Real.sqrt x + b)^2 = a^2*x + 2*a*b*Real.sqrt x + b^2 := by
    rw [add_sq, mul_pow, Real.sq_sqrt hx]
    ring
  simp only [fun i => expand (f i) (hn i), expand δ pos, mean_add, mean_scale, const_mean]
  exact add_le_add (add_le_add (mul_le_mul_of_nonneg_left cap (sq_nonneg _))
    (mul_le_mul_of_nonneg_left ((mean_sqrt μ f hn).trans (Real.sqrt_le_sqrt cap))
      (by positivity))) le_rfl

private theorem salt_mean (g d : ℕ) (δ ε : ℝ) (lo : 0 ≤ ε) :
    mean (flat (Slot u c → S)) (fun s => failurePrice g d δ ε (peak s)) ≤
      failurePrice g d δ ε (tau u c S) := by
  let a := 2 * d * Real.sqrt ε
  let b := g * (2 * Real.sqrt 2 * Real.sqrt δ) + d * (2 * Real.sqrt ε)
  have eq (T : ℝ) : failurePrice g d δ ε T = (a * Real.sqrt T + b)^2 := by
    unfold failurePrice a b
    rw [Real.sqrt_mul' _ lo]
    ring
  simp only [eq]
  exact mean_root_square _ _ _ _ _ (fun _ => by positivity) mean_peak
    (by unfold a; positivity) (by unfold b; positivity)

private theorem key_mean (keys : PMF (Keys u PK SK)) (g d : ℕ) (δ ε T : ℝ)
    (rate : Keys u PK SK → ℝ) (nn : ∀ ks, 0 ≤ rate ks) (avg : mean keys rate ≤ δ) :
    mean keys (fun ks => failurePrice g d (rate ks) ε T) ≤ failurePrice g d δ ε T := by
  unfold failurePrice
  simp only [← mul_assoc]
  exact mean_root_square keys rate δ _ _ nn avg (by positivity) (by positivity)

/-- Average the success of both bit branches under the original joint
key law. The rate may depend on the entire key vector. -/
theorem failure_mean (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g d : ℕ) (δ ε : ℝ) (lo : 0 ≤ ε)
    (rate : Keys u PK SK → ℝ) (nn : ∀ ks, 0 ≤ rate ks) (avg : mean keys rate ≤ δ)
    (trial : ∀ ks, keys ks ≠ 0 → ∀ w salt b,
      auditTrial P ks z A w salt b ≤ failurePrice g d (rate ks) ε (peak salt)) :
    findFailure P keys z A ≤ failurePrice g d δ ε (tau u c S) := by
  have branch (b : Bool) :
      (expectation keys fun ks w salt => auditTrial P ks z A w salt b) ≤
        failurePrice g d δ ε (tau u c S) := by
    unfold expectation
    apply le_trans _ (key_mean keys g d δ ε (tau u c S) rate nn avg)
    apply mean_mono
    intro ks pos
    apply le_trans _ (const_mean (flat (Tape u c PK M C S K)) _).le
    apply mean_mono
    intro w _
    exact (mean_mono _ (fun salt _ => trial ks pos w salt b)).trans (salt_mean g d _ ε lo)
  unfold findFailure expectation
  simp only [mean_add]
  unfold expectation at branch
  linarith only [branch true, branch false]

end
end Frodo.Security.GHS5
