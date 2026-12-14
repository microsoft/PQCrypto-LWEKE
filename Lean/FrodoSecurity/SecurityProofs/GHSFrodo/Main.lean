import SecurityProofs.GHSFrodo.Screened
import SecurityProofs.GHSFrodo.SeedCorrect
import SecurityProofs.GHSFrodo.Fresh
import SecurityProofs.GHSFrodo.Spread
import SecurityProofs.GHSFrodo.UniformSecret

/-! Two estimates parameterized by a one-key error bound and a bound
on the largest point probability of a single sampler coefficient. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind GHS5
open DeferredSampling (mean)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 10000
set_option maxHeartbeats 280000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
set_option pp.maxSteps 450

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W I M R S K Z : Type}
  [Fintype W] [Nonempty W] [Fintype I] [Nonempty I] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]
  [Fintype Z] [Nonempty Z] [LinearOrder (Design d n × M × S)]

def FreshBound (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M)
    (A : GHS5.Adversary u c (Design d n) M (Coins W n) (Body d n) S K Z)
    (g h D : ℕ) (δ₁ atom : ℝ) : Prop :=
  let P := scheme n sample encode decode
  let keys := setup sample n u
  ∃ ps : List CPA.Phase, ∀ (z : Coins W n) (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2),
    cca P keys z A false ≤ freshPrice sample encode A.screen.toCPA ps (g+h+D) L pos +
      failurePrice g D (u*δ₁) atom (tau u c S) + jointPrice atom g D (tau u c S) +
      ((u.choose 2 : ℝ) / Fintype.card (Mat d n n)) / 2

def SeededBound (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M)
    (A : Table W I R n → GHS5.Adversary u c (Design d n) M R (Body d n) S K Z)
    (g h D : ℕ) (δ₁ atom : ℝ) : Prop :=
    let P := fun T : Table W I R n => shortScheme sample encode decode T
    let keys := fun T : Table W I R n => shortKeys sample T u
    let ε : ℝ := 1 / Fintype.card R
    let ps := familySchedule A g h D
      let E := fun T => Compile.online (P T).enc (A T).screen.toCPA ps
      ∀ (z : R) (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2)
      (b : ℕ) (_ : onePass (fun T => (P T).enc) E b) (amp : Bool),
      mean (fun T => cca (P T) (keys T) z (A T) false) ≤
        seedPrice sample encode (fun T => (P T).enc) E (g+h+D) L pos amp b +
        failurePrice g D (u*δ₁) ε (tau u c S) + jointPrice ε g D (tau u c S) +
        ((u.choose 2 : ℝ) / Fintype.card (Mat d n n)) / 2 +
        (u * ((Fintype.card R).choose 2 : ℝ) * atom) / 2

theorem fresh_bound (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M)
    (A : GHS5.Adversary u c (Design d n) M (Coins W n) (Body d n) S K Z)
    (g h D : ℕ) (cap : A.Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card (Coins W n))
    (p : ℝ) (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p)
    (small : p ≤ 1) (δ₁ : ℝ) (correct : freshFailure n sample encode decode ≤ δ₁) :
    FreshBound sample encode decode A g h D δ₁ (p^(8*(n+8))) := by
  obtain ⟨ps,result⟩ := fresh_cca_to_lwe sample encode decode A g h D cap fit large
  refine ⟨ps,?_⟩
  intro z L pos size
  have lo : 0 ≤ p := ENNReal.toReal_nonneg.trans (bound 0)
  have avg := (fresh_failure (n:=n) sample encode decode u).trans
    (mul_le_mul_of_nonneg_left correct (Nat.cast_nonneg _))
  exact (result z _ _ avg (pow_nonneg lo _) (pow_le_one₀ lo small)
    (spreadOn n u sample encode decode p bound) L pos size).trans
    (add_le_add le_rfl (div_le_div_of_nonneg_right (setup_collision sample n u) (by norm_num)))

theorem seeded_bound (sample : W → Residue d)
    (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (A : Table W I R n → GHS5.Adversary u c (Design d n) M R (Body d n) S K Z)
    (g h D : ℕ) (cap : ∀ T, (A T).Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R)
    (p : ℝ) (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p)
    (δ₁ : ℝ) (correct : freshFailure n sample encode decode ≤ δ₁) :
    SeededBound sample encode decode A g h D δ₁ (p^(8*(n+8))) := by
  have avg := (seeded_failure (I:=I) (R:=R) (n:=n) sample encode decode u).trans
    (mul_le_mul_of_nonneg_left correct (Nat.cast_nonneg _))
  exact screened_cca_to_lwe sample encode decode A g h D cap fit large p bound _ avg

end
end Frodo.Security.GHSFrodo
