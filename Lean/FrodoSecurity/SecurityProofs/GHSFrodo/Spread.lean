import SecurityProofs.GHSFrodo.Setup
import SecurityProofs.Quantum.GHS5.Average

/-! Ciphertext point probabilities for the full-tape Frodo scheme.
Conditionally on each ephemeral secret row, the n + 8 independent errors
are translated by fixed offsets. No key-generation assumption is needed. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
open private joint_mass from SecurityProofs.GHSFrodo.Product
open scoped Classical
noncomputable section

private theorem injective_bound {A B : Type} (μ : PMF A) (f : A → B)
    (inj : Function.Injective f) (p : ℝ) (pos : 0 ≤ p) (h : ∀ a, (μ a).toReal ≤ p) (b : B) :
    ((μ.map f) b).toReal ≤ p := by
  rw [PMF.map_apply]
  by_cases hit : ∃ a, b = f a
  · obtain ⟨a,rfl⟩ := hit
    rw [tsum_eq_single a, ite_eq_left rfl]
    · exact h a
    · intro x hx
      exact ite_eq_right fun he => hx (inj he.symm)
  · push Not at hit
    simpa [hit] using pos

private theorem mixture_bound {A B : Type} (μ : PMF A) (ν : A → PMF B) (p : ℝ) (b : B)
    (h : ∀ a, (ν a b).toReal ≤ p) : ((μ.bind ν) b).toReal ≤ p := by
  have pos : 0 ≤ p := by
    obtain ⟨a,_⟩ := μ.support_nonempty
    exact ENNReal.toReal_nonneg.trans (h a)
  apply le_trans (ENNReal.toReal_mono ENNReal.ofReal_ne_top ?_) (ENNReal.toReal_ofReal pos).le
  rw [PMF.bind_apply]
  calc
    _ ≤ ∑' a, μ a * ENNReal.ofReal p := tsum_le_tsum fun a =>
      mul_le_mul_right (by
        simpa only [ENNReal.ofReal_toReal ((ν a).apply_ne_top b)] using ENNReal.ofReal_le_ofReal (h a)) _
    _ = _ := by rw [ENNReal.tsum_mul_right, PMF.tsum_coe, one_mul]

private theorem repeated_bound {A : Type} (μ : PMF A) (p : ℝ)
    (h : ∀ a, (μ a).toReal ≤ p) (k : ℕ) (v : Fin k → A) :
    (Hybrid.inds k (fun _ => μ) v).toReal ≤ p^k := by
  rw [Hybrid.inds_apply, ENNReal.toReal_prod]
  calc
    _ ≤ ∏ _i : Fin k, p := Finset.prod_le_prod₀
      (fun _ _ => ENNReal.toReal_nonneg) (fun i _ => h (v i))
    _ = _ := by simp

variable {d n : ℕ}

private theorem row_bound (χ : PMF (Residue d)) (X : Design d n) (p : ℝ)
    (h : ∀ a, (χ a).toReal ≤ p) (r : Row d n) :
    (lweRow χ X r).toReal ≤ p^(n+8) := by
  have pos : 0 ≤ p := ENNReal.toReal_nonneg.trans (h 0)
  unfold lweRow
  apply mixture_bound
  intro s
  let D := (noiseVec χ n).bind fun e => (noiseVec χ 8).map fun f => (e,f)
  let F : Vec d n × Vec d 8 → Row d n := fun z => rowFrom X s z.1 z.2
  have eq : ((noiseVec χ n).bind fun e => (noiseVec χ 8).map fun f => rowFrom X s e f) =
      D.map F := by
    simp only [D, PMF.map_bind, PMF.map_comp, Function.comp_def, F]
  rw [eq]
  have inj : Function.Injective F := by
    intro x y he
    apply Prod.ext
    · funext i
      exact add_left_cancel (congrFun (congrArg Prod.fst he) i)
    · funext i
      exact add_left_cancel (congrFun (congrArg Prod.snd he) i)
  apply injective_bound D F inj _ (pow_nonneg pos _)
  intro z
  unfold D
  rw [joint_mass, ENNReal.toReal_mul, pow_add]
  exact mul_le_mul (repeated_bound χ p h n z.1) (repeated_bound χ p h 8 z.2)
    ENNReal.toReal_nonneg (pow_nonneg pos n)

private theorem body_inj (m : Mat d 8 8) :
    Function.Injective (fun r : Raw d n => body r m) := by
  intro r s he
  funext i
  apply Prod.ext
  · exact congrFun (congrArg Body.B' he) i
  · funext j
    exact add_right_cancel (congrFun (congrFun (congrArg Body.C he) i) j)

private theorem uniform_hit {A B : Type} [Fintype A] [Nonempty A] (f : A → B) (b : B) :
    (((PMF.uniformOfFintype A).map f) b).toReal =
      ((Finset.univ.filter fun a => f a = b).card : ℝ) / Fintype.card A := by
  rw [PMF.map_apply, tsum_fintype]
  simp only [@eq_comm B b, ← Finset.sum_filter, PMF.uniformOfFintype_apply,
    Finset.sum_const, nsmul_eq_mul, ENNReal.toReal_mul, ENNReal.toReal_inv,
    ENNReal.toReal_natCast, div_eq_mul_inv]

/-- For any user and any message, the tallest ciphertext atom is at most
the single-coefficient cap raised to the number of fresh error entries. -/
theorem spreadOn {M W : Type} [Fintype W] [Nonempty W] (n u : ℕ)
    (sample : W → Residue d) (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (p : ℝ) (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p) :
    GHS5.SpreadOn (scheme n sample encode decode) (setup sample n u) (p ^ (8 * (n + 8))) := by
  intro ks _ i m ct
  rw [← uniform_hit]
  let X := GHS5.pub ks i
  let χ := (PMF.uniformOfFintype W).map sample
  have pos : 0 ≤ p := ENNReal.toReal_nonneg.trans (bound 0)
  have eq : (PMF.uniformOfFintype (Coins W n)).map (encrypt sample encode X m) =
      (rowLaw χ X).map (fun r => body r (encode m)) := by
    rw [← rowsOf_law sample X, PMF.map_comp]
    rfl
  change (((PMF.uniformOfFintype (Coins W n)).map (encrypt sample encode X m)) ct).toReal ≤ _
  rw [eq, Nat.mul_comm 8, pow_mul]
  exact injective_bound _ _ (body_inj (encode m)) _ (pow_nonneg (pow_nonneg pos _) _)
    (repeated_bound _ _ (row_bound χ X p bound) 8) ct

end
end Frodo.Security.GHSFrodo
