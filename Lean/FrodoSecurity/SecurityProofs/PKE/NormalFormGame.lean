import SecurityProofs.Shared.PMFLaws
import SecurityProofs.PKE.NormalForm
import SecurityProofs.Shared.Hybrid
import VCVio.CryptoFoundations.HardnessAssumptions.NoisyLearning
import ToMathlib.General

/-! Normal-form reduction for decision LWE. The input splits into a prefix of
t rows and m retained rows. Pivot selection observes only the prefix design. -/
namespace Frodo.Security.NormalGame
open Matrix
open PMFLaws (independent)
noncomputable section

private theorem map_congr_support (p : PMF α) (f g : α → β)
    (h : ∀ x ∈ p.support, f x = g x) : p.map f = p.map g := by
  classical
  ext y
  simp only [PMF.map_apply]
  apply tsum_congr
  intro x
  by_cases hx : p x = 0
  · simp [hx]
  · rw [h x hx]

/-- Distinct, design-selected positions of a fresh independent sample vector
have the product distribution on those coordinates. -/
theorem inds_select {n t : ℕ} (μ : Fin t → PMF α) (pick : Fin n ↪ Fin t) :
    (Hybrid.inds t μ).map (fun v => v ∘ pick) = Hybrid.inds n (fun i => μ (pick i)) := by
  induction n generalizing μ with
  | zero =>
    have he : (fun v : Fin t → α => v ∘ pick) = Function.const _ Fin.elim0 := by
      funext v i; exact i.elim0
    rw [he, PMF.map_const, Hybrid.inds]
  | succ n ih =>
    let tail := (Fin.succEmb n).trans pick
    rw [← Hybrid.draw_at t μ (pick 0), PMF.map_bind, Hybrid.inds]
    apply congrArg ((μ (pick 0)).bind)
    funext x
    let ν := Function.update μ (pick 0) (PMF.pure x)
    have hup : (fun i => ν (tail i)) = fun i => μ (pick i.succ) := by
      funext i
      exact Function.update_of_ne (pick.injective.ne (Fin.succ_ne_zero i)) _ _
    have hre := ih ν tail
    rw [hup] at hre
    rw [← hre, PMF.map_comp]
    apply map_congr_support
    intro v hv
    have hcoord : v (pick 0) ∈ (ν (pick 0)).support := by
      intro hn
      apply hv
      rw [Hybrid.inds_apply]
      exact Finset.prod_eq_zero (Finset.mem_univ (pick 0)) hn
    have hx : v (pick 0) = x := by
      simpa only [ν, Function.update_self, PMF.mem_support_pure_iff] using hcoord
    funext i
    exact Fin.cases hx (fun _ => rfl) i

variable {R : Type} [CommRing R] [Fintype R]
abbrev Mtx (R : Type) (r c : ℕ) := Matrix (Fin r) (Fin c) R
abbrev Col (R : Type) (n : ℕ) := Fin n → R

/-- Data and two-sided inverse for the rows selected using only the design. -/
structure Pivot {n t : ℕ} (Y : Mtx R t n) where
  pick : Fin n ↪ Fin t
  H : Mtx R n n
  left_inv : H * Y.submatrix pick id = 1
  right_inv : Y.submatrix pick id * H = 1

abbrev Selector (R : Type) [CommRing R] (n t : ℕ) :=
  (Y : Mtx R t n) → Option (Pivot Y)

def flat (α : Type) [Fintype α] [Nonempty α] : PMF α := PMF.uniformOfFintype α

def noise (χ : PMF R) (n : ℕ) := Hybrid.inds n (fun _ => χ)

private theorem bind_equiv {α : Type} [Fintype α] [Nonempty α] (p : α ≃ α)
    (f : α → PMF β) : (flat α).bind (f ∘ p) = (flat α).bind f := by
  classical
  have hp : (flat α).map p = flat α := by
    ext y
    rw [PMF.map_apply, tsum_eq_single (p.symm y)]
    · simp [flat, PMF.uniformOfFintype_apply]
    · intro i hi
      have h : y ≠ p i := fun he => hi (p.injective (by simp [←he]))
      simp [h]
  rw [← PMF.bind_map, hp]

private theorem flat_pair {α β : Type} [Fintype α] [Fintype β] [Nonempty α] [Nonempty β] :
    flat (α × β) = independent (flat α) (flat β) := PMFLaws.uniform_product

/-- Instantiate VCVio's generic noisy-learning problem with Frodo's
normal-form law. The secret and error coefficients have the same law χ. -/
def normalProblem {n m : ℕ} (χ : PMF R) : NoisyLearning.Problem PMF (Mtx R m n) (Col R n) (Col R m) where
  sampleChallenge := flat _
  sampleSecret := noise χ n
  sampleError := noise χ m
  noiseless := fun s A => A *ᵥ s
  sampleUniform := flat _

def normalReal {n m : ℕ} (χ : PMF R) (test : Mtx R m n × Col R m → PMF Bool) :=
  NoisyLearning.realExperiment (normalProblem χ) test

def normalIdeal {n m : ℕ} (test : Mtx R m n × Col R m → PMF Bool) :=
  NoisyLearning.randomExperiment (normalProblem (PMF.pure (0 : R))) test

/-- Exact compatibility with the former sampler, by commuting independent draws. -/
theorem normalReal_eq {n m : ℕ} (χ : PMF R) (test : Mtx R m n × Col R m → PMF Bool) :
    normalReal χ test = (noise χ n).bind fun s => (flat (Mtx R m n)).bind fun A =>
      (noise χ m).bind fun e => test (A, A *ᵥ s + e) := by
  change ((flat (Mtx R m n)).bind fun A => (noise χ n).bind fun s =>
      (noise χ m).bind fun e => PMF.pure (A, A *ᵥ s + e)).bind test = _
  simp only [PMF.bind_bind, PMF.pure_bind]
  exact PMF.bind_comm _ _ _

theorem normalIdeal_eq {n m : ℕ} (test : Mtx R m n × Col R m → PMF Bool) :
    normalIdeal test = (flat (Mtx R m n × Col R m)).bind test := by
  rw [flat_pair]
  change ((flat (Mtx R m n)).bind fun A => (flat (Col R m)).bind fun y =>
    PMF.pure (A, y)).bind test = (independent (flat _) (flat _)).bind test
  simp only [independent, PMF.bind_bind, PMF.bind_map, PMF.pure_bind]
  rfl

/-- The distinguisher's single call to the normal-form test on a valid pivot. -/
def runPivot {n m t : ℕ} {Y : Mtx R t n} (p : Pivot Y) (b₀ : Col R t)
    (test : Mtx R m n × Col R m → PMF Bool) (z : Mtx R m n × Col R m) :=
  test (-(z.1 * p.H), z.2 - (z.1 * p.H) *ᵥ (b₀ ∘ p.pick))

def reduce {n m t : ℕ} (choose : Selector R n t) (test : Mtx R m n × Col R m → PMF Bool)
    (Y : Mtx R t n) (b₀ : Col R t) (z : Mtx R m n × Col R m) : PMF Bool :=
  match choose Y with
  | none => PMF.pure false
  | some p => runPivot p b₀ test z

/-- VCVio's noisy-learning kernel with a uniform secret shared by the design
prefix and remaining rows. Both error blocks are independent given the secret. -/
def sourceProblem {n m t : ℕ} (χ : PMF R) :
    NoisyLearning.Problem PMF (Mtx R t n × Mtx R m n) (Col R n) (Col R t × Col R m) where
  sampleChallenge := independent (flat _) (flat _)
  sampleSecret := flat _
  sampleError := independent (noise χ t) (noise χ m)
  noiseless := fun s design => (design.1 *ᵥ s, design.2 *ᵥ s)
  sampleUniform := independent (flat _) (flat _)

private def sourceTest {n m t : ℕ} (B : Mtx R t n → Col R t → Mtx R m n × Col R m → PMF Bool) :
    (Mtx R t n × Mtx R m n) × (Col R t × Col R m) → PMF Bool :=
  fun z => B z.1.1 z.2.1 (z.1.2, z.2.2)

def sourceReal {n m t : ℕ} (χ : PMF R)
    (B : Mtx R t n → Col R t → Mtx R m n × Col R m → PMF Bool) :=
  NoisyLearning.realExperiment (sourceProblem χ) (sourceTest B)

def sourceIdeal {n m t : ℕ}
    (B : Mtx R t n → Col R t → Mtx R m n × Col R m → PMF Bool) :=
  NoisyLearning.randomExperiment (sourceProblem (PMF.pure (0 : R))) (sourceTest B)

/-- The two-block adapter preserves the original source experiment, including
its common secret. This only swaps independent samples. -/
theorem sourceReal_eq {n m t : ℕ} (χ : PMF R)
    (B : Mtx R t n → Col R t → Mtx R m n × Col R m → PMF Bool) :
    sourceReal χ B = (flat (Mtx R t n)).bind fun Y => (flat (Col R n)).bind fun s =>
      (noise χ t).bind fun e₀ => (flat (Mtx R m n)).bind fun X =>
        (noise χ m).bind fun e => B Y (Y *ᵥ s + e₀) (X, X *ᵥ s + e) := by
  change ((independent (flat (Mtx R t n)) (flat (Mtx R m n))).bind fun design =>
    (flat (Col R n)).bind fun s => (independent (noise χ t) (noise χ m)).bind fun e =>
      PMF.pure (design, (design.1 *ᵥ s, design.2 *ᵥ s) + e)).bind (sourceTest B) = _
  simp only [sourceTest, independent, PMF.bind_bind, PMF.bind_map, Function.comp_apply, PMF.pure_bind]
  apply congrArg ((flat (Mtx R t n)).bind)
  funext Y
  rw [PMF.bind_comm (flat (Mtx R m n)) (flat (Col R n))]
  apply congrArg ((flat (Col R n)).bind)
  funext s
  exact PMF.bind_comm _ _ _

theorem sourceIdeal_eq {n m t : ℕ}
    (B : Mtx R t n → Col R t → Mtx R m n × Col R m → PMF Bool) :
    sourceIdeal B = (flat (Mtx R t n)).bind fun Y => (flat (Col R t)).bind fun b₀ =>
      (flat (Mtx R m n × Col R m)).bind (B Y b₀) := by
  rw [flat_pair]
  change ((independent (flat (Mtx R t n)) (flat (Mtx R m n))).bind fun design =>
    (independent (flat (Col R t)) (flat (Col R m))).bind fun y =>
      PMF.pure (design, y)).bind (sourceTest B) = _
  simp only [sourceTest, independent, PMF.bind_bind, PMF.bind_map, Function.comp_apply, PMF.pure_bind]
  apply congrArg ((flat (Mtx R t n)).bind)
  funext Y
  exact PMF.bind_comm _ _ _

private theorem pivot_real {n m t : ℕ} (χ : PMF R) (Y : Mtx R t n) (p : Pivot Y)
    (s : Col R n) (test : Mtx R m n × Col R m → PMF Bool) :
    ((noise χ t).bind fun e₀ => (flat (Mtx R m n)).bind fun X =>
      (noise χ m).bind fun e => runPivot p (Y *ᵥ s + e₀) test (X, X *ᵥ s + e)) =
      normalReal χ test := by
  let Z := NormalForm.pivotDesignEquiv (m := Fin m) _ _ p.left_inv p.right_inv
  let cont := fun sec : Col R n => (flat (Mtx R m n)).bind fun X =>
    (noise χ m).bind fun e => test (X, X *ᵥ sec + e)
  have block (e₀ : Col R t) :
      ((flat (Mtx R m n)).bind fun X =>
        (noise χ m).bind fun e => runPivot p (Y *ᵥ s + e₀) test (X, X *ᵥ s + e)) =
        cont (e₀ ∘ p.pick) := by
    unfold cont
    rw [← bind_equiv Z (fun X => (noise χ m).bind fun e =>
      test (X, X *ᵥ (e₀ ∘ p.pick) + e))]
    apply congrArg ((flat (Mtx R m n)).bind)
    funext X
    apply congrArg ((noise χ m).bind)
    funext e
    apply congrArg test
    refine Prod.ext ?_ ?_
    · rfl
    exact NormalForm.real_pivot (Y.submatrix p.pick id) p.H p.left_inv X s (e₀ ∘ p.pick) e
  rw [normalReal_eq]
  simp_rw [block]
  have pickLaw := inds_select (fun _ : Fin t => χ) p.pick
  change (noise χ t).bind (cont ∘ fun e₀ => e₀ ∘ p.pick) = (noise χ n).bind cont
  rw [← PMF.bind_map]
  exact congrArg (fun z => z.bind cont) pickLaw

private theorem pivot_ideal {n m t : ℕ} (Y : Mtx R t n) (p : Pivot Y)
    (b₀ : Col R t) (test : Mtx R m n × Col R m → PMF Bool) :
    (flat (Mtx R m n × Col R m)).bind (runPivot p b₀ test) = normalIdeal test := by
  rw [normalIdeal_eq]
  exact bind_equiv (NormalForm.nullPivotEquiv _ _ p.left_inv p.right_inv (b₀ ∘ p.pick)) test

def acceptIfPivot {n t : ℕ} (choose : Selector R n t) (target : PMF Bool) : PMF Bool :=
  (flat (Mtx R t n)).bind fun Y => if (choose Y).isSome then target else PMF.pure false

theorem sourceReal_reduce {n m t : ℕ} (χ : PMF R) (choose : Selector R n t)
    (test : Mtx R m n × Col R m → PMF Bool) :
    sourceReal χ (reduce choose test) = acceptIfPivot choose (normalReal χ test) := by
  rw [sourceReal_eq]
  apply congrArg ((flat (Mtx R t n)).bind)
  funext Y
  cases hy : choose Y with
  | none => simp [reduce, hy, Option.isSome]
  | some p =>
    simp only [reduce, hy, Option.isSome_some, if_true]
    simp_rw [pivot_real χ Y p]
    exact PMF.bind_const .. 

theorem sourceIdeal_reduce {n m t : ℕ} (choose : Selector R n t)
    (test : Mtx R m n × Col R m → PMF Bool) :
    sourceIdeal (reduce choose test) = acceptIfPivot choose (normalIdeal test) := by
  rw [sourceIdeal_eq]
  apply congrArg ((flat (Mtx R t n)).bind)
  funext Y
  cases hy : choose Y with
  | none => simp +unfoldPartialApp [reduce, hy, Option.isSome]
  | some p =>
    simp +unfoldPartialApp only [reduce, hy, Option.isSome_some, if_true]
    change ((flat (Col R t)).bind fun b₀ =>
      (flat (Mtx R m n × Col R m)).bind (runPivot p b₀ test)) = normalIdeal test
    simp_rw [pivot_ideal]
    exact PMF.bind_const ..

/-- Number of failing designs, counted under the uniform distribution. -/
def bad {n t : ℕ} (choose : Selector R n t) : Finset (Mtx R t n) :=
  Finset.univ.filter fun Y => (choose Y).isNone

def abort {n t : ℕ} (choose : Selector R n t) : ℝ :=
  (bad choose).card / (Fintype.card (Mtx R t n) : ℝ)

private theorem win_accept {n t : ℕ} (choose : Selector R n t) (target : PMF Bool) :
    Hybrid.win (acceptIfPivot choose target) = (1 - abort choose) * Hybrid.win target := by
  classical
  let A := Mtx R t n
  let good := Finset.univ.filter fun Y => (choose Y).isSome
  have pos : 0 < (Fintype.card A : ℝ) := by exact_mod_cast Fintype.card_pos
  have split : good.card + (bad choose).card = Fintype.card A := by
    convert Finset.card_filter_add_card_filter_not (s := (Finset.univ : Finset A))
      (fun Y => (choose Y).isSome = true) using 1
    · congr 2
      ext Y
      cases h : choose Y <;> simp [bad, h]
    · rfl
  have hreal : (good.card : ℝ) + (bad choose).card = Fintype.card A := by exact_mod_cast split
  unfold Hybrid.win acceptIfPivot
  rw [PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · have term (i : Mtx R t n) :
        ((flat (Mtx R t n) i) * ((if (choose i).isSome then target else PMF.pure false) true)).toReal =
          if (choose i).isSome then (Fintype.card A : ℝ)⁻¹ * (target true).toReal else 0 := by
        cases hi : choose i <;> simp [hi, flat, A, PMF.uniformOfFintype_apply, PMF.pure_apply, ENNReal.toReal_mul]
    rw [Finset.sum_congr rfl (fun i _ => term i), Finset.sum_ite]
    simp only [Finset.sum_const, Finset.sum_const_zero, add_zero, nsmul_eq_mul, mul_zero]
    change good.card * ((Fintype.card A : ℝ)⁻¹ * (target true).toReal) =
      (1 - (bad choose).card / (Fintype.card A : ℝ)) * (target true).toReal
    have hg : (good.card : ℝ) = (Fintype.card A : ℝ) - (bad choose).card := by linarith
    rw [← mul_assoc, hg, sub_mul, mul_inv_cancel₀ (ne_of_gt pos), div_eq_mul_inv]
  · intro i _
    exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- Real–ideal distinguishing under normal-form LWE costs at most the abort
probability when reduced to a single uniform-secret LWE sample collection. -/
theorem reduction_bound {n m t : ℕ} (χ : PMF R) (choose : Selector R n t)
    (test : Mtx R m n × Col R m → PMF Bool) :
    |Hybrid.win (normalReal χ test) - Hybrid.win (normalIdeal test)| ≤
      |Hybrid.win (sourceReal χ (reduce choose test)) -
       Hybrid.win (sourceIdeal (reduce choose test))| + abort choose := by
  rw [sourceReal_reduce, sourceIdeal_reduce, win_accept, win_accept, ← mul_sub, abs_mul]
  let x := Hybrid.win (normalReal χ test)
  let y := Hybrid.win (normalIdeal test)
  have prob (p : PMF Bool) : 0 ≤ Hybrid.win p ∧ Hybrid.win p ≤ 1 :=
    ⟨ENNReal.toReal_nonneg, (ENNReal.toReal_le_toReal (p.apply_ne_top _) ENNReal.one_ne_top).mpr
      (p.coe_le_one true) |> (by simpa [Hybrid.win] using ·)⟩
  have h₁ : |x-y| ≤ 1 := by
    obtain ⟨x₀,x₁⟩ := prob (normalReal χ test)
    obtain ⟨y₀,y₁⟩ := prob (normalIdeal test)
    exact abs_le.mpr ⟨by dsimp [x,y]; linarith, by dsimp [x,y]; linarith⟩
  have hab : 0 ≤ abort choose := by unfold abort; positivity
  change |x-y| ≤ |1 - abort choose| * |x-y| + abort choose
  calc
    _ = (1 - abort choose) * |x-y| + abort choose * |x-y| := by ring
    _ ≤ |1 - abort choose| * |x-y| + abort choose :=
      add_le_add (mul_le_mul_of_nonneg_right (le_abs_self _) (abs_nonneg _))
        (by exact (mul_le_mul_of_nonneg_left h₁ hab).trans_eq (mul_one _))

end
end Frodo.Security.NormalGame
