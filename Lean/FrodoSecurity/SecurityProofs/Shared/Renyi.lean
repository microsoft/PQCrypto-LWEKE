import Mathlib.Analysis.MeanInequalities
import Mathlib.Analysis.Normed.Ring.InfiniteSum
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

/-! # Rényi substitution for a bounded sample tape

Definition 24 and Appendix C, Lemma 3 of Glabush et al. Both discrete laws may have infinite support.
Assume P is absolutely continuous with respect to Q and its Rényi moment is finite. The event can have its own independent coins:
`win x` is its conditional success probability given the whole tape x.
A program using at most s draws can discard an unused suffix of this tape.
-/
namespace Frodo.Security.Renyi
open scoped BigOperators
noncomputable section

variable {X : Type*}

/-- Likelihood-ratio moment on the support of P. Q is not renormalized there. -/
def moment (S : Finset X) (P Q : X → ℝ) (a : ℝ) : ℝ :=
  ∑ x ∈ S, Q x * (P x / Q x) ^ a

/-- The logarithmic Rényi convention of the paper. -/
def divergence (S : Finset X) (P Q : X → ℝ) (a : ℝ) : ℝ :=
  Real.log (moment S P Q a) / (a - 1)

theorem moment_eq_paper_sum (S : Finset X) (P Q : X → ℝ) (a : ℝ)
    (hp : ∀ x ∈ S, 0 < P x) (hq : ∀ x ∈ S, 0 < Q x) :
    moment S P Q a = ∑ x ∈ S, P x * (P x / Q x) ^ (a - 1) := by
  apply Finset.sum_congr rfl
  intro x hx
  have hr : 0 < P x / Q x := div_pos (hp x hx) (hq x hx)
  have hid : Q x * (P x / Q x) = P x := by field_simp [(hq x hx).ne']
  rw [show a = 1 + (a - 1) by ring, Real.rpow_add hr, Real.rpow_one]
  rw [← mul_assoc, hid]
  congr 2
  ring

/-- Sequences of s independently drawn noise samples. -/
def tapeMass (s : ℕ) (μ : X → ℝ) (x : Fin s → X) : ℝ := ∏ i, μ (x i)

def tapes (S : Finset X) (s : ℕ) : Finset (Fin s → X) :=
  Fintype.piFinset (fun _ => S)

private theorem finset_prod_rpow {ι : Type*} (s : Finset ι) (f : ι → ℝ)
    (hf : ∀ i ∈ s, 0 ≤ f i) (r : ℝ) :
    (∏ i ∈ s, f i) ^ r = ∏ i ∈ s, (f i) ^ r := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | insert a s ha ih =>
    rw [Finset.prod_insert ha, Finset.prod_insert ha,
      Real.mul_rpow (hf a (Finset.mem_insert_self a s))
        (Finset.prod_nonneg fun i hi => hf i (Finset.mem_insert_of_mem hi)),
      ih (fun i hi => hf i (Finset.mem_insert_of_mem hi))]

theorem moment_tensor (S : Finset X) (s : ℕ) (P Q : X → ℝ) (a : ℝ)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x) :
    (∑ x ∈ tapes S s, tapeMass s Q x * (tapeMass s (fun y => P y / Q y) x) ^ a)
      = moment S P Q a ^ s := by
  classical
  unfold tapeMass
  calc
    _ = ∑ x ∈ tapes S s, ∏ i, Q (x i) * (P (x i) / Q (x i)) ^ a := by
      apply Finset.sum_congr rfl
      intro x _
      rw [finset_prod_rpow _ _ (fun i _ => div_nonneg (hp (x i)) (hq (x i))) a,
        ← Finset.prod_mul_distrib]
    _ = _ := (Finset.sum_pow' S (fun y => Q y * (P y / Q y) ^ a) s).symm

/-- Weighted Hölder on the P-supported tape, with win in [0,1].
The likelihood moment factorizes exactly over independent draws. -/
theorem tape_holder (S : Finset X) (s : ℕ) (P Q : X → ℝ) (a : ℝ)
    (ha : 1 < a) (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hac : ∀ x ∈ S, Q x = 0 → P x = 0)
    (win : (Fin s → X) → ℝ) (hw : ∀ x, 0 ≤ win x) (hw1 : ∀ x, win x ≤ 1) :
    (∑ x ∈ tapes S s, tapeMass s P x * win x) ≤
      (∑ x ∈ tapes S s, tapeMass s Q x * win x) ^ (1 - a⁻¹) *
        (moment S P Q a ^ s) ^ a⁻¹ := by
  classical
  let R := fun x : Fin s → X => tapeMass s (fun y => P y / Q y) x
  have hR (x : Fin s → X) : 0 ≤ R x :=
    Finset.prod_nonneg (fun i _ => div_nonneg (hp (x i)) (hq (x i)))
  have hQ (x : Fin s → X) : 0 ≤ tapeMass s Q x :=
    Finset.prod_nonneg (fun i _ => hq (x i))
  have recover (x : Fin s → X) (hx : x ∈ tapes S s) :
      tapeMass s Q x * R x = tapeMass s P x := by
    dsimp [R, tapeMass]
    rw [← Finset.prod_mul_distrib]
    apply Finset.prod_congr rfl
    intro i _
    by_cases hz : Q (x i) = 0
    · simp [hz, hac _ (Fintype.mem_piFinset.mp hx i) hz]
    · field_simp
  have hM : (∑ x ∈ tapes S s, (tapeMass s Q x * win x) * R x ^ a)
      ≤ moment S P Q a ^ s := by
    rw [← moment_tensor S s P Q a hp hq]
    apply Finset.sum_le_sum
    intro x _
    exact mul_le_mul_of_nonneg_right
      (mul_le_of_le_one_right (hQ x) (hw1 x)) (Real.rpow_nonneg (hR x) a)
  calc
    _ = ∑ x ∈ tapes S s, (tapeMass s Q x * win x) * R x := by
      apply Finset.sum_congr rfl
      intro x hx
      rw [mul_right_comm, recover x hx]
    _ ≤ _ := (Real.inner_le_weight_mul_Lp_of_nonneg (tapes S s) ha.le
        (fun x => tapeMass s Q x * win x) R (fun x => mul_nonneg (hQ x) (hw x)) hR).trans
      (mul_le_mul_of_nonneg_left (Real.rpow_le_rpow
        (Finset.sum_nonneg (fun x _ => mul_nonneg (mul_nonneg (hQ x) (hw x))
          (Real.rpow_nonneg (hR x) a))) hM (by positivity))
        (Real.rpow_nonneg (Finset.sum_nonneg (fun x _ => mul_nonneg (hQ x) (hw x))) _))

/-- Single-sample likelihood moment, summing over the complete discrete alphabet. -/
def fullMoment (P Q : X → ℝ) (a : ℝ) : ℝ := ∑' x, Q x * (P x / Q x) ^ a

def fullDivergence (P Q : X → ℝ) (a : ℝ) : ℝ :=
  Real.log (fullMoment P Q a) / (a - 1)

theorem fullMoment_eq_paper (P Q : X → ℝ) (a : ℝ) (ha : 1 < a)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hac : ∀ x, Q x = 0 → P x = 0) :
    fullMoment P Q a = ∑' x, P x * (P x / Q x) ^ (a - 1) := by
  unfold fullMoment
  apply tsum_congr
  intro x
  by_cases h : P x = 0
  · simp [h, Real.zero_rpow (ne_of_gt (lt_trans zero_lt_one ha))]
  · have hqx : 0 < Q x := lt_of_le_of_ne (hq x) (fun hz => h (hac _ hz.symm))
    have hr : 0 < P x / Q x := div_pos (lt_of_le_of_ne (hp x) (Ne.symm h)) hqx
    have hid : Q x * (P x / Q x) = P x := by field_simp [hqx.ne']
    calc
      _ = Q x * ((P x / Q x) * (P x / Q x) ^ (a - 1)) := by
        have h := Real.rpow_add hr 1 (a - 1)
        rw [show 1 + (a-1) = a by ring, Real.rpow_one] at h
        rw [h]
      _ = _ := by rw [← mul_assoc, hid]

/-- Equation (6) for summable discrete laws, allowing both supports to be
infinite. Absolute continuity is pointwise; finite moment is the nonvacuous
case of the Rényi bound. The proof exhausts tape space by finite subsets and
uses exact tensorization on each finite coordinate alphabet. -/
theorem countable_substitution (s : ℕ) (P Q : X → ℝ) (a : ℝ)
    (ha : 1 < a) (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hac : ∀ x, Q x = 0 → P x = 0)
    (hsum : Summable (fun x => Q x * (P x / Q x) ^ a))
    (hm : 0 < fullMoment P Q a)
    (win : (Fin s → X) → ℝ) (hw : ∀ x, 0 ≤ win x) (hw1 : ∀ x, win x ≤ 1)
    (hPs : Summable (fun x => tapeMass s P x * win x))
    (hQs : Summable (fun x => tapeMass s Q x * win x)) :
    (∑' x, tapeMass s P x * win x) ≤
      ((∑' x, tapeMass s Q x * win x) *
        Real.exp ((s : ℝ) * fullDivergence P Q a)) ^ (1 - 1/a) := by
  classical
  have nn (μ : X → ℝ) (hμ : ∀ x, 0 ≤ μ x) (x : Fin s → X) :
      0 ≤ tapeMass s μ x * win x :=
    mul_nonneg (Finset.prod_nonneg (fun i _ => hμ (x i))) (hw x)
  have nM (x : X) : 0 ≤ Q x * (P x / Q x) ^ a :=
    mul_nonneg (hq x) (Real.rpow_nonneg (div_nonneg (hp x) (hq x)) _)
  have hlog : (fullMoment P Q a ^ s) ^ a⁻¹ =
      (Real.exp ((s : ℝ) * fullDivergence P Q a)) ^ (1 - a⁻¹) := by
    rw [Real.rpow_def_of_pos (pow_pos hm s), Real.log_pow,
        Real.rpow_def_of_pos (Real.exp_pos _), Real.log_exp]
    apply congrArg Real.exp
    unfold fullDivergence
    field_simp [ne_of_gt (lt_trans zero_lt_one ha), ne_of_gt (sub_pos.mpr ha)]
  have hpow : 0 ≤ 1 - a⁻¹ := sub_nonneg.mpr (inv_le_one_of_one_le₀ ha.le)
  rw [one_div, Real.mul_rpow (tsum_nonneg (nn Q hq)) (Real.exp_pos _).le, ← hlog]
  apply hPs.tsum_le_of_sum_le
  intro t
  let S := t.biUnion (fun (x : Fin s → X) => Finset.univ.image x)
  have hsub : t ⊆ tapes S s := by
    intro x hx
    apply Fintype.mem_piFinset.mpr
    intro i
    exact Finset.mem_biUnion.mpr ⟨x, hx, Finset.mem_image.mpr ⟨i, Finset.mem_univ _, rfl⟩⟩
  have hbQ := hQs.sum_le_tsum (tapes S s) (fun x _ => nn Q hq x)
  have hbM : moment S P Q a ≤ fullMoment P Q a :=
    hsum.sum_le_tsum S (fun x _ => nM x)
  have hMnn : 0 ≤ moment S P Q a := Finset.sum_nonneg (fun x _ => nM x)
  exact (Finset.sum_le_sum_of_subset_of_nonneg hsub (fun x _ _ => nn P hp x)).trans
    ((tape_holder S s P Q a ha hp hq (fun x _ => hac x) win hw hw1).trans
      (mul_le_mul
        (Real.rpow_le_rpow (Finset.sum_nonneg (fun x _ => nn Q hq x)) hbQ hpow)
        (Real.rpow_le_rpow (pow_nonneg hMnn s) (pow_le_pow_left₀ hMnn hbM s)
          (inv_nonneg.mpr (le_of_lt (lt_trans zero_lt_one ha))))
        (Real.rpow_nonneg (pow_nonneg hMnn s) _)
        (Real.rpow_nonneg (tsum_nonneg (nn Q hq)) _)))

/-- The total mass of the s-fold independent product of a nonnegative law. -/
theorem hasSum_tapeMass (s : ℕ) {μ : X → ℝ} {m : ℝ} (hn : ∀ x, 0 ≤ μ x)
    (hlaw : HasSum μ m) : HasSum (tapeMass s μ) (m^s) := by
  classical
  induction s with
  | zero =>
    have hzero : tapeMass 0 μ = fun _ => 1 := by funext x; simp [tapeMass]
    rw [hzero, pow_zero]
    simp
  | succ s ih =>
    have pair := hlaw.mul ih (hlaw.summable.mul_of_nonneg ih.summable hn
      (fun x => Finset.prod_nonneg (fun (i : Fin s) _ => hn (x i))))
    rw [pow_succ']
    apply (Fin.consEquiv (fun _ : Fin (s+1) => X)).hasSum_iff.mp
    convert pair using 1
    funext x
    simp [Function.comp_def, tapeMass, Fin.prod_univ_succ, Fin.consEquiv]

/-- Exact moment tensorization on countably supported laws. -/
theorem fullMoment_tensor (s : ℕ) (P Q : X → ℝ) (a : ℝ)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a)) :
    fullMoment (tapeMass s P) (tapeMass s Q) a = (fullMoment P Q a)^s := by
  have h := (hasSum_tapeMass s (fun x => mul_nonneg (hq x)
    (Real.rpow_nonneg (div_nonneg (hp x) (hq x)) a)) hm.hasSum).tsum_eq
  unfold fullMoment
  convert h using 1
  apply tsum_congr
  intro x
  unfold tapeMass
  rw [← Finset.prod_div_distrib, finset_prod_rpow _ _ (fun i _ => div_nonneg (hp (x i)) (hq (x i))) a,
      ← Finset.prod_mul_distrib]

/-- Additivity of the logarithmic divergence over independent coordinates. -/
theorem fullDivergence_tensor (s : ℕ) (P Q : X → ℝ) (a : ℝ)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a)) :
    fullDivergence (tapeMass s P) (tapeMass s Q) a = (s:ℝ) * fullDivergence P Q a := by
  unfold fullDivergence
  rw [fullMoment_tensor s P Q a hp hq hm, Real.log_pow]
  ring

/-- A bounded success kernel integrated against an independent normalized
sample tape is summable, also when the alphabet has infinite support. -/
theorem summable_tape_win (s : ℕ) (μ : X → ℝ) (hn : ∀ x, 0 ≤ μ x)
    (hlaw : HasSum μ 1) (win : (Fin s → X) → ℝ)
    (hw : ∀ x, 0 ≤ win x) (hw1 : ∀ x, win x ≤ 1) :
    Summable (fun x => tapeMass s μ x * win x) := by
  have hh := (hasSum_tapeMass s hn hlaw).summable
  have nonneg (x : Fin s → X) : 0 ≤ tapeMass s μ x :=
    Finset.prod_nonneg (fun i _ => hn (x i))
  exact Summable.of_nonneg_of_le (fun x => mul_nonneg (nonneg x) (hw x))
    (fun x => mul_le_of_le_one_right (nonneg x) (hw1 x)) hh

/-- Lemma 3 for normalized discrete laws. The only integrability hypothesis
beyond normalization is the finite Rényi moment. All other game randomness
is already averaged in the arbitrary conditional kernel win. -/
theorem lemma3 (s : ℕ) (P Q : X → ℝ) (a : ℝ) (ha : 1 < a)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hP : HasSum P 1) (hQ : HasSum Q 1) (hac : ∀ x, Q x = 0 → P x = 0)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a))
    (win : (Fin s → X) → ℝ) (hw : ∀ x, 0 ≤ win x) (hw1 : ∀ x, win x ≤ 1) :
    (∑' x, tapeMass s P x * win x) ≤
      ((∑' x, tapeMass s Q x * win x) *
        Real.exp ((s : ℝ) * fullDivergence P Q a)) ^ (1 - 1/a) := by
  classical
  have hex : ∃ x, 0 < P x := by
    by_contra! hn
    have hz (x : X) : P x = 0 := le_antisymm (hn x) (hp x)
    simpa [hz] using hP.tsum_eq
  obtain ⟨z, hz⟩ := hex
  have hqz : 0 < Q z := lt_of_le_of_ne (hq z) (fun he => hz.ne' (hac z he.symm))
  have hpos : 0 < fullMoment P Q a := hm.tsum_pos
    (fun x => mul_nonneg (hq x) (Real.rpow_nonneg (div_nonneg (hp x) (hq x)) a))
    z (mul_pos hqz (Real.rpow_pos_of_pos (div_pos hz hqz) a))
  exact countable_substitution s P Q a ha hp hq hac hm hpos win hw hw1
    (summable_tape_win s P hp hP win hw hw1) (summable_tape_win s Q hq hQ win hw hw1)

end
end Frodo.Security.Renyi
