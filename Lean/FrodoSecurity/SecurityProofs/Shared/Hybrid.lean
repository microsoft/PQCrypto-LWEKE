import Mathlib.Probability.ProbabilityMassFunction.Constructions
import Mathlib.Data.Fin.Tuple.Basic
import Mathlib.Data.Finset.Max
import Mathlib.Algebra.BigOperators.Fin
import ToMathlib.General
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

/-! Independent samples with a common public design and the one-coordinate
hybrid reduction. Each side samples the design once and retains it for all
coordinates. The distinguisher may use the design, the supplied coordinate,
and fresh samples from both conditional distributions. -/

namespace Frodo.Security.Hybrid

noncomputable section

variable {α β ι : Type*}

/-- Sample coordinates independently, in increasing index order. -/
def inds : (k : ℕ) → (Fin k → PMF α) → PMF (Fin k → α)
  | 0, _ => PMF.pure Fin.elim0
  | k + 1, μ => (μ 0).bind fun x => (inds k (fun i => μ i.succ)).map (Fin.cons x)

/-- The mass function of independent coordinates factors exactly. -/
theorem inds_apply (k : ℕ) (μ : Fin k → PMF α) (x : Fin k → α) :
    inds k μ x = ∏ i, μ i (x i) := by
  classical
  induction k with
  | zero =>
    have eq : (Fin.elim0 : Fin 0 → α) = x := funext (fun i => i.elim0)
    simp [inds, eq]
  | succ k ih =>
    rw [inds, PMF.bind_apply, tsum_eq_single (x 0), Fin.prod_univ_succ]
    · rw [PMF.map_apply, tsum_eq_single (Fin.tail x), if_pos (Fin.cons_self_tail x).symm]
      · rw [ih]; rfl
      · intro y hy
        apply if_neg
        intro he
        exact hy (congrArg Fin.tail he).symm
    · intro a ha
      rw [PMF.map_apply]
      have hn (y : Fin k → α) : x ≠ Fin.cons a y := fun he => ha (congrFun he 0).symm
      simp [hn]

/-- A tuple of independent uniform draws is itself uniform on the whole tuple space. -/
theorem inds_uniform (k : ℕ) [Fintype α] [Nonempty α] :
    inds k (fun _ => PMF.uniformOfFintype α) = PMF.uniformOfFintype (Fin k → α) := by
  ext x
  rw [inds_apply]
  simp [PMF.uniformOfFintype_apply, Fintype.card_fun, ENNReal.inv_pow]

/-- Coordinatewise deterministic operations commute with independent sampling. -/
theorem inds_map (k : ℕ) (μ : Fin k → PMF α) (f : Fin k → α → β) :
    (inds k μ).map (fun v i => f i (v i)) = inds k (fun i => (μ i).map (f i)) := by
  induction k with
  | zero =>
    rw [inds, inds, PMF.pure_map]
    congr 1
    funext i
    exact i.elim0
  | succ k ih =>
    simp only [inds, PMF.map_bind, PMF.bind_map]
    apply congrArg ((μ 0).bind)
    funext a
    simp only [Function.comp_apply]
    rw [← ih (fun i => μ i.succ) (fun i => f i.succ), PMF.map_comp, PMF.map_comp]
    apply congrArg (fun g => (inds k (fun i => μ i.succ)).map g)
    funext v i
    refine Fin.cases ?_ (fun i => ?_) i <;> simp [Function.comp_apply]

/-- Draw a distinguished coordinate first, then all the others. -/
theorem draw_at (k : ℕ) (μ : Fin k → PMF α) (j : Fin k) :
    ((μ j).bind fun x => inds k (Function.update μ j (PMF.pure x))) = inds k μ := by
  induction k with
  | zero => exact j.elim0
  | succ k ih =>
    refine Fin.cases ?_ (fun i => ?_) j
    · simp [inds, Function.update_of_ne (Fin.succ_ne_zero _)]
    · have tail (x : α) :
          (fun t : Fin k => Function.update μ i.succ (PMF.pure x) t.succ) =
            Function.update (fun t => μ t.succ) i (PMF.pure x) := by
        funext t
        by_cases he : t = i
        · subst t; simp
        · simp [Function.update_of_ne he, Function.update_of_ne (Fin.succ_inj.not.mpr he)]
      simp only [inds, Function.update_of_ne (Ne.symm (Fin.succ_ne_zero i)), tail]
      rw [PMF.bind_comm]
      apply congrArg ((μ 0).bind)
      funext a
      simpa only [PMF.map_bind] using
        congrArg (fun p : PMF (Fin k → α) => p.map (Fin.cons (α := fun _ : Fin (k+1) => α) a)) (ih (fun t => μ t.succ) i)

def win (p : PMF Bool) : ℝ := (p true).toReal

def game (k : ℕ) (D : PMF ι) (R : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) : PMF Bool :=
  D.bind fun a => (inds k (fun _ => R a)).bind (T a)

def single (D : PMF ι) (R : ι → PMF α) (B : ι → α → PMF Bool) : PMF Bool :=
  D.bind fun a => (R a).bind (B a)

private def coords (k t : ℕ) (R U : ι → PMF α) (a : ι) (i : Fin k) : PMF α :=
  if i.val < t then U a else R a

private def layer (k t : ℕ) (D : PMF ι) (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) : PMF Bool :=
  D.bind fun a => (inds k (coords k t R U a)).bind (T a)

/-- Embed the challenge at index j and simulate the other coordinates. -/
def reduce (k : ℕ) (R U : ι → PMF α) (T : ι → (Fin k → α) → PMF Bool)
    (j : Fin k) (a : ι) (x : α) : PMF Bool :=
  (inds k (Function.update (coords k j.val R U a) j (PMF.pure x))).bind (T a)

private theorem real_step (k : ℕ) (D : PMF ι) (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) (j : Fin k) :
    single D R (reduce k R U T j) = layer k j.val D R U T := by
  apply congrArg D.bind
  funext a
  have h := congrArg (fun p => p.bind (T a)) (draw_at k (coords k j.val R U a) j)
  change (R a).bind (fun x => reduce k R U T j a x) = _
  simpa only [reduce, PMF.bind_bind, coords, lt_irrefl, ↓reduceIte] using h

private theorem ideal_step (k : ℕ) (D : PMF ι) (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) (j : Fin k) :
    single D U (reduce k R U T j) = layer k (j.val+1) D R U T := by
  apply congrArg D.bind
  funext a
  have update (x : α) :
      Function.update (coords k (j.val+1) R U a) j (PMF.pure x) =
      Function.update (coords k j.val R U a) j (PMF.pure x) := by
    funext i
    by_cases he : i = j
    · subst i; simp
    · have hn : i.val ≠ j.val := fun hh => he (Fin.ext hh)
      have h : (i.val < j.val+1) ↔ (i.val < j.val) := by omega
      simp [Function.update_of_ne he, coords, h]
  have atj : coords k (j.val+1) R U a j = U a := by simp [coords]
  have h := congrArg (fun p => p.bind (T a)) (draw_at k (coords k (j.val+1) R U a) j)
  change (U a).bind (fun x => reduce k R U T j a x) = _
  simpa only [reduce, PMF.bind_bind, atj, update] using h

/-- One fixed coordinate achieves at least the average distinguishing gap.
This statement ranges over total randomized Boolean tests. -/
theorem exists_reduction (k : ℕ) (hk : 0 < k) (D : PMF ι) (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) :
    ∃ j : Fin k, |win (game k D R T) - win (game k D U T)| ≤
      (k : ℝ) * |win (single D R (reduce k R U T j)) - win (single D U (reduce k R U T j))| := by
  let H := fun i => win (layer k i D R U T)
  let gap := fun j : Fin k => |H j.val - H (j.val+1)|
  have hne : (Finset.univ : Finset (Fin k)).Nonempty := ⟨⟨0,hk⟩, Finset.mem_univ _⟩
  obtain ⟨j, _, hmax⟩ := Finset.exists_max_image Finset.univ gap hne
  have steps (t : ℕ) (ht : t ≤ k) : |H 0 - H t| ≤ (t : ℝ) * gap j := by
    induction t with
    | zero => simp
    | succ t ih =>
      have ht' : t < k := by omega
      have hle := hmax ⟨t,ht'⟩ (Finset.mem_univ _)
      calc
        |H 0 - H (t+1)| ≤ |H 0 - H t| + |H t - H (t+1)| := abs_sub_le .. 
        _ ≤ (t : ℝ) * gap j + gap j := add_le_add (ih (by omega)) hle
        _ = ((t+1 : ℕ) : ℝ) * gap j := by push_cast; ring
  refine ⟨j, ?_⟩
  rw [real_step, ideal_step]
  have hstart : layer k 0 D R U T = game k D R T := by simp +unfoldPartialApp [layer, game, coords]
  have hfinal : layer k k D R U T = game k D U T := by simp +unfoldPartialApp [layer, game, coords, Fin.isLt]
  simpa only [H, gap, hstart, hfinal] using steps k (le_refl k)

/-- Draw the challenge index uniformly; the algorithm does not use an
adversary-dependent choice of an index. -/
def randomReduce (k : ℕ) [NeZero k] (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) (a : ι) (x : α) : PMF Bool :=
  (PMF.uniformOfFintype (Fin k)).bind fun j => reduce k R U T j a x

private theorem mix_steps (k : ℕ) [NeZero k] (D : PMF ι) (R U V : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) :
    single D V (randomReduce k R U T) =
      (PMF.uniformOfFintype (Fin k)).bind fun j => single D V (reduce k R U T j) := by
  unfold single randomReduce
  rw [PMF.bind_comm (PMF.uniformOfFintype (Fin k)) D]
  apply congrArg D.bind
  funext a
  exact PMF.bind_comm (V a) (PMF.uniformOfFintype (Fin k)) (fun x j => reduce k R U T j a x)

private theorem win_mix (k : ℕ) [NeZero k] (g : Fin k → PMF Bool) :
    win ((PMF.uniformOfFintype (Fin k)).bind g) = (k : ℝ)⁻¹ * ∑ j, win (g j) := by
  rw [win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp [ENNReal.toReal_mul, PMF.uniformOfFintype_apply, Finset.mul_sum, win]
  · intro i _
    exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- Signed distinguishing gaps telescope *exactly* under random-index embedding.
Taking absolute values yields the standard factor k using a single randomized
black-box distinguisher with one invocation of the batch test. -/
theorem random_reduction (k : ℕ) [NeZero k] (D : PMF ι) (R U : ι → PMF α)
    (T : ι → (Fin k → α) → PMF Bool) :
    win (game k D R T) - win (game k D U T) =
      (k : ℝ) * (win (single D R (randomReduce k R U T)) -
        win (single D U (randomReduce k R U T))) := by
  let H := fun t => win (layer k t D R U T)
  have hstart : layer k 0 D R U T = game k D R T := by
    simp +unfoldPartialApp [layer, game, coords]
  have hfinal : layer k k D R U T = game k D U T := by
    simp +unfoldPartialApp [layer, game, coords, Fin.isLt]
  have hn : (k : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (NeZero.ne k)
  rw [mix_steps, mix_steps, win_mix, win_mix, ← mul_sub, ← mul_assoc, mul_inv_cancel₀ hn, one_mul,
    ← Finset.sum_sub_distrib]
  simp_rw [real_step, ideal_step]
  change win (game k D R T) - win (game k D U T) = ∑ j : Fin k, (H j.val - H (j.val+1))
  rw [Fin.sum_univ_eq_sum_range (fun j => H j - H (j+1)), Finset.sum_range_sub']
  simp only [H, hstart, hfinal]

end
end Frodo.Security.Hybrid
