import VCVio.OracleComp.Constructions.UniformSelect
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Algebra.Order.Field.Basic
import Mathlib.Data.Fintype.BigOperators

/-! A classical random-oracle hop for the final hash F. We compare the
real challenge T(a) against a fresh independent string, for a fixed hidden
address a and an independent uniformly sampled finite oracle table T.
The distinguisher may adapt each query to its previous answers.
-/
namespace Frodo.Security.HiddenHash
open OracleSpec OracleComp

noncomputable section
variable {I O α : Type} [DecidableEq I]

private def traceTree (a : I) (T : I → O) :
    FreeMonad (OracleQuery (I →ₒ O)) α → α × Bool
  | .pure x => (x, false)
  | .roll (.query () i) next =>
    let (answer, requested) := traceTree a T (next (T i))
    (answer, decide (i = a) || requested)

/-- Run an actual VCVio computation against a fixed oracle table.
The flag records all queries up to and including failure. -/
def trace (a : I) (T : I → O) (p : OracleComp (I →ₒ O) α) : Option α × Bool :=
  traceTree a T p.run

@[simp] theorem trace_pure (a : I) (T : I → O) (x : α) :
    trace a T (pure x) = (some x, false) := rfl

@[simp] theorem trace_failure (a : I) (T : I → O) :
    trace a T (failure : OracleComp (I →ₒ O) α) = (none, false) := rfl

theorem trace_query (a i : I) (T : I → O) (k : O → OracleComp (I →ₒ O) α) :
    trace a T ((liftM (query (spec := I →ₒ O) () i)) >>= k) =
      ((trace a T (k (T i))).1, decide (i = a) || (trace a T (k (T i))).2) := rfl

private theorem traceTree_stable (a : I) (T U : I → O)
    (eqOff : ∀ i, i ≠ a → T i = U i)
    (p : FreeMonad (OracleQuery (I →ₒ O)) α) :
    (traceTree a T p).2 = false → traceTree a U p = traceTree a T p := by
  induction p with
  | pure x => intro; rfl
  | roll q next ih =>
    cases q with
    | query i input =>
      cases i
      intro miss
      change (decide (input = a) || (traceTree a T (next (T input))).2) = false at miss
      have hm := Bool.or_eq_false_iff.mp miss
      have he : T input = U input := eqOff input (of_decide_eq_false hm.1)
      simp only [traceTree, ← he, ih (T input) hm.2]

/-- Changing one oracle entry is unobservable on every run which misses it. -/
theorem off_query (a : I) (T : I → O) (z : O) (p : OracleComp (I →ₒ O) α)
    (miss : (trace a T p).2 = false) :
    trace a (Function.update T a z) p = trace a T p :=
  traceTree_stable a T _ (fun _ hi => (Function.update_of_ne hi _ _).symm) p.run miss

/-- Swapping the hidden table entry with an independently sampled word
permutes the joint finite space of oracle tables and challenge words. -/
def swapEntry (a : I) : ((I → O) × O) ≃ ((I → O) × O) where
  toFun v := (Function.update v.1 a v.2, v.1 a)
  invFun v := (Function.update v.1 a v.2, v.1 a)
  left_inv := by
    rintro ⟨T, z⟩
    apply Prod.ext
    · funext i
      by_cases hi : i = a
      · subst i; simp
      · simp [Function.update_of_ne hi]
    · simp
  right_inv := by
    rintro ⟨T, z⟩
    apply Prod.ext
    · funext i
      by_cases hi : i = a
      · subst i; simp
      · simp [Function.update_of_ne hi]
    · simp

/-- Probability under a uniform choice of joint finite tape, written as the
mean of a 0/1 indicator. -/
def chance {X : Type} [Fintype X] (e : X → Bool) : ℝ :=
  (∑ x, (if e x then (1 : ℝ) else 0)) / Fintype.card X

/-- VCVio success probability for a uniformly drawn tape is its finite
acceptance fraction. -/
theorem chance_eq_prob {X : Type} [Fintype X] [DecidableEq X] (e : X → Bool) :
    chance e = (probOutput (e <$> (uniformSelect X (Finset.univ : Finset X))) true).toReal := by
  classical
  unfold chance
  rw [probOutput_map_eq_sum_fintype_ite]
  simp only [probOutput_uniformSelectFinset, Finset.mem_univ, if_true, Finset.card_univ]
  rw [ENNReal.toReal_sum]
  · rw [Finset.sum_div]
    apply Finset.sum_congr rfl
    intro x _
    cases he : e x <;> simp [he, one_div]
  · intro x _
    cases he : e x <;> simp [he]
    by_cases hc : Fintype.card X = 0
    · exact False.elim ((Nat.ne_of_gt (Fintype.card_pos_iff.mpr ⟨x⟩)) hc)
    · simpa using hc

theorem chance_perm {X : Type} [Fintype X] (p : X → Bool) (e : X ≃ X) :
    chance (fun x => p (e x)) = chance p := by
  unfold chance
  rw [e.sum_comp (fun x => if p x then (1 : ℝ) else 0)]

theorem chance_bound {X : Type} [Fintype X] (p q bad : X → Bool)
    (agree : ∀ x, bad x = false → p x = q x) :
    |chance p - chance q| ≤ chance bad := by
  have oneSide (f g : X → Bool) (h : ∀ x, bad x = false → f x = g x) :
      chance f ≤ chance g + chance bad := by
    unfold chance
    rw [← add_div, ← Finset.sum_add_distrib]
    apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
    apply Finset.sum_le_sum
    intro x _
    cases hb : bad x with
    | false => simp [h x hb]
    | true => cases f x <;> cases g x <;> norm_num
  exact abs_sub_le_iff.mpr ⟨by linarith [oneSide p q agree],
    by linarith [oneSide q p (fun x h => (agree x h).symm)]⟩

variable [Fintype O]

/-- The adversary may use the challenge value to decide which address to
query next. Its real/ideal acceptance gap is bounded by its probability
of querying the hidden address in the independent-key game. All outcomes
count `failure` as a nonaccepting output. -/
theorem real_ideal_gap [Fintype I] (a : I) (A : O → OracleComp (I →ₒ O) Bool) :
    let win := fun T z => (trace a T (A z)).1 == some true
    let real := fun v : (I → O) × O => win v.1 (v.1 a)
    let ideal := fun v : (I → O) × O => win v.1 v.2
    let hit := fun v : (I → O) × O => (trace a v.1 (A v.2)).2
    |chance real - chance ideal| ≤ chance hit := by
  intro win real ideal hit
  rw [← chance_perm real (swapEntry a)]
  apply chance_bound
  rintro ⟨T, z⟩ miss
  have he := off_query a T z (A z) miss
  change ((trace a (Function.update T a z) (A (Function.update T a z a))).1 == some true) =
    ((trace a T (A z)).1 == some true)
  rw [Function.update_self, he]

/-- All possible addresses of a computation, over every possible reply path.
The address space itself can be infinite. The response space is finite. -/
private def possibleTree : FreeMonad (OracleQuery (I →ₒ O)) α → Finset I
  | .pure _ => ∅
  | .roll (.query () i) next => insert i (Finset.univ.biUnion fun o : O => possibleTree (next o))

def possible (p : OracleComp (I →ₒ O) α) : Finset I := possibleTree p.run

theorem possible_query (i : I) (k : O → OracleComp (I →ₒ O) α) :
    possible ((liftM (query (spec := I →ₒ O) () i)) >>= k) = insert i (Finset.univ.biUnion fun o => possible (k o)) :=
  rfl

private theorem traceTree_congr (a : I) (T U : I → O)
    (p : FreeMonad (OracleQuery (I →ₒ O)) α)
    (h : ∀ i ∈ possibleTree p, T i = U i) : traceTree a T p = traceTree a U p := by
  induction p with
  | pure => rfl
  | roll q next ih =>
    cases q with
    | query j i =>
      cases j
      have he : T i = U i := h i (by simp [possibleTree])
      have hnext := ih (U i) (fun x hx => h x (by simp [possibleTree]; exact Or.inr ⟨_, hx⟩))
      simp only [traceTree, he, hnext]

/-- The finite table contains the hidden address and every possible query
along every branch of the adversary, for every possible challenge word. -/
def active (a : I) (A : O → OracleComp (I →ₒ O) Bool) : Finset I :=
  insert a (Finset.univ.biUnion fun z => possible (A z))

theorem active_suffices (a : I) (A : O → OracleComp (I →ₒ O) Bool) (T U : I → O)
    (agree : ∀ i ∈ active a A, T i = U i) (z : O) :
    trace a T (A z) = trace a U (A z) :=
  traceTree_congr a T U (A z).run fun i hi => agree i (by
    apply Finset.mem_insert_of_mem
    exact Finset.mem_biUnion.mpr ⟨z, Finset.mem_univ _, hi⟩)

/-- Read the finite table, with an unused fallback for addresses outside s. -/
def readOn (s : Finset I) (fallback : O) (T : (i : s) → O) (i : I) : O :=
  if hi : i ∈ s then T ⟨i, hi⟩ else fallback

omit [Fintype O] in
private theorem read_update (s : Finset I) (a : s) (d z : O) (T : (i : s) → O) :
    readOn s d (Function.update T a z) = Function.update (readOn s d T) (a : I) z := by
  funext i
  by_cases eqi : i = (a : I)
  · subst i; simp [readOn, a.property]
  · have ne (hi : i ∈ s) : (⟨i, hi⟩ : s) ≠ a := fun h => eqi (congrArg Subtype.val h)
    by_cases hi : i ∈ s
    · simp [readOn, Function.update_of_ne eqi, Function.update_of_ne (ne hi), hi]
    · simp [readOn, Function.update_of_ne eqi, hi]

/-- The same bound for arbitrary (e.g. all bitstring) address spaces. Only
the finite active table is sampled. By `active_suffices`, the values of a
global oracle outside that table cannot affect any run. -/
theorem real_ideal_gap_arbitrary (a : I) (A : O → OracleComp (I →ₒ O) Bool) (fallback : O) :
    let s := active a A
    let i : s := ⟨a, Finset.mem_insert_self ..⟩
    let win := fun T z => (trace a (readOn s fallback T) (A z)).1 == some true
    let real := fun v : (s → O) × O => win v.1 (v.1 i)
    let ideal := fun v : (s → O) × O => win v.1 v.2
    let hit := fun v : (s → O) × O => (trace a (readOn s fallback v.1) (A v.2)).2
    |chance real - chance ideal| ≤ chance hit := by
  intro s i win real ideal hit
  rw [← chance_perm real (swapEntry i)]
  apply chance_bound
  rintro ⟨T, z⟩ miss
  have he := off_query a (readOn s fallback T) z (A z) miss
  change ((trace a (readOn s fallback (Function.update T i z))
      (A (Function.update T i z i))).1 == some true) = _
  rw [Function.update_self, read_update, he]

end
end Frodo.Security.HiddenHash
