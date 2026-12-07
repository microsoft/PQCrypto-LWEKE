import SecurityProofs.Shared.Games
import SecurityProofs.Shared.HiddenHash
import Mathlib.Algebra.BigOperators.Expect

/-! Exact lazy/eager random-oracle semantics for a classical adaptive observer. -/
namespace Frodo.Security.DeferredSampling
open OracleComp OracleSpec Frodo.Security.Games Frodo.Security.HiddenHash
noncomputable section

def mean {X : Type} [Fintype X] (f : X → ℝ) : ℝ :=
  (∑ x, f x) / Fintype.card X

/-- The game's explicit normalization is Mathlib's uniform finite expectation.
Keep the sum/division presentation for existing symbolic game computations. -/
theorem mean_eq_expect {X : Type} [Fintype X] (f : X → ℝ) :
    mean f = Finset.expect Finset.univ f := (Fintype.expect_eq_sum_div_card f).symm

@[simp] theorem mean_const {X : Type} [Fintype X] [Nonempty X] (c : ℝ) :
    mean (fun _ : X => c) = c := by
  rw [mean_eq_expect]
  exact Fintype.expect_const c

theorem mean_add_pointwise {X : Type} [Fintype X] (f g : X → ℝ) :
    mean (fun x => f x + g x) = mean f + mean g := by
  simp only [mean_eq_expect, Finset.expect_add_distrib]

theorem mean_add_const {Y : Type} [Fintype Y] [Nonempty Y] (b : ℝ) (f : Y → ℝ) :
    mean (fun y => f y + b) = mean f + b := by
  rw [mean_add_pointwise, mean_const]

theorem mean_prod {X Y : Type} [Fintype X] [Fintype Y] (f : X × Y → ℝ) :
    mean f = mean (fun x => mean (fun y => f (x, y))) := by
  simpa only [mean_eq_expect, Finset.univ_product_univ] using
    Finset.expect_product (Finset.univ : Finset X) (Finset.univ : Finset Y) f

theorem mean_reindex {X Y : Type} [Fintype X] [Fintype Y] (e : X ≃ Y) (f : Y → ℝ) :
    mean (fun x => f (e x)) = mean f := by
  simp only [mean_eq_expect]
  exact Fintype.expect_equiv e _ _ (fun _ => rfl)

theorem mean_comm {X Y : Type} [Fintype X] [Fintype Y] (f : X → Y → ℝ) :
    mean (fun x => mean (f x)) = mean (fun y => mean (fun x => f x y)) := by
  simpa only [mean_eq_expect] using
    Finset.expect_comm (Finset.univ : Finset X) (Finset.univ : Finset Y) f

/-- Replace the value at one address by an independent uniform draw,
retaining exactly the joint law of the full table and its queried entry. -/
private theorem resample {I O : Type} [DecidableEq I] [Fintype I] [Fintype O] [Nonempty O]
    (a : I) (f : (I → O) → O → ℝ) :
    mean (fun T => f T (T a)) = mean (fun y => mean (fun T => f (Function.update T a y) y)) := by
  let g := fun p : (I → O) × O => f p.1 (p.1 a)
  calc
    _ = mean g := by rw [mean_prod]; simp [g]
    _ = mean (fun p : (I → O) × O => f (Function.update p.1 a p.2) p.2) := by
      have := mean_reindex (swapEntry a) g
      simpa [g, swapEntry, Function.update_self] using this.symm
    _ = _ := (mean_prod _).trans (mean_comm _)

theorem uniform_then {O : Type} [SelectableType O] [Fintype O] [Nonempty O]
    {α : Type} (f : O → ProbComp α) (x : α) :
    (probOutput (($ᵗ O) >>= f) x).toReal = mean (fun y => (probOutput (f y) x).toReal) := by
  rw [probOutput_bind_eq_sum_fintype, ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top)]
  unfold mean
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro y _
  simp [ENNReal.toReal_mul, div_eq_mul_inv, mul_comm]

variable {I O : Type} [DecidableEq I] [DecidableEq O] [SelectableType O] [Fintype O] [Nonempty O]

abbrev Cache (I O : Type) := (I →ₒ O).QueryCache

/-- Execute a VCVio hash adversary using the library's classical, cached
random oracle, with the specified initial cache. -/
def lazyGame {α : Type} (c : Cache I O) (p : OracleComp (I →ₒ O) α) : ProbComp α :=
  (simulateQ randomOracle p).run' c

omit [Fintype O] [Nonempty O] in
theorem lazy_hit {α : Type} (c : Cache I O) (i : I) (y : O)
    (hit : c () i = some y) (k : O → OracleComp (I →ₒ O) α) :
    lazyGame c ((liftM (query (spec := I →ₒ O) () i)) >>= k) = lazyGame c (k y) := by
  simp only [lazyGame, simulateQ_query_bind, StateT.run'_eq, StateT.run_bind, Function.comp_apply,
    lazy_repeat c () i y hit, pure_bind]

omit [Fintype O] [Nonempty O] in
theorem lazy_miss {α : Type} (c : Cache I O) (i : I) (miss : c () i = none)
    (k : O → OracleComp (I →ₒ O) α) :
    lazyGame c ((liftM (query (spec := I →ₒ O) () i)) >>= k) =
      ($ᵗ O) >>= fun y => lazyGame (c.cacheQuery () i y) (k y) := by
  simp only [lazyGame, simulateQ_query_bind, StateT.run'_eq, StateT.run_bind, Function.comp_apply,
    lazy_fresh c () i miss, bind_assoc, pure_bind]
  simp [map_eq_bind_pure_comp, bind_assoc]

/-- Complete an initially partial oracle with a table on a finite set s. -/
private def complete (c : Cache I O) (s : Finset I) (d : O) (T : s → O) (i : I) : O :=
  (c () i).getD (readOn s d T i)

omit [SelectableType O] [Fintype O] [Nonempty O] in
private theorem complete_update (c : Cache I O) (s : Finset I) (a : s)
    (miss : c () (a : I) = none) (d z : O) (T : s → O) :
    complete c s d (Function.update T a z) = complete (c.cacheQuery () (a : I) z) s d T := by
  funext i
  by_cases e : i = (a : I)
  · subst i; simp [complete, readOn, a.property, miss, QueryCache.cacheQuery, Function.update]
  · have hne (hi : i ∈ s) : (⟨i, hi⟩ : s) ≠ a := fun he => e (congrArg Subtype.val he)
    by_cases hi : i ∈ s
    · simp [complete, readOn, hi, QueryCache.cacheQuery, Function.update, e, hne hi]
    · simp [complete, readOn, hi, QueryCache.cacheQuery, Function.update, e]

private theorem lazy_as_mean {α : Type} [DecidableEq α] (p : OracleComp (I →ₒ O) α) (c : Cache I O) (s : Finset I)
    (cover : possible p ⊆ s) (d : O) (a : I) (target : α) :
    (probOutput (lazyGame c p) target).toReal =
      mean (fun T : s → O => if (trace a (complete c s d T) p).1 = some target then (1 : ℝ) else 0) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure x =>
    by_cases eq : x = target
    · subst x; simp [lazyGame]
    · simp [lazyGame, eq, Ne.symm eq]
  | failure =>
    simp [lazyGame, StateT.run'_eq, StateT.run_failure']
  | query_bind j i k ih =>
    cases j
    rw [possible_query] at cover
    have hi : i ∈ s := cover (Finset.mem_insert_self ..)
    have hsub (y : O) : possible (k y) ⊆ s := fun x hx => cover <|
      Finset.mem_insert_of_mem <| Finset.mem_biUnion.mpr ⟨y, Finset.mem_univ _, hx⟩
    simp_rw [trace_query]
    cases hc : c () i with
    | some y =>
      rw [lazy_hit c i y hc, ih y c (hsub y)]
      simp [complete, hc]
    | none =>
      rw [lazy_miss c i hc, uniform_then]
      have hitT (T : s → O) : complete c s d T i = T ⟨i, hi⟩ := by
        simp [complete, hc, readOn, hi]
      simp_rw [hitT]
      let f := fun (T : s → O) (y : O) =>
        if (trace a (complete c s d T) (k y)).1 = some target then (1 : ℝ) else 0
      rw [show (fun T : s → O =>
          if (trace a (complete c s d T) (k (T ⟨i, hi⟩))).1 = some target then (1 : ℝ) else 0) =
        (fun T => f T (T ⟨i, hi⟩)) from rfl, resample]
      congr 1
      funext y
      rw [ih y _ (hsub y)]
      apply congrArg mean
      funext T
      simp only [f, complete_update c s ⟨i, hi⟩ hc]

/-- Sample an entire table on a finite covering set, then use it for every
query on this run. Failure remains a separate output in VCVio's PMF. -/
def eagerGame {α : Type} (p : OracleComp (I →ₒ O) α) (s : Finset I) (d : O) (a : I) :
    ProbComp α := by
  classical
  exact do
    let T ← uniformSelect (s → O) (Finset.univ : Finset (s → O))
    match (trace a (readOn s d T) p).1 with
    | none => failure
    | some y => pure y

/-- Equality of the whole output PMF, including failure and arbitrary
output types, for a lazily cached hash and an eagerly sampled covering
table. No finiteness of I is required. -/
theorem lazy_eq_eager_pmf {α : Type} (p : OracleComp (I →ₒ O) α) (s : Finset I)
    (cover : possible p ⊆ s) (d : O) (a : I) :
    (evalDist (lazyGame ∅ p)).run = (evalDist (eagerGame p s d a)).run := by
  classical
  apply evalDist_ext_probEvent
  intro x
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  rw [lazy_as_mean p ∅ s cover d a x, eagerGame, probOutput_bind_eq_sum_fintype]
  rw [ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top)]
  unfold mean
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro T _
  have ec : complete (∅ : Cache I O) s d T = readOn s d T := rfl
  rw [ec, ENNReal.toReal_mul, probOutput_uniformSelectFinset]
  simp only [Finset.mem_univ, if_true, Finset.card_univ, one_div, ENNReal.toReal_inv,
    ENNReal.toReal_natCast]
  cases ho : (trace a (readOn s d T) p).1 with
  | none => simp
  | some y =>
    by_cases e : x = y
    · subst y; simp [div_eq_mul_inv]
    · simp [e, Ne.symm e]

/-- For any classical VCVio observer, the success probability of the
library's cached random oracle equals the eager finite-table experiment.
The address type may be infinite. A finite set covering all of the
observer's possible queries is sufficient. -/
theorem lazy_eq_eager (p : OracleComp (I →ₒ O) Bool) (s : Finset I)
    (cover : possible p ⊆ s) (d : O) (a : I) :
    (probOutput (lazyGame (∅ : Cache I O) p) true).toReal =
      chance (fun T : s → O => (trace a (readOn s d T) p).1 == some true) := by
  have h := lazy_as_mean p ∅ s cover d a true
  convert h using 1
  unfold chance mean
  congr 1
  apply Finset.sum_congr rfl
  intro T _
  have ec : complete (∅ : Cache I O) s d T = readOn s d T := rfl
  dsimp only
  rw [ec]
  simp only [beq_iff_eq]


omit [Fintype O] [Nonempty O] in
/-- The hash-only computations considered here run under the same public
interpreter as the multi-user games. -/
theorem runROM_hash {α : Type} (p : OracleComp (I →ₒ O) α) :
    runROM (liftM p : PublicComp (I →ₒ O) α) = lazyGame ∅ p := by
  let h := (idOracle ++ₛₒ randomOracle :
    QueryImpl (PublicOracles (I →ₒ O)) (StateT (Cache I O) ProbComp))
  have eqp (g : OracleComp (I →ₒ O) α) :
      simulateQ h (g.liftComp (PublicOracles (I →ₒ O))) = simulateQ randomOracle g := by
    induction g using OracleComp.inductionOn with
    | pure => simp
    | failure => simp
    | query_bind j i k ih =>
      simp only [liftComp_bind, liftComp_query, simulateQ_bind, simulateQ_query, Function.comp_def, ih]
      cases j
      congr 1
      change simulateQ h (liftM (query (spec := PublicOracles (I →ₒ O)) (Sum.inr ()) i)) = _
      rw [simulateQ_query]
      rfl
  exact congrArg (fun q : StateT (Cache I O) ProbComp α => q.run' ∅) (eqp p)

/-- Full PMF equality for the public game interpreter applied to a
classical hash-only observer. -/
theorem runROM_eq_eager_pmf {α : Type} (p : OracleComp (I →ₒ O) α) (s : Finset I)
    (cover : possible p ⊆ s) (d : O) (a : I) :
    (evalDist (runROM (liftM p : PublicComp (I →ₒ O) α))).run =
      (evalDist (eagerGame p s d a)).run := by
  rw [runROM_hash]
  exact lazy_eq_eager_pmf p s cover d a

private def askedTree {α : Type} (a : I) :
    FreeMonad (OracleQuery (I →ₒ O)) α → OracleComp (I →ₒ O) Bool
  | .pure _ => pure false
  | .roll (.query () i) next =>
    if i = a then pure true else
      (liftM (query (spec := I →ₒ O) () i)) >>= fun y => askedTree a (next y)

/-- Monitor until the first access to a. A failed computation which has
already accessed a is still counted as a hit. -/
def asked {α : Type} (a : I) (p : OracleComp (I →ₒ O) α) : OracleComp (I →ₒ O) Bool :=
  askedTree a p.run

omit [SelectableType O] [Fintype O] [Nonempty O] [DecidableEq O] in
private theorem asked_trace {α : Type} (a : I) (T : I → O) (p : OracleComp (I →ₒ O) α) :
    (trace a T (asked a p)).1 = some (trace a T p).2 := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind j i k ih =>
    cases j
    change (trace a T (if i = a then pure true else
      (liftM (query (spec := I →ₒ O) () i)) >>= fun y => asked a (k y))).1 = _
    rw [trace_query]
    by_cases e : i = a
    · simp [e]
    · simp [e, trace_query, ih]

omit [SelectableType O] [Nonempty O] [DecidableEq O] in
private theorem asked_possible {α : Type} (a : I) (p : OracleComp (I →ₒ O) α) :
    possible (asked a p) ⊆ possible p := by
  induction p using OracleComp.inductionOn with
  | pure => exact Finset.empty_subset _
  | failure => exact Finset.empty_subset _
  | query_bind j i k ih =>
    cases j
    change possible (if i = a then pure true else
      (liftM (query (spec := I →ₒ O) () i)) >>= fun y => asked a (k y)) ⊆ _
    by_cases e : i = a
    · rw [if_pos e]; exact Finset.empty_subset _
    · rw [if_neg e, possible_query, possible_query]
      apply Finset.insert_subset_insert
      intro x hx
      rcases Finset.mem_biUnion.mp hx with ⟨y, hy, hxy⟩
      exact Finset.mem_biUnion.mpr ⟨y, hy, ih y hxy⟩

theorem chance_mean {X : Type} [Fintype X] (p : X → Bool) :
    chance p = mean (fun x => if p x then (1 : ℝ) else 0) := rfl

private theorem chance_pair_left {X Y : Type} [Fintype X] [Fintype Y] [Nonempty Y] (f : X → Bool) :
    chance (fun v : X × Y => f v.1) = chance f := by
  rw [chance_mean, mean_prod, chance_mean]
  apply congrArg mean
  funext x
  exact mean_const (X := Y) (if f x = true then (1 : ℝ) else 0)

private theorem prob_mix (a : I) (A : O → OracleComp (I →ₒ O) Bool) (s : Finset I)
    (covers : ∀ z, possible (A z) ⊆ s) (d : O) :
    (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (A z)) true).toReal =
      chance (fun v : (s → O) × O => (trace a (readOn s d v.1) (A v.2)).1 == some true) := by
  rw [uniform_then, chance_mean, mean_prod, mean_comm]
  apply congrArg mean
  funext z
  exact lazy_eq_eager (A z) s (covers z) d a

/-- Classical final-hash game hop stated entirely in the probability
semantics of VCVio's lazy random oracle. The real challenge is its value
at a. The ideal challenge is an independently generated word. The right
side is the probability of the first request for a in the ideal game. -/
theorem lazy_real_ideal_gap (a : I) (A : O → OracleComp (I →ₒ O) Bool) (d : O) :
    |(probOutput (lazyGame ∅ ((liftM (query (spec := I →ₒ O) () a)) >>= A)) true).toReal -
      (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (A z)) true).toReal| ≤
    (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (asked a (A z))) true).toReal := by
  let s := active a A
  have ha : a ∈ s := Finset.mem_insert_self ..
  have covers (z : O) : possible (A z) ⊆ s := fun _ hx =>
    Finset.mem_insert_of_mem (Finset.mem_biUnion.mpr ⟨z, Finset.mem_univ _, hx⟩)
  have coversReal : possible ((liftM (query (spec := I →ₒ O) () a)) >>= A) ⊆ s := by
    rw [possible_query]; exact Finset.Subset.refl _
  rw [lazy_eq_eager _ s coversReal d a, prob_mix a A s covers d,
    prob_mix a _ s (fun z => (asked_possible a (A z)).trans (covers z)) d]
  simp_rw [trace_query, asked_trace]
  have read_a (T : s → O) : readOn s d T a = T ⟨a, ha⟩ := by simp [readOn, ha]
  simp_rw [read_a]
  have h := real_ideal_gap_arbitrary a A d
  change |chance (fun v : (s → O) × O =>
    (trace a (readOn s d v.1) (A (v.1 ⟨a, ha⟩))).1 == some true) - _| ≤ _ at h
  rw [chance_pair_left (Y := O) (fun T : s → O =>
    (trace a (readOn s d T) (A (T ⟨a, ha⟩))).1 == some true)] at h
  convert h using 2
  funext v
  cases (trace a (readOn s d v.1) (A v.2)).2 <;> rfl

private def contactsTree {α : Type} (T : I → O) :
    FreeMonad (OracleQuery (I →ₒ O)) α → Finset I
  | .pure _ => ∅
  | .roll (.query () i) next => insert i (contactsTree T (next (T i)))

/-- Distinct addresses actually requested on a run with a fixed table.
Repeated queries count once for the hidden-address guessing bound. -/
def contacts {α : Type} (T : I → O) (p : OracleComp (I →ₒ O) α) : Finset I :=
  contactsTree T p.run

omit [SelectableType O] [Fintype O] [Nonempty O] [DecidableEq O] in
private theorem trace_mem {α : Type} (a : I) (T : I → O) (p : OracleComp (I →ₒ O) α) :
    (trace a T p).2 = decide (a ∈ contacts T p) := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind j i k ih =>
    cases j
    rw [trace_query]
    change (decide (i = a) || (trace a T (k (T i))).2) = decide (a ∈ insert i (contacts T (k (T i))))
    rw [ih]
    by_cases e : i = a
    · subst i; simp
    · simp [Finset.mem_insert, e, Ne.symm e]

theorem mean_le {X : Type} [Fintype X] (f g : X → ℝ) (h : ∀ x, f x ≤ g x) :
    mean f ≤ mean g :=
  div_le_div_of_nonneg_right (Finset.sum_le_sum fun x _ => h x) (Nat.cast_nonneg _)

private theorem avg_secrets {S : Type} [Fintype S] (enc : S ↪ I) (v : Finset I) :
    mean (fun k => if enc k ∈ v then (1 : ℝ) else 0) ≤ v.card / Fintype.card S := by
  unfold mean
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  have bound : (Finset.univ.filter (fun k => enc k ∈ v)).card ≤ v.card := by
    rw [← Finset.card_map enc]
    apply Finset.card_le_card
    intro i hi
    rcases Finset.mem_map.mp hi with ⟨k, hk, rfl⟩
    exact (Finset.mem_filter.mp hk).2
  simpa [← Finset.sum_filter] using (show (((Finset.univ.filter (fun k => enc k ∈ v)).card : Nat) : ℝ) ≤
    (v.card : ℝ) from by exact_mod_cast bound)

/-- For an independent uniform secret S encoded injectively into an oracle
address, a classical observer making at most q distinct queries hits that
address with probability at most q / |S|. The same lazy oracle is used for
every query. The challenge word is independent in this experiment. -/
theorem hidden_query_bound {S : Type} [Fintype S] [SelectableType S] [Nonempty S]
    (enc : S ↪ I) (A : O → OracleComp (I →ₒ O) Bool) (d : O) (q : Nat)
    (budget : ∀ (T : I → O) z, (contacts T (A z)).card ≤ q) :
    (probOutput (do let k ← $ᵗ S
                    let z ← $ᵗ O
                    lazyGame ∅ (asked (enc k) (A z))) true).toReal ≤ q / (Fintype.card S : ℝ) := by
  let s : Finset I := Finset.univ.biUnion fun z : O => possible (A z)
  have covers (z : O) : possible (A z) ⊆ s := fun _ hx =>
    Finset.mem_biUnion.mpr ⟨z, Finset.mem_univ _, hx⟩
  have per (k : S) :
      (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (asked (enc k) (A z))) true).toReal =
      mean (fun v : (s → O) × O => if enc k ∈ contacts (readOn s d v.1) (A v.2)
        then (1 : ℝ) else 0) := by
    rw [prob_mix (enc k) _ s (fun z => (asked_possible (enc k) (A z)).trans (covers z)) d, chance_mean]
    apply congrArg mean
    funext v
    rw [asked_trace, trace_mem]
    by_cases e : enc k ∈ contacts (readOn s d v.1) (A v.2) <;> simp [e]
  rw [uniform_then]
  simp_rw [per]
  rw [mean_comm]
  calc
    _ ≤ mean (fun _ : (s → O) × O => (q : ℝ) / Fintype.card S) := by
      apply mean_le
      intro v
      have hq : ((contacts (readOn s d v.1) (A v.2)).card : ℝ) ≤ q := by
        exact_mod_cast budget (readOn s d v.1) v.2
      exact (avg_secrets enc _).trans (div_le_div_of_nonneg_right hq (Nat.cast_nonneg _))
    _ = _ := mean_const _

theorem mean_sub {X : Type} [Fintype X] (f g : X → ℝ) :
    mean f - mean g = mean (fun x => f x - g x) := by
  simp only [mean_eq_expect, Finset.expect_sub_distrib]

theorem abs_mean_le {X : Type} [Fintype X] (f : X → ℝ) :
    |mean f| ≤ mean (fun x => |f x|) := by
  unfold mean
  rw [abs_div, abs_of_nonneg (show (0 : ℝ) ≤ Fintype.card X from Nat.cast_nonneg _)]
  exact div_le_div_of_nonneg_right (Finset.abs_sum_le_sum_abs ..) (Nat.cast_nonneg _)

/-- Classical hidden-input lemma for the final hash with a uniform secret:
the advantage of distinguishing its real value from an independent uniform
word is at most q / |S|. The observer may adapt to the challenge and every
previous oracle answer. Uniform challenge and hash draws are independent.
Here the ciphertext/salt prefix, if present, is fixed independently of S. -/
theorem uniform_secret_gap {S : Type} [Fintype S] [SelectableType S] [Nonempty S]
    (enc : S ↪ I) (A : O → OracleComp (I →ₒ O) Bool) (d : O) (q : Nat)
    (budget : ∀ (T : I → O) z, (contacts T (A z)).card ≤ q) :
    |(probOutput (do let k ← $ᵗ S
                     lazyGame ∅ ((liftM (query (spec := I →ₒ O) () (enc k))) >>= A)) true).toReal -
      (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (A z)) true).toReal| ≤
      q / (Fintype.card S : ℝ) := by
  let real := fun k : S =>
    (probOutput (lazyGame ∅ ((liftM (query (spec := I →ₒ O) () (enc k))) >>= A)) true).toReal
  let ideal := (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (A z)) true).toReal
  let hit := fun k : S =>
    (probOutput (($ᵗ O) >>= fun z => lazyGame ∅ (asked (enc k) (A z))) true).toReal
  rw [uniform_then]
  change |mean real - ideal| ≤ _
  conv_lhs => arg 1; arg 2; rw [← mean_const (X := S) ideal]
  rw [mean_sub]
  calc
    _ ≤ mean (fun k => |real k - ideal|) := abs_mean_le _
    _ ≤ mean hit := mean_le _ _ (fun k => lazy_real_ideal_gap (enc k) A d)
    _ ≤ _ := by
      have b := hidden_query_bound enc A d q budget
      rw [uniform_then] at b
      exact b

/-- The fixed ciphertext and salt prefix in Figure 5 preserves the
injectivity of the final-key encoding. -/
def finalAddress {S : Type} (cipherSaltPrefix : List Bool) (secretEncoding : S ↪ List Bool) :
    S ↪ List Bool where
  toFun k := cipherSaltPrefix ++ secretEncoding k
  inj' _ _ e := secretEncoding.injective (List.append_cancel_left e)

end
end Frodo.Security.DeferredSampling
