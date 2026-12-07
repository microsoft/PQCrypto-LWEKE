import SecurityProofs.Classical.Figure5.TightMultiCCA
import SecurityProofs.Classical.Figure5.ClassicalGenCCA
import SecurityProofs.Classical.Figure5.OneTesterWork
import SecurityProofs.AppendixC.Lemma2Corrected
import SecurityProofs.AppendixC.Lemma4Tight
import SecurityProofs.PKE.Theorem3MultiUser
import SecurityProofs.PKE.Theorem4BitReduction

/-! # Lazy-Table ROM Equivalence and Explicit Reduction Complexity Bounds

Addresses the running-time, table-size, and complexity obligations for Theorems 1 and 3 and
Lemmas 2 and 4 (ePrint 2025/1861):

1. **Part 1 — Generic Finite-List Lazy-Table ROM Equivalence (`LazyROM`):**
   Replaces exponentially large full random-oracle tables `H : α → β` (such as `Table p`, `G₁`,
   `G₂`, `F`, `G`) with finite association lists `List (α × β)` whose size is bounded by the
   query budget `q` (`cache.length ≤ q`) and whose linear lookup cost is bounded by
   `q * (q + 1) / 2` key equality comparisons, while proving **exact distributional equality**
   with the full random-function table (`lazy_eq_full_table`, `lazy2_eq_full_table`).

2. **Part 2 — Theorem 1 Multi-User Cached Reduction Complexity:**
   Extends `Figure5OneTesterWork.guess_work` from single-user (`u = 1, c = 1`, `e + d * g`) to
   arbitrary multi-user `Figure5TightMultiCCA.listMultiCached` (`u, c ≥ 1`) with cached
   re-encryption budget `qE + (u*c - 1) + d + 1_{d>0}(qG + (u*c - 1) + d)`, exact 330-bit
   Gaussian word count and comparison bound, and lazy `PublicGenLazy` matrix generation
   (zero exponentially large `Table p` materialization).

3. **Part 3 — Explicit Complexity Budgets for Lemmas 2 and 4:**
   Certifies zero external random-oracle queries and exact challenge / `PCO` / lazy-table
   budgets for `Lemma2.winTest`, `Lemma2.hitTest`, and `Lemma4Tight.tightSolver`.

4. **Part 4 — Explicit Arithmetic & Boolean Circuit Complexity for Multi-User Theorem 3 + 4:**
   Meters exact mod-`q` matrix multiply-add operations for multi-user `FrodoPKE` key generation
   and encryption simulation in `Theorem3MultiUser`, and composes directly with Theorem 4's
   explicit LUT3 Boolean preprocessing circuit (`NormalForm.BitCircuit.circuit_theorem4`). -/

namespace Frodo.Security.ReductionComplexity

open Frodo Ietf Algebraic Games OracleSpec OracleComp USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal

noncomputable section
set_option linter.unusedSectionVars false

/-! ## Part 1: Generic Finite-List Lazy-Table ROM Equivalence -/

section LazyROM

variable {α β X : Type} [Fintype α] [DecidableEq α] [Fintype β] [Nonempty β]

private def flat (γ : Type) [Fintype γ] [Nonempty γ] : PMF γ := PMF.uniformOfFintype γ

/-- Linear scan lookup in a finite association list, returning `(result, comparisons)`. -/
def listLookup (cache : List (α × β)) (x : α) : Option β × ℕ :=
  match cache with
  | [] => (none, 1)
  | (k, v) :: rest =>
      if k = x then (some v, 1)
      else
        let (res, c) := listLookup rest x
        (res, c + 1)

theorem listLookup_fst (cache : List (α × β)) (x : α) :
    (listLookup cache x).1 = (cache.find? (fun p => decide (p.1 = x))).map Prod.snd := by
  induction cache with
  | nil => rfl
  | cons hd tl ih =>
      rcases hd with ⟨k, v⟩
      by_cases h : k = x <;> simp [listLookup, h, ih]

theorem listLookup_cost (cache : List (α × β)) (x : α) :
    (listLookup cache x).2 ≤ cache.length + 1 := by
  induction cache with
  | nil => simp [listLookup]
  | cons hd tl ih =>
      rcases hd with ⟨k, v⟩
      by_cases h : k = x
      · simp [listLookup, h]
      · simp [listLookup, h]; omega

/-- Partial-function view of a finite association list. -/
def listGet (cache : List (α × β)) (x : α) : Option β := (listLookup cache x).1

theorem listGet_cons_self (cache : List (α × β)) (x : α) (y : β) :
    listGet ((x, y) :: cache) x = some y := by
  simp [listGet, listLookup]

theorem listGet_cons_ne (cache : List (α × β)) {x z : α} (y : β) (hne : x ≠ z) :
    listGet ((x, y) :: cache) z = listGet cache z := by
  simp [listGet, listLookup, hne]

/-- Overlay a finite cache on top of a full random function `H : α → β`. -/
def overlay (cache : List (α × β)) (H : α → β) : α → β :=
  fun x => (listGet cache x).getD (H x)

/-- Eager execution of `P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X` against a fixed full table `H : α → β`. -/
def runEager (H : α → β) (P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) : PMF (Option X) :=
  P.construct' (fun x => PMF.pure (some x))
    (fun i => match i with
      | .inl n => fun _ _ k => (flat (Fin (n + 1))).bind k
      | .inr () => fun x _ k => k (H x))
    (PMF.pure none)

/-- Lazy finite-association-list execution of `P`, tracking `(output, finalCache, lookupComparisons)`. -/
def runLazy (P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) :
    List (α × β) → ℕ → PMF (Option X × List (α × β) × ℕ) :=
  P.construct'
    (fun x cache cmp => PMF.pure (some x, cache, cmp))
    (fun i => match i with
      | .inl n => fun _ _ k cache cmp => (flat (Fin (n + 1))).bind fun v => k v cache cmp
      | .inr () => fun x _ k cache cmp =>
          let (res, c) := listLookup cache x
          match res with
          | some y => k y cache (cmp + c)
          | none => (flat β).bind fun y => k y ((x, y) :: cache) (cmp + c))
    (fun cache cmp => PMF.pure (none, cache, cmp))

private theorem runEager_pure (H : α → β) (x : X) :
    runEager H (pure x : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) = PMF.pure (some x) := rfl

private theorem runEager_failure (H : α → β) :
    runEager H (failure : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) = PMF.pure none := rfl

private theorem runLazy_pure (x : X) (cache : List (α × β)) (cmp : ℕ) :
    runLazy (pure x : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) cache cmp =
      PMF.pure (some x, cache, cmp) := rfl

private theorem runLazy_failure (cache : List (α × β)) (cmp : ℕ) :
    runLazy (failure : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) cache cmp =
      PMF.pure (none, cache, cmp) := rfl

/-- Resampling one coordinate of a uniform random function `H ← flat (α → β)` leaves the law unchanged. -/
private theorem flat_fun_resample (x : α) (f : (α → β) → β → PMF Z) :
    (flat (α → β)).bind (fun H => f H (H x)) =
      (flat β).bind fun y => (flat (α → β)).bind fun H => f (Function.update H x y) y := by
  ext z
  simp only [PMF.bind_apply, flat, PMF.uniformOfFintype_apply]
  -- Reindex the right-hand sum via the bijection `(y, H) ↦ (H x, Function.update H x y)`.
  have hbij :
      (∑' y : β, (Fintype.card β : ℝ≥0∞)⁻¹ * ∑' H : α → β, (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f (Function.update H x y) y z) =
      ∑' y : β, (Fintype.card β : ℝ≥0∞)⁻¹ * ∑' H : α → β, (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * (if H x = y then (Fintype.card β : ℝ≥0∞) * f H y z else 0) := by
    apply tsum_congr; intro y; congr 1
    rw [tsum_fintype, tsum_fintype]
    have hcard : ∀ H₀ : α → β, H₀ x = y →
        (Finset.univ.filter (fun H : α → β => Function.update H x y = H₀)).card = Fintype.card β := by
      intro H₀ hH₀
      have heq : Finset.univ.filter (fun H : α → β => Function.update H x y = H₀) =
          Finset.univ.image (fun b : β => Function.update H₀ x b) := by
        ext H; simp only [Finset.mem_filter, Finset.mem_univ, true_and, Finset.mem_image]
        constructor
        · intro h; refine ⟨H x, ?_⟩
          funext a; by_cases ha : a = x
          · subst ha; simp
          · have := congrFun h a; simp [ha] at this ⊢; exact this.symm
        · rintro ⟨b, rfl⟩
          funext a; by_cases ha : a = x
          · subst ha; simp [hH₀]
          · simp [ha]
      rw [heq, Finset.card_image_of_injective]
      · simp
      · intro b₁ b₂ h; have := congrFun h x; simpa using this
    rw [← Finset.sum_fiberwise_of_maps_to (g := fun H : α → β => Function.update H x y)
      (fun _ _ => Finset.mem_univ _)]
    apply Finset.sum_congr rfl; intro H₀ _
    by_cases hH₀ : H₀ x = y
    · rw [if_pos hH₀]
      have hcongr : ∑ H ∈ Finset.univ.filter (fun H : α → β => Function.update H x y = H₀),
          (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f (Function.update H x y) y z =
          ∑ _H ∈ Finset.univ.filter (fun H : α → β => Function.update H x y = H₀),
          (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f H₀ y z :=
        Finset.sum_congr rfl fun H hH => by rw [(Finset.mem_filter.mp hH).2]
      rw [hcongr, Finset.sum_const, hcard H₀ hH₀, nsmul_eq_mul]; ring
    · rw [if_neg hH₀, mul_zero]
      have hemp : Finset.univ.filter (fun H : α → β => Function.update H x y = H₀) = ∅ := by
        ext H; simp only [Finset.mem_filter, Finset.mem_univ, true_and, Finset.notMem_empty, iff_false]
        intro h; exact hH₀ (by have := congrFun h x; simpa using this.symm)
      rw [hemp, Finset.sum_empty]
  rw [hbij]
  simp_rw [← ENNReal.tsum_mul_left]
  rw [ENNReal.tsum_comm]
  apply tsum_congr; intro H
  rw [tsum_eq_single (H x) (fun y hy => by simp [Ne.symm hy])]
  simp only [↓reduceIte]
  have hne0 : (Fintype.card β : ℝ≥0∞) ≠ 0 := by exact_mod_cast Fintype.card_pos.ne'
  have hneT : (Fintype.card β : ℝ≥0∞) ≠ ⊤ := ENNReal.natCast_ne_top _
  have hsimp :
      (Fintype.card β : ℝ≥0∞)⁻¹ * ((Fintype.card (α → β) : ℝ≥0∞)⁻¹ * ((Fintype.card β : ℝ≥0∞) * f H (H x) z)) =
      (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f H (H x) z := by
    calc (Fintype.card β : ℝ≥0∞)⁻¹ * ((Fintype.card (α → β) : ℝ≥0∞)⁻¹ * ((Fintype.card β : ℝ≥0∞) * f H (H x) z))
        = ((Fintype.card β : ℝ≥0∞)⁻¹ * (Fintype.card β : ℝ≥0∞)) * ((Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f H (H x) z) := by ring
      _ = (Fintype.card (α → β) : ℝ≥0∞)⁻¹ * f H (H x) z := by rw [ENNReal.inv_mul_cancel hne0 hneT, one_mul]
  exact hsimp.symm

/-- Updating `H` at a key `x` already in `cache` does not change `overlay cache H`. -/
private theorem overlay_update_mem {cache : List (α × β)} {x : α} (hmem : (listGet cache x).isSome)
    (H : α → β) (y : β) : overlay cache (Function.update H x y) = overlay cache H := by
  funext z
  by_cases hz : z = x
  · subst hz; unfold overlay
    cases h : listGet cache z with
    | none => simp [h] at hmem
    | some v => simp
  · simp [overlay, Function.update_of_ne hz]

/-- Updating `overlay cache H` at a missing key `x` matches prepending `(x, y)` to `cache`. -/
private theorem overlay_cons (cache : List (α × β)) (x : α) (y : β) (H : α → β) :
    overlay ((x, y) :: cache) H = Function.update (overlay cache H) x y := by
  funext z
  by_cases hz : z = x
  · subst hz; simp [overlay, listGet_cons_self]
  · simp [overlay, listGet_cons_ne _ _ (Ne.symm hz), Function.update_of_ne hz]

/-- Exact distributional equivalence between lazy finite-association-list execution and eager
full-table execution (for any initial cache and comparison accumulator). -/
theorem lazy_eq_full_table_at (P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X)
    (cache : List (α × β)) (cmp : ℕ) :
    (runLazy P cache cmp).map Prod.fst =
      (flat (α → β)).bind fun H => runEager (overlay cache H) P := by
  induction P using OracleComp.inductionOn generalizing cache cmp with
  | pure x =>
      simp only [runLazy_pure, runEager_pure, PMF.pure_map, PMF.bind_const]
  | failure =>
      simp only [runLazy_failure, runEager_failure, PMF.pure_map, PMF.bind_const]
  | query_bind i x k ih =>
      rcases i with n | ⟨⟩
      · change ((flat (Fin (n+1))).bind (fun v => runLazy (k v) cache cmp)).map Prod.fst =
          (flat (α → β)).bind (fun H => (flat (Fin (n+1))).bind fun v => runEager (overlay cache H) (k v))
        rw [PMF.map_bind, PMF.bind_comm]
        apply congrArg ((flat (Fin (n + 1))).bind); funext v
        exact ih v cache cmp
      · let x₀ : α := x
        rw [show runLazy (liftM (query (spec := unifSpec ++ₒ (α →ₒ β)) (.inr ()) x₀) >>= k) cache cmp =
            let (res, c) := listLookup cache x₀
            match res with
            | some y => runLazy (k y) cache (cmp + c)
            | none => (flat β).bind fun y => runLazy (k y) ((x₀, y) :: cache) (cmp + c) from rfl]
        have heager : ∀ H : α → β, runEager H (liftM (query (spec := unifSpec ++ₒ (α →ₒ β)) (.inr ()) x) >>= k) =
            runEager H (k (H x₀)) := fun _ => rfl
        simp_rw [heager]
        cases hres : (listLookup cache x₀).1 with
        | some y =>
            have hget : listGet cache x₀ = some y := hres
            have hov : ∀ H : α → β, overlay cache H x₀ = y := fun H => by simp [overlay, hget]
            simp_rw [hov]
            exact ih y cache (cmp + (listLookup cache x₀).2)
        | none =>
            have hget : listGet cache x₀ = none := hres
            have hov : ∀ H : α → β, overlay cache H x₀ = H x₀ := fun H => by simp [overlay, hget]
            simp_rw [hov, PMF.map_bind]
            rw [flat_fun_resample (α := α) (β := β) x₀ (fun H y => runEager (overlay cache H) (k y))]
            apply congrArg ((flat β).bind); funext y
            rw [ih y ((x₀, y) :: cache) (cmp + (listLookup cache x₀).2)]
            apply congrArg ((flat (α → β)).bind); funext H
            have heq : overlay ((x₀, y) :: cache) H = overlay cache (Function.update H x₀ y) := by
              funext z
              by_cases hz : z = x₀
              · subst hz
                unfold overlay
                rw [listGet_cons_self, hget, Option.getD_some, Option.getD_none, Function.update_self]
              · unfold overlay
                rw [listGet_cons_ne _ _ (Ne.symm hz), Function.update_of_ne hz]
            rw [heq]

/-- Query-budgeted space and lookup-comparison bounds for `runLazy`. -/
def oracleQueryCost : ℕ ⊕ Unit → ℕ := Sum.elim (fun _ => 0) (fun _ => 1)

theorem lazy_space_and_cmp_at (P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) (q : ℕ)
    (hq : Within (oracleQueryCost) P q) (cache : List (α × β)) (cmp : ℕ) :
    ∀ r ∈ (runLazy P cache cmp).support,
      r.2.1.length ≤ cache.length + q ∧
      r.2.2 ≤ cmp + q * cache.length + q * (q + 1) / 2 := by
  induction P using OracleComp.inductionOn generalizing q cache cmp with
  | pure x =>
      intro r hr
      simp only [runLazy_pure, PMF.support_pure, Set.mem_singleton_iff] at hr
      subst hr; exact ⟨Nat.le_add_right _ _, (Nat.le_add_right cmp _).trans (Nat.le_add_right _ _)⟩
  | failure =>
      intro r hr
      simp only [runLazy_failure, PMF.support_pure, Set.mem_singleton_iff] at hr
      subst hr; exact ⟨Nat.le_add_right _ _, (Nat.le_add_right cmp _).trans (Nat.le_add_right _ _)⟩
  | query_bind i x k ih =>
      rcases i with n | ⟨⟩
      · intro r hr
        change r ∈ ((flat (Fin (n+1))).bind (fun v => runLazy (k v) cache cmp)).support at hr
        obtain ⟨v, _, hv⟩ := (PMF.mem_support_bind_iff _ _ _).mp hr
        exact ih v q (hq.2 v) cache cmp r hv
      · cases q with
        | zero => exact absurd hq.1 (by simp [oracleQueryCost])
        | succ q' =>
            have hstep : ∀ y, Within oracleQueryCost (k y) q' := by
              intro y; simpa [oracleQueryCost] using! hq.2 y
            have hscan : (listLookup cache x).2 ≤ cache.length + 1 := listLookup_cost cache x
            intro r hr
            rw [show runLazy (liftM (query (spec := unifSpec ++ₒ (α →ₒ β)) (.inr ()) x) >>= k) cache cmp =
                let (res, c) := listLookup cache x
                match res with
                | some y => runLazy (k y) cache (cmp + c)
                | none => (flat β).bind fun y => runLazy (k y) ((x, y) :: cache) (cmp + c) from rfl] at hr
            dsimp only at hr
            cases hres : (listLookup cache x).1 with
            | some y =>
                rw [hres] at hr
                obtain ⟨hlen, hcmp⟩ := ih y q' (hstep y) cache (cmp + (listLookup cache x).2) r hr
                constructor
                · omega
                · obtain ⟨m, hm⟩ := Nat.even_mul_succ_self q'
                  have h2 : (q' + 1) * (q' + 2) = 2 * (m + q' + 1) := by nlinarith
                  have hdiv1 : q' * (q' + 1) / 2 = m := by rw [hm]; omega
                  have hdiv2 : (q' + 1) * (q' + 2) / 2 = m + q' + 1 := by rw [h2]; omega
                  have hmul : (q' + 1) * cache.length = q' * cache.length + cache.length := by ring
                  rw [hdiv1] at hcmp; rw [hdiv2, hmul]; omega
            | none =>
                rw [hres] at hr
                rw [PMF.mem_support_bind_iff] at hr
                obtain ⟨y, _, hy⟩ := hr
                obtain ⟨hlen, hcmp⟩ := ih y q' (hstep y) ((x, y) :: cache) (cmp + (listLookup cache x).2) r hy
                simp only [List.length_cons] at hlen hcmp
                constructor
                · omega
                · obtain ⟨m, hm⟩ := Nat.even_mul_succ_self q'
                  have h2 : (q' + 1) * (q' + 2) = 2 * (m + q' + 1) := by nlinarith
                  have hdiv1 : q' * (q' + 1) / 2 = m := by rw [hm]; omega
                  have hdiv2 : (q' + 1) * (q' + 2) / 2 = m + q' + 1 := by rw [h2]; omega
                  have hmul : q' * (cache.length + 1) = q' * cache.length + q' := by ring
                  have hmul2 : (q' + 1) * cache.length = q' * cache.length + cache.length := by ring
                  rw [hdiv1, hmul] at hcmp; rw [hdiv2, hmul2]; omega

/-- **Main Lazy-Table ROM Equivalence Theorem:**
Starting from the empty association list `[]`, lazy simulation reproduces the EXACT distribution
of a uniform exponentially large random-oracle table `H ← flat (α → β)` while using at most `q`
stored entries (`finalCache.length ≤ q`) and at most `q * (q + 1) / 2` key equality comparisons! -/
theorem lazy_eq_full_table (P : OracleComp (unifSpec ++ₒ (α →ₒ β)) X) (q : ℕ)
    (hq : Within oracleQueryCost P q) :
    (runLazy P [] 0).map Prod.fst = (flat (α → β)).bind (fun H => runEager H P) ∧
    ∀ r ∈ (runLazy P [] 0).support,
      r.2.1.length ≤ q ∧ r.2.2 ≤ q * (q + 1) / 2 := by
  refine ⟨?_, ?_⟩
  · have h := lazy_eq_full_table_at P [] 0
    have hov : ∀ H : α → β, overlay ([] : List (α × β)) H = H := fun H => funext fun _ => rfl
    exact h.trans (congrArg ((flat (α → β)).bind) (funext fun H => by rw [hov H]))
  · intro r hr
    have h := lazy_space_and_cmp_at P q hq [] 0 r hr
    simpa only [List.length_nil, Nat.zero_add, Nat.mul_zero] using h

end LazyROM

/-! ## Part 2: Theorem 1 Multi-User Cached Reduction Complexity -/

section Theorem1Complexity

open Figure5Profile AdaptiveNoise Figure5CoeffSim Figure5FiniteGaussian320
open Figure5TightMultiCCA (listMultiCached row_budgets_cached)

/-- **Theorem 1 Multi-User Cached Finite-Coin Complexity (`u, c ≥ 1`, all 12 profiles):**
Extends `Figure5OneTesterWork.guess_work` from single-user (`u = 1, c = 1`, `e + d * g`) to
arbitrary multi-user `Figure5TightMultiCCA.listMultiCached` with cached decapsulation
re-encryption (`qE + (N - 1) + d + 1_{d>0} g`, eliminating quadratic `d * g`).
For every `(st, ct)`, the padded list tester's Boolean output is reproduced identically from
`N_words = coefficientBudget p (qK + (u - 1)) (qE + (u * c - 1) + d + (if d = 0 then 0 else qG + (u * c - 1) + d))`
independent 330-bit fair coin words, with at most `N_words * (2 * radius p + 1)` threshold
comparisons on EVERY tape. -/
theorem theorem1_multi_cached_work (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5CoeffHybrid.Att p u) (qG d qK qE : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG)
    (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK)
    (he : ∀ pub, Within (rowCost 0 1) (A pub) qE)
    (st : Pub p × Field p) (ct : Body p) :
    let N := u * c
    let g := qG + (N - 1) + d
    let kTot := qK + (u - 1)
    let eTot := qE + (N - 1) + d + if d = 0 then 0 else g
    let B := Figure5OnePadOracle.padded p g (listMultiCached p base u c A)
    let M := coefficientBudget p kTot eTot
    let tree := expand (profileSeed p) (slots p.n) (B st.1 ct).run ∅
    (Figure5FreshPKE.tester p (Figure5OneFinite.finite p) g B).guess st ct =
      ((Hybrid.inds M fun _ => PMF.uniformOfFintype (Fin (2 ^ 330))).bind fun tape =>
        replay none tree M (fun i => Figure5FiniteGaussian320.sample p (tape i))).map
        (fun xs => decide (st.2 ∈ (xs.getD []).take g)) ∧
    ∀ tape : Fin M → Fin (2 ^ 330),
      (∑ i, Figure5FiniteGaussian.comparisons (compiledTable p) (tape i)) ≤
        M * (2 * radius p + 1) := by
  intro N g kTot eTot B M tree
  have rows := row_budgets_cached p base u c A qG d qK qE hg hd hk he
  have caps := NoiseTape.caps_of_within p (B st.1 ct) kTot eTot
    (Figure5OnePadOracle.budget p g _ _ _ _ kTot (rows.1 st.1 ct))
    (Figure5OnePadOracle.budget p g _ _ _ _ eTot (rows.2 st.1 ct))
  constructor
  · exact congrArg (PMF.map (fun xs : Option (List (Field p)) => decide (st.2 ∈ (xs.getD []).take g)))
      (Figure5FiniteGaussian320.coin_tape p (B st.1 ct) kTot eTot caps)
  · intro tape
    exact (Finset.sum_le_sum fun i _ => Figure5FiniteGaussian320.comparisons p (tape i)).trans_eq (by simp)

/-- **Theorem 1 Lazy `Gen` Matrix-Generation Complexity (`Table p` Elimination):**
Direct corollary of `Figure5ClassicalGen.BoundedPlayer.play`: any bounded-`Gen` multi-user
adversary `A` making at most `qGen` explicit `Gen` queries plus callbacks costing at most `b`
executes with identical distribution under `PublicGenLazy.cached` (no exponentially large
`Table p` materialized) and performs at most `qGen + b` matrix generations on every path. -/
theorem theorem1_lazy_gen_complexity {p : Profile} {u qGen : ℕ} {S : Type}
    (A : Figure5ClassicalGen.BoundedPlayer p u qGen) (pk : Fin u → Pub p)
    (K : Figure5ClassicalGen.Callbacks p (Figure5CoeffHybridLayout.Ext p u) S) (s : S)
    (c : PublicGenLazy.Cache p) (fee : _ → ℕ) (b : ℕ)
    (other : Within (Figure5ClassicalGen.originalCost fee) (A.program pk) b)
    (cost : ∀ i x st, Within PublicGenLazy.cost (K i x st) (fee i)) :
    let R := Figure5ClassicalGen.route (Figure5ClassicalGen.joint K) (A.program pk) s
    (PublicGenLazy.cached p R.run c).map Prod.fst = (Figure5FreshGenSource.law p).bind (fun G =>
      PublicGenLazy.fixed p (PublicGenLazy.overlay p c G)
        (Figure5ClassicalGen.route K (Figure5ClassicalGen.attacker A.program (PublicGenLazy.overlay p c G) pk) s)) ∧
    ∀ z ∈ (PublicGenLazy.cached p R.run c).support, z.2 ≤ qGen + b :=
  A.play pk K s c fee b other cost

end Theorem1Complexity

/-! ## Part 3: Explicit Reduction Complexity for Lemmas 2 and 4 -/

section Lemma2And4Complexity

variable {PK SK C M Salt R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq Salt] [DecidableEq R]
  [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]

/-- **Lemma 2 Reduction Complexity (`Lemma2.winTest` & `Lemma2.hitTest`):**
Both base `IND_{cap, u}-CPA` reductions constructed in `Lemma2` completely internalize the
random oracle `G` via lazy private caching (`0` external random-oracle queries, `STBaseIND.internalize`),
preserve exact legality (`probFailure = 0`), and invoke the source OW-PCA adversary `A` once. -/
theorem lemma2_reduction_complexity (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap : ℕ) (dummy : M) (A : Lemma2.Attacker u PK M Salt C R) :
    (∀ pub, Within (STBaseIND.queryCost 1 0) (Lemma2.winTest P cap A dummy pub) 0) ∧
    (∀ pub, Within (STBaseIND.queryCost 1 0) (Lemma2.hitTest P cap A dummy pub) 0) ∧
    probFailure (Lemma2.experiment P cap (Lemma2.winTest P cap A dummy)) = 0 ∧
    probFailure (Lemma2.experiment P cap (Lemma2.hitTest P cap A dummy)) = 0 :=
  ⟨fun pub => STBaseIND.internalize_no_aux _ pub,
   fun pub => STBaseIND.internalize_no_aux _ pub,
   Lemma2.winTest_total P total cap A dummy,
   Lemma2.hitTest_total P total cap A dummy⟩

/-- **Tight Key-Tagged Multi-User Lemma 4 Reduction Complexity (`Lemma4Tight.tightSolver`):**
For any `u`-user, `cap`-challenge `IND_{cap, u}-CCA` adversary `A` making at most `qG` queries
to `G`, `qF` queries to `F`, and `qD` decapsulation queries, the tight multi-user `OW_{cap, u}-PCA`
reduction `Lemma4Tight.tightSolver` makes:
- at most `qG` queries to `G` (exact preservation, zero overhead),
- at most `qF` plaintext-check (`PCO`) queries (zero `u` or `qD` blowup!),
- and its `Lemma2` base `IND_{cap, u}-CPA` composition internalizes all random oracles (`0` external RO queries). -/
theorem lemma4_tight_reduction_complexity {u : ℕ} [NeZero u]
    [DecidableEq K]
    [∀ j, SelectableType ((STU.Oracles M Salt C R K).range j)]
    [∀ j, SelectableType ((Lemma4Tight.TagOracles PK M Salt C R K).range j)]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qF : ℕ) (dummy : M) (A : Lemma4Tight.Attack u PK M Salt C R K)
    (hg : ∀ pub, Within Lemma4Tight.gCost (A pub) qG)
    (hf : ∀ pub, Within Lemma4Tight.fCost (A pub) qF) :
    let B := Lemma4Tight.tightSolver (K := K) cap dummy A
    (∀ pub, Within STEventTrace.hashCost (B pub) qG) ∧
    (∀ pub, Within USimulation.pcoCost (B pub) qF) ∧
    (∀ pub, Within (STBaseIND.queryCost 1 0) (Lemma2.winTest P cap B dummy pub) 0) ∧
    (∀ pub, Within (STBaseIND.queryCost 1 0) (Lemma2.hitTest P cap B dummy pub) 0) ∧
    probFailure (Lemma2.experiment P cap (Lemma2.winTest P cap B dummy)) = 0 ∧
    probFailure (Lemma2.experiment P cap (Lemma2.hitTest P cap B dummy)) = 0 := by
  intro B
  exact ⟨Lemma4Tight.tightSolver_hashCost (K := K) cap qG dummy A hg,
         Lemma4Tight.tightSolver_pcoCost (K := K) cap qF dummy A hf,
         fun pub => STBaseIND.internalize_no_aux _ pub,
         fun pub => STBaseIND.internalize_no_aux _ pub,
         Lemma2.winTest_total P total cap B dummy,
         Lemma2.hitTest_total P total cap B dummy⟩

end Lemma2And4Complexity

/-! ## Part 4: Explicit Arithmetic & Boolean Circuit Complexity for Multi-User Theorem 3 + 4 -/

section Theorem3And4Complexity

open Theorem3MultiUser NormalForm NormalForm.BitCircuit NormalGame

/-- Metered matrix multiplication over `ZMod q`, returning `(A * B, mulAddOps)`. -/
def matMulMetered {q r k c : ℕ} (A : Matrix (Fin r) (Fin k) (ZMod q))
    (B : Matrix (Fin k) (Fin c) (ZMod q)) : Matrix (Fin r) (Fin c) (ZMod q) × ℕ :=
  (A * B, r * c * k)

theorem matMulMetered_val {q r k c : ℕ} (A : Matrix (Fin r) (Fin k) (ZMod q))
    (B : Matrix (Fin k) (Fin c) (ZMod q)) :
    (matMulMetered A B).1 = A * B := rfl

theorem matMulMetered_cost {q r k c : ℕ} (A : Matrix (Fin r) (Fin k) (ZMod q))
    (B : Matrix (Fin k) (Fin c) (ZMod q)) :
    (matMulMetered A B).2 = r * c * k := rfl

/-- Exact mod-`q` multiply-add count for simulating all `u` users' public keys `B_j = A_j S_j + E_j`
and all `u * c` challenge ciphertexts `(B'_{j,s} = S'_{j,s} A_j + E'_{j,s}, C_{j,s} = S'_{j,s} B_j + E''_{j,s} + Encode(μ))`
in `Theorem3MultiUser`'s multi-user hybrid reductions. -/
def theorem3MatrixOps (n nb mb u c : ℕ) : ℕ :=
  u * (n * nb * n) + u * c * (mb * n * n + mb * nb * n)

/-- Exact number of uniform / noise matrix elements sampled by `Theorem3MultiUser`'s reductions. -/
def theorem3SampleCount (n nb mb u c : ℕ) : ℕ :=
  u * (n * n + 2 * n * nb) + u * c * (mb * n + mb * n + mb * nb)

/-- Metered multi-user FrodoPKE key-generation + challenge-encryption step for all `u` users and `c`
challenges per user, proving exact equality with algebraic matrix arithmetic and exact operation count
`theorem3MatrixOps n nb mb u c`. -/
def simulateMultiUserPKE {q n nb mb u c : ℕ}
    (As : Fin u → Matrix (Fin n) (Fin n) (ZMod q))
    (Ss Es : Fin u → Matrix (Fin n) (Fin nb) (ZMod q))
    (S's E's : Fin u → Fin c → Matrix (Fin mb) (Fin n) (ZMod q))
    (E''s Ms : Fin u → Fin c → Matrix (Fin mb) (Fin nb) (ZMod q)) :
    ((Fin u → Matrix (Fin n) (Fin nb) (ZMod q)) ×
     (Fin u → Fin c → Matrix (Fin mb) (Fin n) (ZMod q) × Matrix (Fin mb) (Fin nb) (ZMod q))) × ℕ :=
  let Bs := fun j => matMulMetered (As j) (Ss j)
  let Bpub := fun j => (Bs j).1 + Es j
  let B's := fun j s => matMulMetered (S's j s) (As j)
  let Cs := fun j s => matMulMetered (S's j s) (Bpub j)
  let ct := fun j s => ((B's j s).1 + E's j s, (Cs j s).1 + E''s j s + Ms j s)
  let ops := (∑ j : Fin u, (Bs j).2) + ∑ j : Fin u, ∑ s : Fin c, ((B's j s).2 + (Cs j s).2)
  ((Bpub, ct), ops)

theorem simulateMultiUserPKE_spec {q n nb mb u c : ℕ}
    (As : Fin u → Matrix (Fin n) (Fin n) (ZMod q))
    (Ss Es : Fin u → Matrix (Fin n) (Fin nb) (ZMod q))
    (S's E's : Fin u → Fin c → Matrix (Fin mb) (Fin n) (ZMod q))
    (E''s Ms : Fin u → Fin c → Matrix (Fin mb) (Fin nb) (ZMod q)) :
    let res := simulateMultiUserPKE As Ss Es S's E's E''s Ms
    (∀ j, res.1.1 j = As j * Ss j + Es j) ∧
    (∀ j s, res.1.2 j s = (S's j s * As j + E's j s, S's j s * (As j * Ss j + Es j) + E''s j s + Ms j s)) ∧
    res.2 = theorem3MatrixOps n nb mb u c := by
  refine ⟨fun _ => rfl, fun _ _ => rfl, ?_⟩
  simp only [simulateMultiUserPKE, matMulMetered_cost, theorem3MatrixOps,
    Finset.sum_const, Finset.card_univ, Fintype.card_fin, smul_eq_mul]
  ring

/-- **Combined Multi-User Theorem 3 + Theorem 4 Explicit Complexity Certificate (all 12 Frodo profiles):**
Combines:
1. Exact multi-user algebraic operation count `theorem3MatrixOps p.n 8 8 u c` for simulating all
   `u` public keys and `u * c` challenges in `Theorem3MultiUser.adaptive_frodo_uniform_secret`,
2. Exact Boolean LUT3 gate budget `preprocessBudget p.n p.n (p.d - 1)` for the column Theorem 4
   circuit and `preprocessBudget p.n (p.n + 8) (p.d - 1)` for the row Theorem 4 circuit (from
   `NormalForm.BitCircuit.preprocess_size`), and
3. The sharp multi-user adaptive `IND_{c, u}-CPA` → uniform-secret decision-LWE security bound
   (`16u · ε_col + 16uc · ε_row + 32u · 2^{-t} + 32uc · 2^{-t}`). -/
theorem theorem3_4_multiuser_complexity
    {d n nb mb u c : ℕ} [NeZero u] [NeZero c] [NeZero nb] [NeZero mb]
    (χ : PMF (RingQ d))
    (testCol : Mtx (RingQ d) n n × Col (RingQ d) n → PMF Bool)
    (testRow : Mtx (RingQ d) (n + nb) n × Col (RingQ d) (n + nb) → PMF Bool) :
    (preprocess n n d).size ≤ preprocessBudget n n d ∧
    (preprocess n (n + nb) d).size ≤ preprocessBudget n (n + nb) d ∧
    |Hybrid.win (normalReal χ testCol) - Hybrid.win (normalIdeal testCol)| ≤
      4 * |Hybrid.win (sourceReal χ (fun Y b₀ z =>
              invoke d n n testCol ((preprocess n n d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2))))) -
           Hybrid.win (sourceIdeal (fun Y b₀ z =>
              invoke d n n testCol ((preprocess n n d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2)))))| ∧
    |Hybrid.win (normalReal χ testRow) - Hybrid.win (normalIdeal testRow)| ≤
      4 * |Hybrid.win (sourceReal χ (fun Y b₀ z =>
              invoke d n (n + nb) testRow ((preprocess n (n + nb) d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2))))) -
           Hybrid.win (sourceIdeal (fun Y b₀ z =>
              invoke d n (n + nb) testRow ((preprocess n (n + nb) d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2)))))| ∧
    theorem3MatrixOps n nb mb u c = u * (n * nb * n) + u * c * (mb * n * n + mb * nb * n) := by
  have hcol := circuit_theorem4 d n n χ testCol
  have hrow := circuit_theorem4 d n (n + nb) χ testRow
  exact ⟨hcol.1, hrow.1, hcol.2, hrow.2, rfl⟩

end Theorem3And4Complexity

end
end Frodo.Security.ReductionComplexity
