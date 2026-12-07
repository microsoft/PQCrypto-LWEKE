import SecurityProofs.AppendixC.UChallenge

/-! # Lazy public oracle, eager table and independent private coins

Each private uniform query draws a fresh answer. Each public oracle address
draws its answer once. Failure and arbitrary output types are supported.
-/
namespace Frodo.Security.MixedROM
open OracleComp OracleSpec Games DeferredSampling UChallenge
open scoped Classical
noncomputable section

variable {D K α : Type} [DecidableEq D] [Fintype D] [Fintype K] [Nonempty K] [SelectableType K]

private def fill (c : UChallenge.Cache D K) (F : D → K) (a : D) : K :=
  (c () a).getD (F a)

omit [Fintype D] [Fintype K] [Nonempty K] [SelectableType K] in
private theorem fill_update (c : UChallenge.Cache D K) (a : D) (h : c () a = none)
    (v : K) (F : D → K) : fill c (Function.update F a v) = fill (c.cacheQuery () a v) F := by
  funext d
  by_cases e : d = a
  · subst d; simp [fill, h]
  · simp [fill, e, Function.update_of_ne e]

omit [SelectableType K] in
/-- Swapping a fresh value into a full uniform table leaves its joint law
with the value seen at that address unchanged. -/
theorem swap_mean (a : D) (f : (D → K) → K → ℝ) :
    mean (fun F => f F (F a)) = mean (fun v => mean (fun F => f (Function.update F a v) v)) := by
  let g := fun b : (D → K) × K => f b.1 (b.1 a)
  let e := HiddenHash.swapEntry (O := K) a
  have he : mean (fun x => g (e x)) = mean g := by unfold mean; rw [e.sum_comp]
  calc
    _ = mean g := by rw [mean_prod]; simp [g]
    _ = mean (fun b : (D → K) × K => f (Function.update b.1 a b.2) b.2) := by
      simpa [e,g,HiddenHash.swapEntry] using he.symm
    _ = _ := (mean_prod _).trans (mean_comm _)

omit [DecidableEq D] [Fintype D] [Fintype K] [Nonempty K] [SelectableType K] in
theorem fixed_read (F : D → K) (a : D) (f : K → PublicComp (D →ₒ K) α) :
    fixed F (read a >>= f) = fixed F (f (F a)) := by
  simp only [fixed, UChallenge.read, simulateQ_query_bind]
  change (pure (F a) >>= _) = _
  rw [pure_bind]
  rfl

omit [DecidableEq D] [Fintype D] [Fintype K] [Nonempty K] [SelectableType K] in
theorem fixed_coin (F : D → K) (n : ℕ) (f : Fin (n+1) → PublicComp (D →ₒ K) α) :
    fixed F (coin n () >>= f) = ($[0..n]) >>= fun y => fixed F (f y) := by
  simp only [fixed, UChallenge.coin, simulateQ_query_bind]
  rfl

omit [Fintype D] [Fintype K] [Nonempty K] in
private theorem close_coin (c : UChallenge.Cache D K) (n : ℕ)
    (f : Fin (n+1) → PublicComp (D →ₒ K) α) :
    close c (coin n () >>= f) = ($[0..n]) >>= fun y => close c (f y) := by
  exact close_draw c ($[0..n]) f

private theorem coin_mean {β : Type} (n : ℕ) (f : Fin (n+1) → ProbComp β) (x : β) :
    (probOutput (($[0..n]) >>= f) x).toReal = mean (fun y => (probOutput (f y) x).toReal) := by
  exact uniform_then f x

theorem close_as_mean (p : PublicComp (D →ₒ K) α) (c : UChallenge.Cache D K) (x : α) :
    (probOutput (close c p) x).toReal = mean (fun F : D → K => (probOutput (fixed (fill c F) p) x).toReal) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure y => simp [close, fixed]
  | failure => simp [close, fixed, StateT.run'_eq, StateT.run_failure']
  | query_bind j t k ih =>
    cases j with
    | inl n =>
      cases t
      change (probOutput (close c (coin n () >>= k)) x).toReal =
        mean (fun F => (probOutput (fixed (fill c F) (coin n () >>= k)) x).toReal)
      simp_rw [close_coin, fixed_coin, coin_mean]
      rw [mean_comm]
      apply congrArg mean
      exact funext fun y => ih y c
    | inr j =>
      cases j
      change (probOutput (close c (read t >>= k)) x).toReal =
        mean (fun F => (probOutput (fixed (fill c F) (read t >>= k)) x).toReal)
      simp_rw [fixed_read]
      cases hit : c () t with
      | some v =>
        rw [close_hit c t v hit, ih v c]
        simp only [fill, hit, Option.getD_some]
      | none =>
        rw [close_miss c t hit, uniform_then]
        have fresh (F : D → K) : fill c F t = F t := by simp [fill,hit]
        simp_rw [fresh]
        let g := fun (F : D → K) (v : K) => (probOutput (fixed (fill c F) (k v)) x).toReal
        rw [show (fun F : D → K => (probOutput (fixed (fill c F) (k (F t))) x).toReal) =
          (fun F => g F (F t)) from rfl, swap_mean]
        apply congrArg mean
        funext v
        rw [ih v (c.cacheQuery () t v)]
        simp only [g, fill_update c t hit]

/-- A finite, lazy random oracle agrees with averaging a fixed public table
over all functions. The adversary's private uniform draws run inside each
table experiment and can be interleaved adaptively with public reads. -/
theorem runROM_as_mean (p : PublicComp (D →ₒ K) α) (x : α) :
    (probOutput (Games.runROM p) x).toReal =
      mean (fun F : D → K => (probOutput (UChallenge.fixed F p) x).toReal) :=
  close_as_mean p ∅ x


end
end Frodo.Security.MixedROM
