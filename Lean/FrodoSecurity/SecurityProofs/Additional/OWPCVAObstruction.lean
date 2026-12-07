import SecurityProofs.AppendixC.USimulation

/-! Exact black-box cost of reconstructing CVO from equality-only PCO on an
opaque, nonexcluded ciphertext. Fix the public view and any coins: the
unknown decryption is an `Option M`. Neither the ciphertext nor any other
query is assumed to leak it. This is an oracle-model obstruction, not a
Frodo-specific complexity lower bound. -/
namespace Frodo.Security.OWPCVABridge.Obstruction

open OracleComp OracleSpec Frodo.Security.USimulation

variable {M α : Type}

abbrev PCOSpec (M : Type) := M →ₒ Bool

/-- Along the all-false path, record every queried message, including repeats
and queries before failure. -/
def misses (p : OracleComp (PCOSpec M) α) : List M :=
  p.construct' (fun _ => []) (fun _ m _ k => m :: k false) []

/-- Equality-only plaintext checking for the fixed unknown decoder output. -/
def reply [DecidableEq M] (d : Option M) : QueryImpl (PCOSpec M) Option where
  impl | query () m => some (decide (d = some m))

/-- The `none` and `some m` worlds cannot be distinguished if the all-false
path never asks about `m`. Includes aborts and adaptive branching. -/
theorem same_if_missing [DecidableEq M] (p : OracleComp (PCOSpec M) α) (m : M)
    (hm : m ∉ misses p) : simulateQ (reply none) p = simulateQ (reply (some m)) p := by
  induction p using OracleComp.inductionOn with
  | pure => simp only [simulateQ_pure]
  | failure => simp only [simulateQ_failure]
  | query_bind i x k ih =>
    cases i
    change m ∉ x :: misses (k false) at hm
    have hne : m ≠ x := fun hx => hm (List.mem_cons.mpr (Or.inl hx))
    have hn : m ∉ misses (k false) := fun h => hm (List.mem_cons.mpr (Or.inr h))
    rw [simulateQ_query_bind, simulateQ_query_bind]
    have h₀ : (reply (none : Option M)).impl (query (spec := PCOSpec M) () x) = some false := rfl
    have h₁ : (reply (some m)).impl (query (spec := PCOSpec M) () x) = some false := by
      change some (decide (some m = some x)) = some false
      simp [hne]
    rw [h₀, h₁]
    exact ih false hn

/-- An exact black-box CVO must query every message along the rejection path. -/
theorem all_on_reject [DecidableEq M] (p : OracleComp (PCOSpec M) Bool)
    (exactV : ∀ d : Option M, simulateQ (reply d) p = some d.isSome) (m : M) : m ∈ misses p := by
  by_contra hm
  have h := same_if_missing p m hm
  rw [exactV, exactV] at h
  cases h

/-- A prefix bound counts each query on the all-false path, even on abort. -/
theorem misses_le (p : OracleComp (PCOSpec M) α) {n : Nat}
    (hp : Within (fun _ => 1) p n) : (misses p).length ≤ n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure => exact Nat.zero_le n
  | failure => exact Nat.zero_le n
  | query_bind i x k ih =>
    cases i
    have h : 1 ≤ n ∧ ∀ b, Within (fun _ => 1) (k b) (n - 1) := hp
    change (x :: misses (k false)).length ≤ n
    have bound := ih false (h.2 false)
    simp only [List.length_cons]
    omega

/-- With only equality queries and no public information distinguishing the
possible decoder outputs, fewer than `|M|` worst-case PCO queries cannot give
an exact CVO. The bound is on the actual prefix cost, not expected queries. -/
theorem card_le_budget [Fintype M] [DecidableEq M] (p : OracleComp (PCOSpec M) Bool)
    {n : Nat} (hp : Within (fun _ => 1) p n)
    (exactV : ∀ d : Option M, simulateQ (reply d) p = some d.isSome) : Fintype.card M ≤ n := by
  have he : (misses p).toFinset = Finset.univ := by
    ext m
    simp only [List.mem_toFinset, Finset.mem_univ, iff_true]
    exact all_on_reject p exactV m
  calc
    Fintype.card M = (misses p).toFinset.card := by rw [he, Finset.card_univ]
    _ ≤ (misses p).length := List.toFinset_card_le _
    _ ≤ n := misses_le p hp

end Frodo.Security.OWPCVABridge.Obstruction
