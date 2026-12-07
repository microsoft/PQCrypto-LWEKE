import SecurityProofs.Figure5.PriorInputsROM
import Batteries.Tactic.OpenPrivate

/-! Audit hidden re-encryption attempts along a public simulator's adaptive
execution. Each audit reads the *same* G₂ table, including if earlier silent
attempts used this row. A failed audit returns only unit. Its negative test
is dropped when bounding the future, so repeated attempts cost one ordinary
single-ciphertext spreadness term each. -/
namespace Frodo.Security.Figure5FreshAccept
open Games OracleComp OracleSpec JointROM DeferredSampling UCCAAverage USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000

abbrev Raw (D R K SS : Type) := hashSpec D R K SS
abbrev Audit (D R K SS V : Type) := PublicOracles (Raw D R K SS) ++ₒ (V →ₒ Unit)
abbrev Bits := List Bool
def cost : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inr _ => 1 | _ => 0
def mark (i : ℕ ⊕ HashIndex) (a : (PublicOracles (Raw D R K SS)).domain i)
    (visible : Finset Bits) : Finset Bits :=
  match i,a with | .inr .G₂,x => insert x visible | _,_ => visible

/-- A positive private audit stops this observation. All public replies and
all private probes use the same random oracle. -/
def watch (addr : V → Bits) (hit : V → R → Bool)
    (A : OracleComp (Audit D R K SS V) X) : Finset Bits → PublicComp (Raw D R K SS) Bool :=
  A.construct' (fun _ _ => pure false) (fun i x _ k vis => match i,x,k with
    | .inl j,t,cont => OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) j t) >>= fun y =>
        cont y (mark (D:=D) (R:=R) (K:=K) (SS:=SS) j t vis)
    | .inr (),t,cont => if addr t ∈ vis then cont () vis else do
        let v ← hquery .G₂ (addr t)
        if hit t v.1 then return true else cont () vis)
    (fun _ => pure false)

private abbrev mass (c : (Raw D R K SS).QueryCache) [SelectableType D] [SelectableType (R×K)]
    [SelectableType SS] (A : PublicComp (Raw D R K SS) Bool) := (probOutput (close c A) true).toReal

variable {D R K SS V X : Type} [Fintype D] [Nonempty D] [SelectableType D]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [SelectableType (R×K)]
  [Fintype SS] [Nonempty SS] [SelectableType SS]

private instance outF (i : HashIndex) : Fintype ((Raw D R K SS).range i) := by
  cases i <;> dsimp [Raw,hashSpec,OracleSpec.range] <;> infer_instance
private instance outN (i : HashIndex) : Nonempty ((Raw D R K SS).range i) := by
  cases i <;> dsimp [Raw,hashSpec,OracleSpec.range] <;> infer_instance

open private ROMExt.covered ROMExt.reachable ROMExt.covered_mean from SecurityProofs.Shared.ROMExt

/-- Reading an unexposed cell to test a claim costs its marginal probability,
even when the remaining program may read that same cell. -/
theorem peek (c : (Raw D R K SS).QueryCache) (a : Bits) (hit : R → Bool)
    (k : PublicComp (Raw D R K SS) Bool) (fresh : c .G₂ a = none) :
    mass c (hquery .G₂ a >>= fun v => if hit v.1 then pure true else k) ≤
      mean (fun r => if hit r then (1:ℝ) else 0) + mass c k := by
  let test : PublicComp (Raw D R K SS) Bool := hquery .G₂ a >>= fun v => pure (hit v.1)
  let both : PublicComp (Raw D R K SS) Bool := hquery .G₂ a >>= fun v => if hit v.1 then pure true else k
  let sc : ROMExt.Cover (Raw D R K SS) := fun i =>
    ROMExt.reachable both.run i ∪ ROMExt.reachable test.run i ∪ ROMExt.reachable k.run i
  have cb : ROMExt.covered sc both := fun _ _ h => Finset.mem_union_left _ (Finset.mem_union_left _ h)
  have ct : ROMExt.covered sc test := fun _ _ h => Finset.mem_union_left _ (Finset.mem_union_right _ h)
  have ck : ROMExt.covered sc k := fun _ _ h => Finset.mem_union_right _ h
  have sum : mass c both ≤ mass c test + mass c k := by
    dsimp only [mass]
    rw [ROMExt.covered_mean both sc cb,ROMExt.covered_mean test sc ct,ROMExt.covered_mean k sc ck,← mean_add]
    apply mean_le; intro T
    let F := ROMExt.complete sc c T
    have look : fixed F ((hquery .G₂ a : PublicComp (Raw D R K SS) (R×K))) = pure (F .G₂ a) := by
      exact simulateQ_query _ (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₂) a)
    change (probOutput (fixed F both) true).toReal ≤ (probOutput (fixed F test) true).toReal + _
    simp only [both,test,fixed,simulateQ_bind,show simulateQ _ ((hquery .G₂ a : PublicComp (Raw D R K SS) (R×K))) = _ from look,pure_bind]
    cases e : hit (F .G₂ a).1 <;> simp [e,probOutput_pure,F]
  apply sum.trans_eq
  congr 1
  dsimp only [mass,test,hquery]
  erw [miss_step (H:=Raw D R K SS) c .G₂ a fresh,uniform_then]
  change mean (fun v : R×K => (probOutput (close (c.cacheQuery .G₂ a v) (pure (hit v.1))) true).toReal) = _
  rw [mean_prod]
  apply congrArg mean; funext r
  cases e : hit r <;> simp [e,close,probOutput_pure]

private theorem retain (x a : Bits) (s : Finset Bits) (ha : a ∈ s) : a ∈ insert x s := Finset.mem_insert_of_mem ha
private theorem new_entry (x : Bits) (s : Finset Bits) : x ∈ insert x s := Finset.mem_insert_self ..

/-- Public reads are the only operations inserting addresses into the visible
set. The initial set can contain honest rows sampled before this execution. -/
theorem watch_bound_safe (addr : V → Bits) (hit : V → R → Bool) (ε : ℝ) (pos : 0 ≤ ε)
    (spread : ∀ v, mean (fun r => if hit v r then (1:ℝ) else 0) ≤ ε)
    (A : OracleComp (Audit D R K SS V) X) (q : ℕ) (budget : Within cost A q)
    (vis : Finset Bits) (c : (Raw D R K SS).QueryCache)
    (inert : ∀ t v, c .G₂ (addr t) = some v → addr t ∉ vis → hit t v.1 = false) :
    mass c (watch addr hit A vis) ≤ (q:ℝ)*ε := by
  induction A using OracleComp.inductionOn generalizing c vis q with
  | pure | failure => simpa [watch,OracleComp.construct',mass,close] using (mul_nonneg (Nat.cast_nonneg q) pos)
  | query_bind i x k ih =>
    obtain ⟨b,rest⟩ := budget
    rcases i with (n | j) | ⟨⟩
    · change (probOutput (close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) x) >>= _)) true).toReal ≤ _
      erw [private_step (H:=Raw D R K SS) c n x]
      exact STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) pos) (fun v =>
        ih v q (rest v) vis c inert)
    · change (probOutput (close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr j) x) >>= _)) true).toReal ≤ _
      cases h : c j x with
      | some v =>
        erw [hit_step (H:=Raw D R K SS) c j x v h]
        apply ih v q (rest v)
        intro t val hv away
        cases j with
        | G₁ => exact inert t val hv away
        | F => exact inert t val hv away
        | G₂ => exact inert t val hv (fun hv => away (retain x _ vis hv))
      | none =>
        erw [miss_step (H:=Raw D R K SS) c j x h]
        apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) pos)
        intro v
        apply ih v q (rest v)
        intro t val hv away
        cases j with
        | G₁ => exact inert t val (by simpa [QueryCache.cacheQuery,Function.update] using hv) away
        | F => exact inert t val (by simpa [QueryCache.cacheQuery,Function.update] using hv) away
        | G₂ =>
          have ne : addr t ≠ x := by rintro eq; exact away (eq ▸ new_entry x vis)
          exact inert t val (by simpa [QueryCache.cacheQuery,Function.update,ne] using hv)
            (fun ht => away (retain x _ vis ht))
    · change 1 ≤ q at b
      change mass c (if addr x ∈ vis then watch addr hit (k ()) vis else _) ≤ _
      have tail := ih () (q-1) (rest ()) vis c inert
      have arithmetic : (q:ℝ)*ε = ε + ((q-1:ℕ):ℝ)*ε := by
        rw [Nat.cast_sub b,Nat.cast_one]; ring
      rw [arithmetic]
      split
      · linarith
      next missing =>
        cases h : c .G₂ (addr x) with
        | none =>
          exact (peek c (addr x) (hit x) (watch addr hit (k ()) vis) h).trans (add_le_add (spread x) tail)
        | some v =>
          unfold mass hquery
          erw [hit_step (H:=Raw D R K SS) c .G₂ _ v h]
          simp only [inert x v h missing,Bool.false_eq_true,if_false]
          exact tail.trans (le_add_of_nonneg_left pos)

/-- Special case in which every previously allocated derivation row is visible. -/
theorem watch_bound (addr : V → Bits) (hit : V → R → Bool) (ε : ℝ) (pos : 0 ≤ ε)
    (spread : ∀ v, mean (fun r => if hit v r then (1:ℝ) else 0) ≤ ε)
    (A : OracleComp (Audit D R K SS V) X) (q : ℕ) (budget : Within cost A q)
    (vis : Finset Bits) (c : (Raw D R K SS).QueryCache)
    (covers : ∀ a, (c .G₂ a).isSome → a ∈ vis) :
    mass c (watch addr hit A vis) ≤ (q:ℝ)*ε :=
  watch_bound_safe addr hit ε pos spread A q budget vis c
    (fun t _ hv absent => (absent (covers (addr t) (by simp [hv]))).elim)

end
end Frodo.Security.Figure5FreshAccept
