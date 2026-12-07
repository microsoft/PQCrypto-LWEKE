import SecurityProofs.Shared.MixedROM

/-! Deferred sampling for a finite family of public random oracles with different
input and output types and independent private randomness. -/
namespace Frodo.Security.JointROM
open Games DeferredSampling OracleComp OracleSpec SimOracle
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {ι α : Type} {H : OracleSpec ι} [DecidableEq ι] [H.DecidableEq]
abbrev Tables (H : OracleSpec ι) := (i : ι) → H.domain i → H.range i

def fixedHandler (T : Tables H) : QueryImpl H ProbComp where
  impl | query i a => pure (T i a)

def fixed (T : Tables H) (p : PublicComp H α) : ProbComp α :=
  simulateQ (idOracle ++ₛₒ fixedHandler T : QueryImpl _ ProbComp) p

private def fill (c : H.QueryCache) (T : Tables H) : Tables H := fun i a => (c i a).getD (T i a)

def put (T : Tables H) (i : ι) (a : H.domain i) (v : H.range i) : Tables H :=
  Function.update T i (Function.update (T i) a v)

private theorem fill_put (c : H.QueryCache) (i : ι) (a : H.domain i) (h : c i a = none)
    (v : H.range i) (T : Tables H) : fill c (put T i a v) = fill (c.cacheQuery i a v) T := by
  funext j d
  by_cases e : j = i
  · subst j
    by_cases g : d = a
    · subst d; simp [fill, put, h]
    · simp [fill, put, g, Function.update_of_ne g]
  · simp [fill, put, e, Function.update_of_ne e]

private def swapAt (i : ι) (a : H.domain i) :
    (Tables H × H.range i) ≃ (Tables H × H.range i) := by
  let f := fun p : Tables H × H.range i => (put p.1 i a p.2,p.1 i a)
  have inv : Function.Involutive f := by
    rintro ⟨T,v⟩
    apply Prod.ext
    · funext j b
      by_cases e : j = i
      · subst j; by_cases h : b = a
        · subst b; simp [f,put]
        · simp [f,put,Function.update_of_ne h]
      · simp [f,put,Function.update_of_ne e]
    · simp [f,put]
  exact ⟨f,f,inv,inv⟩

variable [Fintype ι] [∀ i, Fintype (H.domain i)] [∀ i, Fintype (H.range i)]
  [∀ i, Nonempty (H.range i)]

theorem resample (i : ι) (a : H.domain i) (f : Tables H → H.range i → ℝ) :
    mean (fun T => f T (T i a)) = mean (fun v => mean (fun T => f (put T i a v) v)) := by
  let g := fun p : Tables H × H.range i => f p.1 (p.1 i a)
  let e := swapAt (H:=H) i a
  have eqn : mean (fun x => g (e x)) = mean g := by unfold mean; rw [e.sum_comp]
  calc
    _ = mean g := by rw [mean_prod]; simp [g]
    _ = mean (fun p : Tables H × H.range i => f (put p.1 i a p.2) p.2) := by
      simpa [g,e,swapAt,put] using eqn.symm
    _ = _ := (mean_prod _).trans (mean_comm _)

variable [∀ i, SelectableType (H.range i)]
def close (c : H.QueryCache) (p : PublicComp H α) : ProbComp α :=
  (simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl _ (StateT H.QueryCache ProbComp)) p).run' c

omit [Fintype ι] [∀ i, Fintype (H.domain i)] [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)] in
theorem private_step (c : H.QueryCache) (n : ℕ) (t : Unit)
    (k : Fin (n+1) → PublicComp H α) :
    close c (liftM (query (spec:=PublicOracles H) (.inl n) t) >>= k) =
      (liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y => close c (k y) := by
  simp only [close, simulateQ_query_bind,StateT.run'_eq,StateT.run_bind]
  change Prod.fst <$> ((Prod.mk · c) <$> (liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= _) = _
  simp [map_eq_bind_pure_comp, bind_assoc]

omit [Fintype ι] [∀ i, Fintype (H.domain i)] [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)] in
theorem hit_step (c : H.QueryCache) (i : ι) (a : H.domain i)
    (v : H.range i) (hit : c i a = some v) (k : H.range i → PublicComp H α) :
    close c (liftM (query (spec:=PublicOracles H) (.inr i) a) >>= k) = close c (k v) := by
  simp only [close,simulateQ_query_bind,StateT.run'_eq,StateT.run_bind]
  change Prod.fst <$> ((randomOracle.impl (query (spec:=H) i a)).run c >>= _) = _
  rw [lazy_repeat c i a v hit,pure_bind]; rfl

omit [Fintype ι] [∀ i, Fintype (H.domain i)] [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)] in
theorem miss_step (c : H.QueryCache) (i : ι) (a : H.domain i)
    (miss : c i a = none) (k : H.range i → PublicComp H α) :
    close c (liftM (query (spec:=PublicOracles H) (.inr i) a) >>= k) =
      ($ᵗ (H.range i)) >>= fun v => close (c.cacheQuery i a v) (k v) := by
  simp only [close,simulateQ_query_bind,StateT.run'_eq,StateT.run_bind]
  change Prod.fst <$> ((randomOracle.impl (query (spec:=H) i a)).run c >>= _) = _
  rw [lazy_fresh c i a miss]
  simp [map_eq_bind_pure_comp,bind_assoc]

private theorem close_mean (p : PublicComp H α) (c : H.QueryCache) (x : α) :
    (probOutput (close c p) x).toReal =
      mean (fun T : Tables H => (probOutput (fixed (fill c T) p) x).toReal) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure v => simp [close,fixed]
  | failure => simp [close,fixed,StateT.run'_eq,StateT.run_failure']
  | query_bind j t k ih =>
    cases j with
    | inl n =>
      cases t
      rw [private_step]
      simp only [fixed,simulateQ_query_bind]
      change (probOutput (($[0..n]) >>= _) x).toReal = mean (fun T : Tables H =>
        (probOutput (($[0..n]) >>= fun y => fixed (fill c T) (k y)) x).toReal)
      simp_rw [show ∀ f : Fin (n+1) → ProbComp α, (probOutput (($[0..n]) >>= f) x).toReal =
          mean (fun y => (probOutput (f y) x).toReal) from fun f => uniform_then f x]
      rw [mean_comm]
      exact congrArg mean (funext fun y => ih y c)
    | inr i =>
      have eval (T : Tables H) :
          fixed T (liftM (query (spec:=PublicOracles H) (.inr i) t) >>= k) = fixed T (k (T i t)) := by
        simp only [fixed,simulateQ_query_bind]; change ((pure (T i t) : ProbComp _) >>= _) = _; rw [pure_bind]; rfl
      simp_rw [eval]
      cases h : c i t with
      | some y =>
        rw [hit_step c i t y h,ih y c]; simp only [fill,h,Option.getD_some]
      | none =>
        rw [miss_step c i t h,uniform_then]
        have fr (T : Tables H) : fill c T i t = T i t := by simp [fill,h]
        simp_rw [fr]
        rw [resample i t (fun T y => (probOutput (fixed (fill c T) (k y)) x).toReal)]
        apply congrArg mean
        funext y
        rw [ih y (c.cacheQuery i t y)]
        simp only [fill_put c i t h]

/-- Each public oracle has its own consistent uniform table. The sampled table
family is shared by all phases of the program, including the adversary. -/
theorem runROM_as_mean (p : PublicComp H α) (x : α) :
    (probOutput (Games.runROM p) x).toReal =
      mean (fun T : Tables H => (probOutput (fixed T p) x).toReal) := close_mean p ∅ x

end
end Frodo.Security.JointROM
