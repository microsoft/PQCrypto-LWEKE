import SecurityProofs.Shared.JointROM

/-! Extensionality for a finite family of random oracles with arbitrary input
types and finite output types. A well-founded interactive program can read
only finitely many addresses across all of its possible responses and private
coin draws. Two programs are compared on one shared finite cover. -/
namespace Frodo.Security.ROMExt
open Games OracleComp OracleSpec JointROM DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {ι α : Type} {H : OracleSpec ι} [DecidableEq ι] [H.DecidableEq]
  [Fintype ι] [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)]
  [∀ i, SelectableType (H.range i)]

abbrev Cover (H : OracleSpec ι) := (i : ι) → Finset (H.domain i)

private def address (i : ι) (a : H.domain i) : Cover H :=
  Function.update (fun _ => ∅) i {a}

private def reachable : FreeMonad (OracleQuery (PublicOracles H)) α → Cover H
  | .pure _ => fun _ => ∅
  | .roll (.query (.inl n) _) k => fun j =>
    Finset.univ.biUnion (fun y : Fin (n+1) => reachable (k y) j)
  | .roll (.query (.inr i) a) k => fun j =>
    address i a j ∪ Finset.univ.biUnion (fun y : H.range i => reachable (k y) j)

private def covered (s : Cover H) (p : PublicComp H α) := ∀ i, reachable p.run i ⊆ s i

abbrev restricted (s : Cover H) : OracleSpec ι := fun i => (s i,H.range i)

private instance finDom (s : Cover H) (i : ι) : Fintype ((restricted s).domain i) := inferInstanceAs (Fintype (s i))
private instance finOut (s : Cover H) (i : ι) : Fintype ((restricted s).range i) := inferInstanceAs (Fintype (H.range i))
private instance inhabitedOut (s : Cover H) (i : ι) : Nonempty ((restricted s).range i) := inferInstanceAs (Nonempty (H.range i))

private noncomputable instance restrictDec (s : Cover H) : (restricted s).DecidableEq where
  domain_decidableEq' := fun i => inferInstanceAs (DecidableEq (s i))
  range_decidableEq' := fun i => inferInstanceAs (DecidableEq (H.range i))

def complete (s : Cover H) (c : H.QueryCache) (T : Tables (restricted s)) : Tables H :=
  fun i a => (c i a).getD (if h : a ∈ s i then T i ⟨a,h⟩ else Classical.choice inferInstance)

private theorem complete_put (s : Cover H) (c : H.QueryCache) (i : ι) (a : H.domain i) (inside : a ∈ s i)
    (miss : c i a = none) (v : H.range i) (T : Tables (restricted s)) :
    complete s c (put (H:=restricted s) T i ⟨a,inside⟩ v) = complete s (c.cacheQuery i a v) T := by
  funext j b
  by_cases eq : j = i
  · subst j
    by_cases eb : b = a
    · subst b; simp [complete, inside, put, miss]
    · have ne (hm : b ∈ s i) : (⟨b,hm⟩ : s i) ≠ ⟨a,inside⟩ := fun h => eb (congrArg Subtype.val h)
      by_cases bin : b ∈ s i <;> simp [complete, put, bin, eb, Function.update_of_ne eb, ne]
  · simp [complete, put, eq, Function.update_of_ne eq]

set_option maxHeartbeats 800000 in
private theorem covered_mean (p : PublicComp H α) (s : Cover H) (hs : covered s p)
    (c : H.QueryCache) (x : α) :
    (probOutput (close c p) x).toReal =
      mean (fun T : Tables (restricted s) => (probOutput (fixed (complete s c T) p) x).toReal) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure => simp [close,fixed]
  | failure => simp [close,fixed,StateT.run'_eq,StateT.run_failure']
  | query_bind j t k ih =>
    cases j with
    | inl n =>
      cases t
      have sub (y : Fin (n+1)) : covered s (k y) := fun i a h => hs i (Finset.mem_biUnion.mpr ⟨y,by simp,h⟩)
      rw [private_step]
      simp only [fixed,simulateQ_query_bind]
      change (probOutput (($[0..n]) >>= _) x).toReal = mean (fun T : Tables (restricted s) =>
        (probOutput (($[0..n]) >>= fun y => fixed (complete s c T) (k y)) x).toReal)
      simp_rw [show ∀ f : Fin (n+1) → ProbComp α, (probOutput (($[0..n]) >>= f) x).toReal =
          mean (fun y => (probOutput (f y) x).toReal) from fun f => uniform_then f x]
      rw [mean_comm]
      exact congrArg mean (funext fun y => ih y (sub y) c)
    | inr i =>
      have inside : t ∈ s i := hs i (Finset.mem_union_left _ (by simp [address]))
      have sub (y : H.range i) : covered s (k y) := fun j a h => hs j
        (Finset.mem_union_right _ (Finset.mem_biUnion.mpr ⟨y,by simp,h⟩))
      have eval (T : Tables H) :
          fixed T (liftM (query (spec:=PublicOracles H) (.inr i) t) >>= k) = fixed T (k (T i t)) := by
        simp only [fixed,simulateQ_query_bind]; change ((pure (T i t) : ProbComp _) >>= _) = _; rw [pure_bind]; rfl
      simp_rw [eval]
      cases h : c i t with
      | some y => rw [hit_step c i t y h,ih y (sub y) c]; simp only [complete,h,Option.getD_some]
      | none =>
        rw [miss_step c i t h,uniform_then]
        have fr (T : Tables (restricted s)) : complete s c T i t = T i ⟨t,inside⟩ := by simp [complete,h,inside]
        simp_rw [fr]
        let val := fun (T : Tables (restricted s)) (y : H.range i) => (probOutput (fixed (complete s c T) (k y)) x).toReal
        have swap := @resample ι (restricted s) ‹DecidableEq ι› (restrictDec s) ‹Fintype ι› (finDom s)
          (finOut s) (inhabitedOut s) i ⟨t,inside⟩ val
        apply Eq.trans _ swap.symm
        apply congrArg mean; funext y
        rw [ih y (sub y) (c.cacheQuery i t y)]
        simp only [val,complete_put s c i t inside h]

/-- A single finite table cover works for all output observations, including
arbitrary private-coin computations and adaptive public reads. -/
theorem exists_finite_table_average (p : PublicComp H α) :
    ∃ s : Cover H, ∀ x, (probOutput (runROM p) x).toReal =
      mean (fun T : Tables (restricted s) => (probOutput (fixed (complete s ∅ T) p) x).toReal) :=
  ⟨reachable p.run,fun x => covered_mean p _ (fun _ => Finset.Subset.rfl) ∅ x⟩

/-- Comparing the fixed-table probability of one outcome suffices for its
probability in the shared classical ROM, even for infinite bit-string inputs. -/
theorem probOutput_congr (p q : PublicComp H α) (x : α)
    (h : ∀ T : Tables H, probOutput (fixed T p) x = probOutput (fixed T q) x) :
    probOutput (runROM p) x = probOutput (runROM q) x := by
  let s : Cover H := fun i => reachable p.run i ∪ reachable q.run i
  have hp : covered s p := fun i a mem => Finset.mem_union_left _ mem
  have hq : covered s q := fun i a mem => Finset.mem_union_right _ mem
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  change (probOutput (close ∅ p) x).toReal = (probOutput (close ∅ q) x).toReal
  rw [covered_mean p s hp,covered_mean q s hq]
  exact congrArg mean (funext fun t => congrArg ENNReal.toReal (h _))

/-- Equality of full partial output distributions, including failure. -/
theorem runROM_congr (p q : PublicComp H α) (h : ∀ T : Tables H,
    (evalDist (fixed T p)).run = (evalDist (fixed T q)).run) :
    (evalDist (runROM p)).run = (evalDist (runROM q)).run := by
  apply evalDist_ext_probEvent
  intro x
  apply probOutput_congr p q x
  intro T
  exact congrArg (fun d => d (some x)) (h T)

end
end Frodo.Security.ROMExt
