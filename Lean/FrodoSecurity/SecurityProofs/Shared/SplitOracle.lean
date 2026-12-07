import SecurityProofs.Shared.Games

/-! The two outputs of the public hash G₂ in Definition 11 can be obtained
from independent random oracles. All three interfaces accept arbitrary
bitstrings. Separate lazy caches preserve repeated and adaptive queries. -/
namespace Frodo.Security.SplitOracle
open OracleSpec OracleComp SimOracle Games
noncomputable section

inductive Field | digest | seed | key | shared deriving DecidableEq

@[reducible] def splitSpec (D R K S : Type) : OracleSpec Field
  | .digest => (List Bool, D)
  | .seed => (List Bool, R)
  | .key => (List Bool, K)
  | .shared => (List Bool, S)

variable {D R K S : Type}

local instance decH : (hashSpec D R K S).DecidableEq :=
  ⟨fun i => by cases i <;> exact inferInstanceAs (DecidableEq (List Bool)), fun _ => Classical.decEq _⟩
local instance decT : (splitSpec D R K S).DecidableEq :=
  ⟨fun i => by cases i <;> exact inferInstanceAs (DecidableEq (List Bool)), fun _ => Classical.decEq _⟩

/-- Project every cached G₂ answer into the seed and key caches. -/
def splitCache (c : (hashSpec D R K S).QueryCache) : (splitSpec D R K S).QueryCache
  | .digest => c .G₁
  | .seed => fun x => (c .G₂ x).map Prod.fst
  | .key => fun x => (c .G₂ x).map Prod.snd
  | .shared => c .F

private theorem split_digest (c : (hashSpec D R K S).QueryCache) (x : List Bool) (y : D) :
    splitCache (c.cacheQuery .G₁ x y) = (splitCache c).cacheQuery .digest x y := by
  funext i t
  cases i
  case digest =>
    by_cases ht : t = x
    · subst ht; simp [splitCache]
    · simp [splitCache, ht]
  all_goals simp [splitCache]

private theorem split_shared (c : (hashSpec D R K S).QueryCache) (x : List Bool) (y : S) :
    splitCache (c.cacheQuery .F x y) = (splitCache c).cacheQuery .shared x y := by
  funext i t
  cases i
  case shared =>
    by_cases ht : t = x
    · subst ht; simp [splitCache]
    · simp [splitCache, ht]
  all_goals simp [splitCache]

private theorem split_pair (c : (hashSpec D R K S).QueryCache) (x : List Bool) (r : R) (k : K) :
    splitCache (c.cacheQuery .G₂ x (r,k)) =
      ((splitCache c).cacheQuery .seed x r).cacheQuery .key x k := by
  funext i t
  cases i
  case seed =>
    by_cases ht : t = x
    · subst ht; simp [splitCache]
    · simp [splitCache, ht]
  case key =>
    by_cases ht : t = x
    · subst ht; simp [splitCache]
    · simp [splitCache, ht]
  all_goals simp [splitCache]

variable [Fintype R] [Fintype K] [Inhabited R] [Inhabited K]
variable [SelectableType D] [SelectableType R] [SelectableType K] [SelectableType S]

local instance selH (i : HashIndex) : SelectableType ((hashSpec D R K S).range i) := by
  cases i <;> dsimp [hashSpec, OracleSpec.range] <;> infer_instance
local instance selT (i : Field) : SelectableType ((splitSpec D R K S).range i) := by
  cases i <;> dsimp [splitSpec, OracleSpec.range] <;> infer_instance

/-- Each read of G₂ issues two queries to the independent field-indexed
random oracle. G₁ and F keep their own caches as well. -/
def separate : QueryImpl (hashSpec D R K S) (StateT (splitSpec D R K S).QueryCache ProbComp) where
  impl | query i x => match i, x with
    | .G₁, x => randomOracle.impl (query Field.digest x)
    | .G₂, x => do
      let r ← randomOracle.impl (query Field.seed x)
      let k ← randomOracle.impl (query Field.key x)
      return (r,k)
    | .F, x => randomOracle.impl (query Field.shared x)

private theorem field_step {α β : Type} (q : OracleQuery (hashSpec D R K S) α)
    (c : (hashSpec D R K S).QueryCache)
    (f : α → (splitSpec D R K S).QueryCache → ProbComp β) :
    ((randomOracle.impl q).run c >>= fun (v,s) => f v (splitCache s)) =
    ((separate.impl q).run (splitCache c) >>= fun (v,s) => f v s) := by
  rcases q with ⟨i,x⟩
  cases i with
  | G₁ =>
    change ((randomOracle.impl (query (spec := hashSpec D R K S) .G₁ x)).run c >>= _) =
      ((randomOracle.impl (query (spec := splitSpec D R K S) .digest x)).run (splitCache c) >>= _)
    cases h : c .G₁ x with
    | none =>
      rw [lazy_fresh (H := hashSpec D R K S) c .G₁ x h,
          lazy_fresh (H := splitSpec D R K S) (splitCache c) .digest x h]
      simp only [bind_assoc, OracleComp.pure_bind_eq, split_digest, selH, selT]
    | some y =>
      rw [lazy_repeat (H := hashSpec D R K S) c .G₁ x y h,
          lazy_repeat (H := splitSpec D R K S) (splitCache c) .digest x y h]
      simp only [OracleComp.pure_bind_eq]
  | F =>
    change ((randomOracle.impl (query (spec := hashSpec D R K S) .F x)).run c >>= _) =
      ((randomOracle.impl (query (spec := splitSpec D R K S) .shared x)).run (splitCache c) >>= _)
    cases h : c .F x with
    | none =>
      rw [lazy_fresh (H := hashSpec D R K S) c .F x h,
          lazy_fresh (H := splitSpec D R K S) (splitCache c) .shared x h]
      simp only [bind_assoc, OracleComp.pure_bind_eq, split_shared, selH, selT]
    | some y =>
      rw [lazy_repeat (H := hashSpec D R K S) c .F x y h,
          lazy_repeat (H := splitSpec D R K S) (splitCache c) .shared x y h]
      simp only [OracleComp.pure_bind_eq]
  | G₂ =>
    change ((randomOracle.impl (query (spec := hashSpec D R K S) .G₂ x)).run c >>= _) =
      ((((randomOracle.impl (query (spec := splitSpec D R K S) .seed x)).run (splitCache c)) >>=
        fun (r, s1) => (randomOracle.impl (query (spec := splitSpec D R K S) .key x)).run s1 >>=
          fun (k, s2) => pure ((r, k), s2)) >>= _)
    cases h : c .G₂ x with
    | none =>
      have hr : splitCache c .seed x = none := by simp [splitCache,h]
      have hk (r : R) : ((splitCache c).cacheQuery .seed x r) .key x = none := by
        simp [splitCache, h]
      rw [lazy_fresh (H := hashSpec D R K S) c .G₂ x h,
          lazy_fresh (H := splitSpec D R K S) (splitCache c) .seed x hr]
      simp only [bind_assoc, OracleComp.pure_bind_eq]
      change (((·, ·) <$> ($ᵗ R) <*> ($ᵗ K)) >>= _) = _
      simp only [seq_eq_bind, map_eq_bind_pure_comp, bind_assoc, Function.comp_apply,
        OracleComp.pure_bind_eq, split_pair]
      congr 1; funext r
      rw [lazy_fresh (H := splitSpec D R K S) ((splitCache c).cacheQuery .seed x r) .key x (hk r)]
      simp only [bind_assoc, OracleComp.pure_bind_eq]
    | some v =>
      have hr : splitCache c .seed x = some v.1 := by simp [splitCache,h]
      have hk : splitCache c .key x = some v.2 := by simp [splitCache,h]
      rw [lazy_repeat (H := hashSpec D R K S) c .G₂ x v h,
          lazy_repeat (H := splitSpec D R K S) (splitCache c) .seed x v.1 hr]
      simp only [OracleComp.pure_bind_eq, bind_assoc]
      rw [lazy_repeat (H := splitSpec D R K S) (splitCache c) .key x v.2 hk]
      simp only [OracleComp.pure_bind_eq]

private abbrev combined :=
  (idOracle ++ₛₒ randomOracle :
    QueryImpl (PublicOracles (hashSpec D R K S)) (StateT (hashSpec D R K S).QueryCache ProbComp))
private abbrev independent :=
  (idOracle ++ₛₒ separate :
    QueryImpl (PublicOracles (hashSpec D R K S)) (StateT (splitSpec D R K S).QueryCache ProbComp))

private theorem coin_combined (i : ℕ) (t : unifSpec.domain i) (c : (hashSpec D R K S).QueryCache) :
    (combined.impl (query (Sum.inl i) t)).run c =
      (do let a ← (query (spec := unifSpec) i t : ProbComp _); return (a,c)) := rfl

omit [Fintype R] [Fintype K] [Inhabited R] [Inhabited K] in
private theorem coin_independent (i : ℕ) (t : unifSpec.domain i) (c : (splitSpec D R K S).QueryCache) :
    (independent.impl (query (Sum.inl i) t)).run c =
      (do let a ← (query (spec := unifSpec) i t : ProbComp _); return (a,c)) := rfl

private theorem program_step {α β : Type} (g : PublicComp (hashSpec D R K S) α)
    (c : (hashSpec D R K S).QueryCache) (f : α → (splitSpec D R K S).QueryCache → ProbComp β) :
    ((simulateQ combined g).run c >>= fun (v,s) => f v (splitCache s)) =
    ((simulateQ independent g).run (splitCache c) >>= fun (v,s) => f v s) := by
  induction g using OracleComp.inductionOn generalizing c with
  | pure x => simp
  | failure => simp
  | query_bind i t g ih =>
    simp only [simulateQ_query_bind, StateT.run_bind, bind_assoc, Function.comp_apply]
    cases i with
    | inl i =>
      rw [coin_combined, coin_independent]
      simp only [bind_assoc, pure_bind]
      congr 1
      funext y
      exact ih y c
    | inr i =>
      simp only [combined, independent, SimOracle.append_apply_inr, monadLift_self]
      trans ((randomOracle.impl (query i t)).run c >>= fun (v,s) =>
        (simulateQ independent (g v)).run (splitCache s) >>= fun (z,u) => f z u)
      · congr 1
        funext p
        exact ih p.1 p.2
      · exact field_step (query i t) c (fun v s =>
          (simulateQ independent (g v)).run s >>= fun (z,u) => f z u)

def runSeparate (g : PublicComp (hashSpec D R K S) α) : ProbComp α :=
  (simulateQ independent g).run' ∅

/-- Equality as probabilistic computations for every adaptive Definition-11
program, including programs making repeated queries at arbitrary bitstrings. -/
theorem runROM_eq_runSeparate (g : PublicComp (hashSpec D R K S) α) :
    Games.runROM g = runSeparate g := by
  have h := program_step g ∅ (fun x _ => pure x)
  have init : splitCache (∅ : (hashSpec D R K S).QueryCache) = ∅ := by
    funext i x
    cases i <;> rfl
  rw [init] at h
  simpa only [runSeparate, Games.runROM, StateT.run'_eq, map_eq_bind_pure_comp,
    Function.comp_def, combined] using h

end
end Frodo.Security.SplitOracle
