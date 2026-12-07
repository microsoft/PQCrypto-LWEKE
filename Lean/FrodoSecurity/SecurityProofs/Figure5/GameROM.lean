import SecurityProofs.AppendixC.UChallenge
import SecurityProofs.Shared.SplitOracle

/-! Stage the two G tables of Definition 11 ahead of the final random oracle.
Both tables accept arbitrary bitstrings, carry their cache across the entire
experiment, and are sampled only at previously unread inputs. -/
namespace Frodo.Security.Figure5GameROM
open Games OracleSpec OracleComp SimOracle
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000

inductive GIndex | G₁ | G₂ deriving DecidableEq

@[reducible] def GSpec (D R K : Type) : OracleSpec GIndex
  | .G₁ => (List Bool,D)
  | .G₂ => (List Bool,R × K)

abbrev GCache (D R K : Type) := (GSpec D R K).QueryCache

variable {D R K SS α β : Type} {ι : Type} {H : OracleSpec ι}

instance hashDec : (hashSpec D R K SS).DecidableEq :=
  ⟨fun _ => Classical.decEq _,fun _ => Classical.decEq _⟩
instance gDec : (GSpec D R K).DecidableEq :=
  ⟨fun _ => Classical.decEq _,fun _ => Classical.decEq _⟩

variable [SelectableType D] [SelectableType (R × K)]

instance gSelect (i : GIndex) : SelectableType ((GSpec D R K).range i) := by
  cases i <;> dsimp [GSpec,OracleSpec.range] <;> infer_instance

instance hashSelect [SelectableType SS] (i : HashIndex) : SelectableType ((hashSpec D R K SS).range i) := by
  cases i <;> dsimp [hashSpec,OracleSpec.range] <;> infer_instance

def cached (i : GIndex) (a : (GSpec D R K).domain i) :
    StateT (GCache D R K) (PublicComp H) ((GSpec D R K).range i) := fun c =>
  match c i a with
  | some v => pure (v,c)
  | none => do
    let v ← liftM ($ᵗ ((GSpec D R K).range i))
    pure (v,c.cacheQuery i a v)

/-- The residual oracle remains live. The same stager works with a tagged
final oracle in an instrumented challenge game. -/
def stager (send : List Bool → PublicComp H SS) :
    QueryImpl (PublicOracles (hashSpec D R K SS)) (StateT (GCache D R K) (PublicComp H)) where
  impl | query i t => match i,t with
    | .inl n,a => liftM (OracleComp.lift (query (spec:=PublicOracles H) (.inl n) a))
    | .inr .G₁,a => cached .G₁ a
    | .inr .G₂,a => cached .G₂ a
    | .inr .F,a => liftM (send a)

abbrev FSpec (SS : Type) := List Bool →ₒ SS

def stageFrom (c : GCache D R K) (p : PublicComp (hashSpec D R K SS) α) : PublicComp (FSpec SS) α :=
  (simulateQ (stager UChallenge.read) p).run' c

def stage (p : PublicComp (hashSpec D R K SS) α) : PublicComp (FSpec SS) α := stageFrom ∅ p

def gPart (c : (hashSpec D R K SS).QueryCache) : GCache D R K
  | .G₁ => c .G₁
  | .G₂ => c .G₂

def fPart (c : (hashSpec D R K SS).QueryCache) : UChallenge.Cache (List Bool) SS :=
  fun _ => c .F

variable [SelectableType SS]

def allFrom (c : (hashSpec D R K SS).QueryCache) (p : PublicComp (hashSpec D R K SS) α) : ProbComp α :=
  (simulateQ (idOracle ++ₛₒ randomOracle :
    QueryImpl (PublicOracles (hashSpec D R K SS)) (StateT (hashSpec D R K SS).QueryCache ProbComp)) p).run' c

private theorem step {I : Type} {O : OracleSpec I} {J : Type} {Q : OracleSpec J}
    (handle : QueryImpl O (StateT X (OracleComp Q))) (state : X) (i : I) (t : O.domain i)
    (k : O.range i → OracleComp O α) :
    (simulateQ handle (liftM (query (spec:=O) i t) >>= k)).run' state =
      ((handle.impl (query i t)).run state >>= fun (a,s) => (simulateQ handle (k a)).run' s) := by
  simp only [simulateQ_query_bind,Function.comp_def,StateT.run'_eq,StateT.run_bind,map_bind]

private theorem g1update (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : D) :
    gPart (c.cacheQuery .G₁ a y) = (gPart c).cacheQuery .G₁ a y := by
  funext i x; cases i <;> simp [gPart,QueryCache.cacheQuery,Function.update]
private theorem g2update (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : R × K) :
    gPart (c.cacheQuery .G₂ a y) = (gPart c).cacheQuery .G₂ a y := by
  funext i x; cases i <;> simp [gPart,QueryCache.cacheQuery,Function.update]
private theorem gfupdate (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : SS) :
    gPart (c.cacheQuery .F a y) = gPart c := by
  funext i x; cases i <;> simp [gPart,QueryCache.cacheQuery,Function.update]
private theorem f1update (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : D) :
    fPart (c.cacheQuery .G₁ a y) = fPart c := by
  funext i x; simp [fPart,QueryCache.cacheQuery,Function.update]
private theorem f2update (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : R × K) :
    fPart (c.cacheQuery .G₂ a y) = fPart c := by
  funext i x; simp [fPart,QueryCache.cacheQuery,Function.update]
private theorem ffupdate (c : (hashSpec D R K SS).QueryCache) (a : List Bool) (y : SS) :
    fPart (c.cacheQuery .F a y) = (fPart c).cacheQuery () a y := by
  funext i x; cases i; simp [fPart,QueryCache.cacheQuery,Function.update]

private theorem all_step (c : (hashSpec D R K SS).QueryCache) (i : HashIndex)
    (a : (hashSpec D R K SS).domain i) (k : (hashSpec D R K SS).range i → PublicComp (hashSpec D R K SS) α) :
    allFrom c (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr i) a) >>= k) =
      ((randomOracle.impl (query (spec:=hashSpec D R K SS) i a)).run c >>= fun (v,s) => allFrom s (k v)) := by
  exact step _ _ _ _ _

theorem stage_step (c : GCache D R K) (i : ℕ ⊕ HashIndex) (a : (PublicOracles (hashSpec D R K SS)).domain i)
    (k : (PublicOracles (hashSpec D R K SS)).range i → PublicComp (hashSpec D R K SS) α) :
    stageFrom c (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) i a) >>= k) =
      (((stager UChallenge.read).impl (query i a)).run c >>= fun (v,s) => stageFrom s (k v)) := by
  exact step _ _ _ _ _

private theorem all_coin (c : (hashSpec D R K SS).QueryCache) (n : ℕ) (a : Unit)
    (k : Fin (n+1) → PublicComp (hashSpec D R K SS) α) :
    allFrom c (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inl n) a) >>= k) =
    ((OracleComp.lift (query (spec:=unifSpec) n a)) >>= fun v => allFrom c (k v)) := by
  unfold allFrom
  rw [step]
  change (((OracleComp.lift (query (spec:=unifSpec) n a)) >>= fun v => pure (v,c)) >>= _) = _
  simp only [bind_assoc,pure_bind]

private theorem stage_coin (c : GCache D R K) (n : ℕ) (a : Unit)
    (k : Fin (n+1) → PublicComp (hashSpec D R K SS) α) :
    stageFrom c (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inl n) a) >>= k) =
    ((liftM (OracleComp.lift (query (spec:=unifSpec) n a) : ProbComp _) : PublicComp (FSpec SS) _) >>=
      fun v => stageFrom c (k v)) := by
  rw [stage_step]
  change ((UChallenge.coin n a >>= fun v => pure (v,c)) >>= fun (v,s) => stageFrom s (k v)) = _
  simp only [bind_assoc,pure_bind]
  rfl

private theorem stage_F (c : GCache D R K) (a : List Bool)
    (k : SS → PublicComp (hashSpec D R K SS) α) :
    stageFrom c (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .F) a) >>= k) =
    (UChallenge.read a >>= fun v => stageFrom c (k v)) := by
  rw [stage_step]
  change ((UChallenge.read a >>= fun v => pure (v,c)) >>= fun (v,s) => stageFrom s (k v)) = _
  simp only [bind_assoc,pure_bind]

theorem close_stageFrom (c : (hashSpec D R K SS).QueryCache) (p : PublicComp (hashSpec D R K SS) α) :
    UChallenge.close (fPart c) (stageFrom (gPart c) p) = allFrom c p := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure x => simp [stageFrom,allFrom,UChallenge.close]
  | failure => simp [stageFrom,allFrom,UChallenge.close,StateT.run'_eq,StateT.run_failure']
  | query_bind i a k ih =>
    cases i with
    | inl n =>
      rw [stage_coin,all_coin,UChallenge.close_draw]
      exact congrArg (fun f => OracleComp.lift (query (spec:=unifSpec) n a) >>= f) (funext fun v => ih v c)
    | inr i =>
      rw [all_step]
      cases i with
      | G₁ =>
        rw [stage_step]
        cases hit : c .G₁ a with
        | some y =>
          rw [Games.lazy_repeat c .G₁ a y hit,pure_bind]
          change UChallenge.close _ ((cached .G₁ a (gPart c)) >>= _) = _
          simp only [cached,show gPart c .G₁ a = some y from hit,pure_bind]
          exact ih y c
        | none =>
          rw [Games.lazy_fresh c .G₁ a hit]
          change UChallenge.close _ ((cached .G₁ a (gPart c)) >>= _) = _
          simp only [cached,show gPart c .G₁ a = none from hit,bind_assoc,pure_bind]
          rw [UChallenge.close_draw]
          congr 1; funext v
          simpa only [g1update,f1update] using ih v (c.cacheQuery .G₁ a v)
      | G₂ =>
        rw [stage_step]
        cases hit : c .G₂ a with
        | some y =>
          rw [Games.lazy_repeat c .G₂ a y hit,pure_bind]
          change UChallenge.close _ ((cached .G₂ a (gPart c)) >>= _) = _
          simp only [cached,show gPart c .G₂ a = some y from hit,pure_bind]
          exact ih y c
        | none =>
          rw [Games.lazy_fresh c .G₂ a hit]
          change UChallenge.close _ ((cached .G₂ a (gPart c)) >>= _) = _
          simp only [cached,show gPart c .G₂ a = none from hit,bind_assoc,pure_bind]
          rw [UChallenge.close_draw]
          congr 1; funext v
          simpa only [g2update,f2update] using ih v (c.cacheQuery .G₂ a v)
      | F =>
        rw [stage_F]
        cases hit : c .F a with
        | some y =>
          rw [Games.lazy_repeat c .F a y hit,pure_bind]
          apply (UChallenge.close_hit (D:=List Bool) (K:=SS) (fPart c) a y hit (fun v => stageFrom (gPart c) (k v))).trans
          exact ih y c
        | none =>
          rw [Games.lazy_fresh c .F a hit]
          apply (UChallenge.close_miss (D:=List Bool) (K:=SS) (fPart c) a hit (fun v => stageFrom (gPart c) (k v))).trans
          simp only [bind_assoc,pure_bind]
          congr 1; funext v
          simpa only [gfupdate,ffupdate] using ih v (c.cacheQuery .F a v)

/-- Closing the residual final oracle yields the original three-oracle
experiment, as probabilistic programs, including aborted paths. -/
theorem stage_correct (p : PublicComp (hashSpec D R K SS) α) :
    Games.runROM (stage p) = Games.runROM p := by
  have e : gPart (∅ : (hashSpec D R K SS).QueryCache) = ∅ := by funext i x; cases i <;> rfl
  have ef : fPart (∅ : (hashSpec D R K SS).QueryCache) = ∅ := by funext i x; cases i; rfl
  simpa only [stage, e, ef, Games.runROM, UChallenge.close, allFrom] using
    close_stageFrom (∅ : (hashSpec D R K SS).QueryCache) p

end
end Frodo.Security.Figure5GameROM
