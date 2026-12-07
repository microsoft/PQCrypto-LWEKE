import SecurityProofs.Figure5.SplitWire
import SecurityProofs.Figure5.GameROM
import SecurityProofs.Shared.ROMExt

/-! In the raw three-oracle ROM, retain the final hash as a live lazy oracle
and average the G₂ replies of a challenge-first observer on a finite cover.
The initial cache can contain the honest G₁ and G₂ reads. -/
namespace Frodo.Security.Figure5Public
open Games OracleSpec OracleComp DeferredSampling Figure5Split Figure5GameROM
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS α : Type}
abbrev Bits := List Bool
abbrev Post (R K SS α : Type) := OracleComp (Spec Bits Bits R K SS) α

def embed (p : Post R K SS α) : PublicComp (hashSpec D R K SS) α :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .inl (),a,k => hquery .G₂ a >>= k
    | .inr (),a,k => hquery .F a >>= k) failure

variable [Fintype R] [Fintype K] [Fintype SS] [Nonempty R] [Nonempty K] [Nonempty SS]
  [SelectableType D] [SelectableType (R × K)] [SelectableType SS] [DecidableEq SS]

local instance : Fintype ((hashSpec D R K SS).range .G₂) := inferInstanceAs (Fintype (R×K))
local instance : Nonempty ((hashSpec D R K SS).range .G₂) := inferInstanceAs (Nonempty (R×K))
local instance : Fintype ((hashSpec D R K SS).range .F) := inferInstanceAs (Fintype SS)
local instance : Nonempty ((hashSpec D R K SS).range .F) := inferInstanceAs (Nonempty SS)

private def supportTree : FreeMonad (OracleQuery (Spec Bits Bits R K SS)) α → Finset Bits
  | .pure _ => ∅
  | .roll (.query (.inl ()) a) k =>
    insert a (Finset.univ.biUnion (fun y : R×K => supportTree (k y)))
  | .roll (.query (.inr ()) _) k => Finset.univ.biUnion (fun y : SS => supportTree (k y))

def support (p : Post R K SS α) := supportTree p.run

def base (s : Finset Bits) (T : s → R×K) (a : Bits) : R×K :=
  if h : a ∈ s then T ⟨a,h⟩ else Classical.choice inferInstance

def filled (c : (hashSpec D R K SS).QueryCache) (s : Finset Bits) (T : s → R×K) (a : Bits) :=
  (c .G₂ a).getD (base s T a)

private theorem filled_update (c : (hashSpec D R K SS).QueryCache) (s : Finset Bits)
    (a : Bits) (inside : a ∈ s) (miss : c .G₂ a = none) (y : R×K) (T : s → R×K) :
    filled c s (Function.update T ⟨a,inside⟩ y) = filled (c.cacheQuery .G₂ a y) s T := by
  funext b; by_cases eq : b = a
  · subst b; simp [filled, base, inside, miss]
  · have ne (h : b ∈ s) : (⟨b,h⟩ : s) ≠ ⟨a,inside⟩ := fun he => eq (congrArg Subtype.val he)
    by_cases h : b ∈ s <;> simp [filled, base, h, Function.update, eq, ne]

private theorem g_after_f (c : (hashSpec D R K SS).QueryCache) (a : Bits) (v : SS)
    (s : Finset Bits) (T : s → R×K) : filled (c.cacheQuery .F a v) s T = filled c s T := by
  funext b; simp [filled, show HashIndex.G₂ ≠ HashIndex.F by decide]

private theorem f_after_g (c : (hashSpec D R K SS).QueryCache) (a : Bits) (v : R×K) :
    fPart (c.cacheQuery .G₂ a v) = fPart c := by
  funext i x; simp [fPart,QueryCache.cacheQuery,Function.update]

private theorem f_after_f (c : (hashSpec D R K SS).QueryCache) (a : Bits) (v : SS) :
    fPart (c.cacheQuery .F a v) = (fPart c).cacheQuery () a v := by
  funext i x; cases i; simp [fPart,QueryCache.cacheQuery,Function.update]

abbrev Pr (p : ProbComp Bool) := (probOutput p true).toReal

/-- Every possible G₂ response outside the cache comes from the finite
uniform cover. The final oracle's cache and actual calls stay live. -/
theorem post_mean (p : Post R K SS Bool) (s : Finset Bits) (covers : support p ⊆ s)
    (c : (hashSpec D R K SS).QueryCache) :
    Pr (JointROM.close c (embed p)) =
      mean (fun T : s → R×K => Pr (lazyGame (fPart c) (run (filled c s T) p))) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure | failure => simp [embed,run,OracleComp.construct',JointROM.close,lazyGame,StateT.run'_eq,StateT.run_failure',Pr]
  | query_bind i x k ih =>
    rcases i with ⟨⟩|⟨⟩
    · have inside : x ∈ s := covers (Finset.mem_insert_self ..)
      have sub (y : R×K) : support (k y) ⊆ s := fun b hb => covers (Finset.mem_insert_of_mem <|
        Finset.mem_biUnion.mpr ⟨y,by simp,hb⟩)
      change Pr (JointROM.close c ((liftM (query (spec:=PublicOracles (hashSpec D R K SS))
        (.inr .G₂) x)) >>= fun y => embed (k y))) = mean (fun T : s → R×K =>
          Pr (lazyGame (fPart c) (run (filled c s T) (k (filled c s T x)))))
      cases h : c .G₂ x with
      | some y => erw [JointROM.hit_step (H:=hashSpec D R K SS) c .G₂ x y h (fun y => embed (D:=D) (k y)),ih y (sub y) c]; simp [filled,h]
      | none =>
        erw [JointROM.miss_step (H:=hashSpec D R K SS) c .G₂ x h (fun y => embed (D:=D) (k y))]
        rw [Pr,uniform_then]
        have fr (T : s → R×K) : filled c s T x = T ⟨x,inside⟩ := by simp [filled,h,base,inside]
        simp_rw [fr]
        let f := fun (T : s → R×K) y => Pr (lazyGame (fPart c) (run (filled c s T) (k y)))
        have eq := MixedROM.swap_mean ⟨x,inside⟩ f
        refine Eq.trans ?_ eq.symm
        apply congrArg mean; funext y
        rw [show (probOutput (JointROM.close (c.cacheQuery .G₂ x y) (embed (k y))) true).toReal = _
          from ih y (sub y) _]
        simp only [f,f_after_g,filled_update c s x inside h]
    · have sub (y : SS) : support (k y) ⊆ s := fun b hb => covers (Finset.mem_biUnion.mpr ⟨y,by simp,hb⟩)
      let read (f : SS → OracleComp (Bits →ₒ SS) Bool) := OracleComp.lift (query (spec:=Bits →ₒ SS) () x) >>= f
      change Pr (JointROM.close c (liftM (query (spec:=PublicOracles (hashSpec D R K SS))
        (.inr .F) x) >>= fun y => embed (k y))) = mean (fun T : s → R×K =>
          Pr (lazyGame (fPart c) (read fun y => run (filled c s T) (k y))))
      cases h : c .F x with
      | some v =>
        erw [JointROM.hit_step (H:=hashSpec D R K SS) c .F x v h (fun y => embed (D:=D) (k y)),ih v (sub v) c]
        apply congrArg mean; funext T
        exact congrArg Pr (lazy_hit (fPart c) x v h (fun y => run (filled c s T) (k y))).symm
      | none =>
        erw [JointROM.miss_step (H:=hashSpec D R K SS) c .F x h (fun y => embed (D:=D) (k y))]
        have miss (T : s → R×K) : Pr (lazyGame (fPart c) (read fun y => run (filled c s T) (k y))) =
            mean (fun v => Pr (lazyGame ((fPart c).cacheQuery () x v) (run (filled c s T) (k v)))) := by
          change Pr (lazyGame (fPart c) _) = _
          exact (congrArg Pr (lazy_miss (fPart c) x h _)).trans (uniform_then _ _)
        simp only [miss,Pr,uniform_then]
        rw [mean_comm]
        apply congrArg mean; funext v
        exact (ih v (sub v) _).trans (by simp only [f_after_f,g_after_f])

end
end Frodo.Security.Figure5Public
