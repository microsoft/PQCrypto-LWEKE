import SecurityProofs.Figure5.PublicRandomized

/-! An on-demand base list tester. It performs only the observer's actual
off-key G₁ lookups, retaining the lazy table across both public phases.
The finite cover is used solely by the proof of the law of this sampler. -/
namespace Frodo.Security.Figure5PublicLazy
open Games OracleComp OracleSpec Figure5Public Figure5G1Observer Figure5AllPublic
open Figure5Digest Figure5Reveal USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C S M Z D R K SS X Y : Type}
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def draw (c : Figure5Reveal.Cache D R K SS) (i : HashIndex) (a : (Raw D R K SS).domain i) :
    ProbComp ((Raw D R K SS).range i × Figure5Reveal.Cache D R K SS) :=
  match c i a with
  | some v => pure (v,c)
  | none => do let v ← $ᵗ ((Raw D R K SS).range i); pure (v,c.cacheQuery i a v)

/-- Continue through the actual query path and retain all candidate
addresses, including a prefix that ended by aborting. -/
def record (pub : Bits) (d : D) (p : RawObserver D R K SS X) :
    Figure5Reveal.Cache D R K SS → List Bits → PublicComp (Raw D R K SS) (List Bits) :=
  p.construct' (fun _ _ xs => pure xs) (fun i a _ next c xs => match i,a,next with
    | .G₁,a,k => if a = pub then k d c xs else hquery .G₁ a >>= fun t => k t c xs
    | .G₂,a,k => (liftM (draw c .G₂ a)) >>= fun v => k v.1 v.2 (a::xs)
    | .F,a,k => (liftM (draw c .F a)) >>= fun v => k v.1 v.2 xs) (fun _ xs => pure xs)

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [DecidableEq SS]

theorem private_bind (p : ProbComp X) (f : X → ProbComp Y) :
    (liftM (p >>= f) : PublicComp (Raw D R K SS) Y) =
      ((liftM p : PublicComp (Raw D R K SS) X) >>= fun x => liftM (f x)) :=
  OracleComp.liftComp_bind _ _ _

theorem private_pure (x : X) :
    (liftM (pure x : ProbComp X) : PublicComp (Raw D R K SS) X) = pure x := rfl

private theorem draw_law (c : Figure5Reveal.Cache D R K SS) (i : HashIndex)
    (a : (Raw D R K SS).domain i)
    (f : (Raw D R K SS).range i → Figure5Reveal.Cache D R K SS → PublicComp (Raw D R K SS) Y)
    (g : (Raw D R K SS).range i → Figure5Reveal.Cache D R K SS → ProbComp Y)
    (ih : ∀ v c', f v c' = liftM (g v c')) :
    ((liftM (draw c i a)) >>= fun v => f v.1 v.2) = liftM (Figure5Reveal.fetch c i a g) := by
  cases e : c i a with
  | some v => simp only [draw,Figure5Reveal.fetch,e,private_pure,pure_bind,ih]
  | none =>
    simp only [draw,Figure5Reveal.fetch,e,private_bind,private_pure,bind_assoc,pure_bind,ih]

/-- Interpreting G₁ with a fixed table recovers the same completed G₂ log
as compiling the observer with that table patched at the honest key. -/
theorem record_fixed (H : Bits → D) (pub : Bits) (d : D) (p : RawObserver D R K SS X)
    (c : Figure5Reveal.Cache D R K SS) (xs : List Bits) :
    Figure5G1Marginal.fixG1 H (record pub d p c xs) =
      liftM (Figure5Reveal.log (compile (Function.update H pub d) p) c xs) := by
  induction p using OracleComp.inductionOn generalizing c xs with
  | pure | failure => simp [record,compile,Figure5Reveal.log,Figure5G1Marginal.fixG1,OracleComp.construct']
  | query_bind i a k ih =>
    cases i with
    | G₁ =>
      change Figure5G1Marginal.fixG1 H (if a = pub then record pub d (k d) c xs
        else hquery .G₁ a >>= fun y => record pub d (k y) c xs) =
          liftM (Figure5Reveal.log (compile (Function.update H pub d) (k (Function.update H pub d a))) c xs)
      by_cases same : a = pub
      · subst a; rw [if_pos rfl,Function.update_self]; exact ih d c xs
      · rw [if_neg same,Figure5G1Marginal.fixG1_bind,Figure5G1Marginal.fixG1_g1,pure_bind]
        apply (ih (H a) c xs).trans
        apply congrArg (fun y : D => liftM (m:=ProbComp) (n:=PublicComp (Raw D R K SS))
          (Figure5Reveal.log (compile (Function.update H pub d) (k y)) c xs))
        simp [Function.update,same]
    | G₂ =>
      change Figure5G1Marginal.fixG1 H ((liftM (draw c .G₂ a)) >>= fun v => record pub d (k v.1) v.2 (a::xs)) =
        liftM (Figure5Reveal.fetch c .G₂ a (fun y c' => Figure5Reveal.log (compile (Function.update H pub d) (k y)) c' (a::xs)))
      rw [Figure5G1Marginal.fixG1_bind,fix_coin]
      exact draw_law c .G₂ a _ _ (fun y c' => ih y c' (a::xs))
    | F =>
      change Figure5G1Marginal.fixG1 H ((liftM (draw c .F a)) >>= fun v => record pub d (k v.1) v.2 xs) =
        liftM (Figure5Reveal.fetch c .F a (fun y c' => Figure5Reveal.log (compile (Function.update H pub d) (k y)) c' xs))
      rw [Figure5G1Marginal.fixG1_bind,fix_coin]
      exact draw_law c .F a _ _ (fun y c' => ih y c' xs)

variable [Fintype M] [Nonempty M] [DecidableEq M] [Fintype S] [Nonempty S]

def listProgram (w : Wire PK C M S D K Z) (decode : Bits → Option M) (d : D)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (pk : PK) (c : C) :
    PublicComp (Raw D R K SS) (List M) := do
  let s ← liftM (uniform S)
  let z ← liftM ($ᵗ SS)
  let t ← liftM ($ᵗ D)
  let ys ← record (w.pk pk) d (joined pre post pk (c,s) z) ∅ []
  pure (ys.filterMap (Figure5Reveal.parse (frozen w d) decode t s))

theorem list_fixed (w : Wire PK C M S D K Z) (decode : Bits → Option M) (d : D) (H : Bits → D)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (pk : PK) (c : C) :
    Figure5G1Marginal.fixG1 H (listProgram w decode d pre post pk c) =
      liftM (Figure5PublicRandomized.fixedList w decode pre post d H pk c) := by
  simp only [listProgram,Figure5G1Marginal.fixG1_bind,fix_coin,record_fixed,show ∀ m : List M, Figure5G1Marginal.fixG1 (R:=R) (K:=K) (SS:=SS) H (pure m) = pure m from fun _ => simulateQ_pure ..,
    simulateQ_pure,Figure5PublicRandomized.fixedList,Figure5RevealList.attack,Figure5RevealList.candidates,
    joined,compile_bind,Figure5Prefix.delayed,prepared,continued,private_bind,private_pure]

/-- The lazy tester gets its digest and hash table privately. It stores a
new off-key G₁ response only after the corresponding query is issued. -/
def recovery (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) :
    Figure5RevealListIND.Attack PK C M :=
  Figure5PublicRandomized.mix ($ᵗ D) (fun d pk c => runROM (listProgram w decode d pre post pk c))

end
end Frodo.Security.Figure5PublicLazy
