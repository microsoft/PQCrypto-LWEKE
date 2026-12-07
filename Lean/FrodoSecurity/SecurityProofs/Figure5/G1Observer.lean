import SecurityProofs.Figure5.G1Marginal
import SecurityProofs.Figure5.DigestBound

/-! Recover a two-oracle observer at any fixed public G₁ table. The honest
public-key address is programmed with its separately sampled digest. Every
other G₁ address is answered from the same table in both phases. -/
namespace Frodo.Security.Figure5G1Observer
open Games OracleSpec OracleComp Figure5Public Figure5Split Figure5G1Marginal USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS X Y PK SK C M Salt Z : Type}
abbrev RawObserver (D R K SS X : Type) := OracleComp (hashSpec D R K SS) X

def embedRaw (p : RawObserver D R K SS X) : PublicComp (hashSpec D R K SS) X :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .G₁,a,k => hquery .G₁ a >>= k
    | .G₂,a,k => hquery .G₂ a >>= k
    | .F,a,k => hquery .F a >>= k) failure

def compile (H : Bits → D) (p : RawObserver D R K SS X) : Post R K SS X :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .G₁,a,k => k (H a)
    | .G₂,a,k => OracleComp.lift (query (spec:=Spec Bits Bits R K SS) (.inl ()) a) >>= k
    | .F,a,k => OracleComp.lift (query (spec:=Spec Bits Bits R K SS) (.inr ()) a) >>= k) failure

def rawCost (cost : Unit ⊕ Unit → ℕ) : HashIndex → ℕ
  | .G₁ => 0
  | .G₂ => cost (.inl ())
  | .F => cost (.inr ())

theorem compile_budget (cost : Unit ⊕ Unit → ℕ) (H : Bits → D) (p : RawObserver D R K SS X)
    (n : ℕ) (h : Within (rawCost cost) p n) : Within cost (compile H p) n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := h
    cases i with
    | G₁ => exact ih _ n (hk _)
    | G₂ => exact ⟨hc,fun y => ih y _ (hk y)⟩
    | F => exact ⟨hc,fun y => ih y _ (hk y)⟩

theorem compile_bind (H : Bits → D) (p : RawObserver D R K SS X) (f : X → RawObserver D R K SS Y) :
    compile H (p >>= f) = (compile H p >>= fun y => compile H (f y)) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [compile,OracleComp.construct']
  | query_bind i x k ih =>
    rw [bind_assoc]
    cases i with
    | G₁ => exact ih _
    | G₂ | F =>
      change (OracleComp.lift _ >>= _) = ((OracleComp.lift _ >>= _) >>= _)
      rw [bind_assoc]
      exact congrArg _ (funext ih)

theorem fix_coin (H : Bits → D) (p : ProbComp X) :
    fixG1 (R:=R) (K:=K) (SS:=SS) H (liftM p) = liftM p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [fixG1]
  | query_bind n t k ih =>
    change simulateQ (Figure5G1Marginal.handler H)
      (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) t) >>= _) = _
    erw [simulateQ_query_bind]
    exact congrArg _ (funext ih)

@[simp] private theorem fix_g2 (H : Bits → D) (a : Bits) :
    fixG1 (R:=R) (K:=K) (SS:=SS) H (hquery .G₂ a) = hquery .G₂ a := simulateQ_query _ _
@[simp] private theorem fix_f (H : Bits → D) (a : Bits) :
    fixG1 (R:=R) (K:=K) (SS:=SS) H (hquery .F a) = hquery .F a := simulateQ_query _ _
@[simp] private theorem fix_pure (H : Bits → D) (v : X) :
    fixG1 (R:=R) (K:=K) (SS:=SS) H (pure v) = pure v := simulateQ_pure ..

theorem compile_law (H : Bits → D) (a : Bits) (d : D) (p : RawObserver D R K SS X) :
    fixG1 H (Figure5Digest.force a d (embedRaw p)) = embed (compile (Function.update H a d) p) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [embedRaw,compile,embed,Figure5Digest.force,fixG1,OracleComp.construct']
  | query_bind i t k ih =>
    cases i with
    | G₁ =>
      change fixG1 H (Figure5Digest.force a d (hquery .G₁ t >>= fun y => embedRaw (k y))) =
        embed (compile _ (k (Function.update H a d t)))
      by_cases eq : t = a
      · subst t
        rw [Figure5Digest.force_bind,
          show Figure5Digest.force (R:=R) (K:=K) (SS:=SS) a d (hquery .G₁ a) = pure d from
            Figure5Digest.force_read1 _ _,
          pure_bind, Function.update_self]
        exact ih d
      · have pass : Figure5Digest.force (R:=R) (K:=K) (SS:=SS) a d (hquery .G₁ t) = hquery .G₁ t := by
          unfold Figure5Digest.force hquery; erw [simulateQ_query]; simp [Figure5Digest.handler,hquery,eq]
        rw [Figure5Digest.force_bind,pass,fixG1_bind,fixG1_g1,pure_bind]
        apply (ih (H t)).trans
        apply congrArg (fun y : D => embed (D:=D) (compile (Function.update H a d) (k y)))
        simp [Function.update,eq]
    | G₂ | F =>
      change fixG1 H (Figure5Digest.force a d (hquery _ t >>= fun y => embedRaw (k y))) = (hquery _ t >>= _)
      simp only [Figure5Digest.force_bind,Figure5Digest.force_read2,Figure5Digest.force_readF,fixG1_bind,fix_g2,fix_f]
      exact congrArg _ (funext ih)

variable [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

def prepared (w : Wire PK C M Salt D K Z) (H : Bits → D) (d : D)
    (pre : PK → RawObserver D R K SS X) : Figure5Prefix.Prefix PK R K SS X :=
  fun pk => compile (Function.update H (w.pk pk) d) (pre pk)

def continued (w : Wire PK C M Salt D K Z) (H : Bits → D) (d : D)
    (post : X → PK → C × Salt → SS → RawObserver D R K SS Bool) : Figure5Prefix.Suffix PK C Salt R K SS X :=
  fun x pk ct z => compile (Function.update H (w.pk pk) d) (post x pk ct z)

/-- The single budget covers both phases and every possible continuation. -/
theorem delayed_budget (w : Wire PK C M Salt D K Z) (H : Bits → D) (d : D)
    (pre : PK → RawObserver D R K SS X) (post : X → PK → C × Salt → SS → RawObserver D R K SS Bool)
    (cost : Unit ⊕ Unit → ℕ) (q : ℕ)
    (budget : ∀ pk ct z, Within (rawCost cost) (pre pk >>= fun x => post x pk ct z) q) :
    ∀ pk ct z, Within cost (Figure5Prefix.delayed (prepared w H d pre) (continued w H d post) pk ct z) q := by
  intro pk ct z
  simpa only [Figure5Prefix.delayed,prepared,continued,compile_bind] using
    compile_budget cost (Function.update H (w.pk pk) d) _ q (budget pk ct z)

/-- At fixed table and digest, the entire raw Figure 5 interaction is the
constant-digest-wire experiment with the compiled before/after observers. -/
theorem transcript_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K Z)
    (pre : PK → RawObserver D R K SS X) (post : X → PK → C × Salt → SS → RawObserver D R K SS Bool)
    (H : Bits → D) (pk : PK) (b : Bool) (d d' : D) :
    fixG1 H (Figure5Digest.force (w.pk pk) d (Figure5Digest.transcript P w (fun j => embedRaw (pre j))
      (fun x j ct z => embedRaw (post x j ct z)) pk b)) =
    Figure5Digest.force (w.pk pk) d' (Figure5Digest.transcript P (Figure5Digest.frozen w d)
      (fun j => embed (prepared w H d pre j)) (fun x j ct z => embed (continued w H d post x j ct z)) pk b) := by
  simp only [Figure5Digest.transcript,Figure5Digest.frozen,saltedFO,sfoEncAt,bind_assoc,
    Figure5Digest.force_bind,Figure5Digest.force_coin,Figure5Digest.force_pure,
    Figure5Digest.force_embed,pure_bind,fixG1_bind,fix_coin,fix_g2,fix_f,fix_pure,
    compile_law,prepared,continued]
  have hr1 (d0 : D) : Figure5Digest.force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .G₁ (w.pk pk)) = pure d0 :=
    Figure5Digest.force_read1 _ _
  have hr2 (x : Bits) (d0 : D) : Figure5Digest.force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .G₂ x) = hquery .G₂ x :=
    Figure5Digest.force_read2 _ _ _
  have hrF (x : Bits) (d0 : D) : Figure5Digest.force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .F x) = hquery .F x :=
    Figure5Digest.force_readF _ _ _
  have hfg2 (x : Bits) : fixG1 (R:=R) (K:=K) (SS:=SS) H (hquery .G₂ x) = hquery .G₂ x := fix_g2 H x
  have hff (x : Bits) : fixG1 (R:=R) (K:=K) (SS:=SS) H (hquery .F x) = hquery .F x := fix_f H x
  simp only [hr1, hr2, hrF, fixG1_bind, hfg2, hff, fix_coin, fix_pure,
    Figure5Digest.force_embed, pure_bind]

end
end Frodo.Security.Figure5G1Observer
