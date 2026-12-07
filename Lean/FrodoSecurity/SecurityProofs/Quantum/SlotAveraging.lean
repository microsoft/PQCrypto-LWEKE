import SecurityProofs.Quantum.SlotEvaluation
import SecurityProofs.Quantum.Figure5.MeasuredPublic

/-! The external challenge is drawn at most once. Its independent coins can
therefore be sampled before any quantum gates without changing the law. -/
namespace Frodo.Security.QuantumMultiSource
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA
open QuantumPuncture QuantumDecapInstrument Sequence Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open private Figure5SlotHybrid.enc Figure5SlotHybrid.raw Figure5SlotHybrid.dec from SecurityProofs.Figure5.SlotHybrid
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 650000
variable {p : Profile} {Z : Type} [Fintype Z]

def targetKeys (u : Setup p) : Fin 1 → Pub p × LocalKey p := fun _ => (u.pk,u.pk,u.sk,u.fallback)

def singleton (c : Cipher p) : Hist 1 1 (Cipher p) := ⟨fun _ => [c],fun _ => by simp⟩

theorem new_history (c : Cipher p) (h) : (Hist.empty : Hist 1 1 (Cipher p)).record 0 c h = singleton c := by
  unfold Hist.record singleton
  congr 1
  funext i;rw [if_pos (Subsingleton.elim i 0)];rfl

theorem run_public {X : Type} (u : Setup p) (h : G₂ p) (op : ℕ⊕Op) (x : (PublicOracles (spec p Z)).domain op)
    (C : (PublicOracles (spec p Z)).range op → PublicComp (spec p Z) X) (E : X → State Z → ℝ) :
    run u.g h u.f (OracleComp.lift (query op x) >>= C) E =
      publicStep u.g h u.f op x (fun y => run u.g h u.f (C y) E) := by cases op <;> rfl

private theorem issue_score (pr : Ietf.Primitives) (u : Setup p) (h : G₂ p) (b : Bool)
    (E : Cipher p × Field p → State Z → ℝ) (v : State Z) :
    run u.g h u.f (Figure5SlotHybrid.issue (scheme pr) u.pk b) E v =
      mean (flat (ChallengeCoins p)) fun c => E (publication pr (withChallenge u c) (!b) (h (targetAddress (withChallenge u c)))) v := by
  rw [Figure5MeasuredCCA.avg_pair]
  simp_rw [Figure5MeasuredCCA.avg_pair (I:=Salt p) (J:=Field p)]
  unfold Figure5SlotHybrid.issue scheme
  simp only [run_bind,run_uniform]
  apply congrArg (mean (flat (Field p)));funext m
  apply congrArg (mean (flat (Salt p)));funext s
  let u' := withChallenge u (m,s,u.dummy)
  rw [show (run u.g h u.f (encapsAt pr u.pk m s) _) = _ from encaps_semantics pr u' h _]
  simp only [run_uniform,run_pure]
  cases b <;> rfl

theorem used (pr : Ietf.Primitives) (u : Setup p) (h : G₂ p) (real : Bool) (A : OracleComp (Source p Z 1) Bool)
    (c : Cipher p) :
    run u.g h u.f (Figure5SlotHybrid.eval (scheme pr) (targetKeys u) (!real) A (singleton c)) initialScore =
      external pr u real h A (some c) := by
  induction A using OracleComp.inductionOn with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with op | (tag|tag)
    · erw [Figure5SlotHybrid.raw (scheme pr) (targetKeys u),run_public];simp_rw [ih];rfl
    · cases tag
      erw [Figure5SlotHybrid.enc (scheme pr) (targetKeys u),dif_neg (by simp [singleton])]
      rfl
    · cases tag
      rcases x with ⟨j,ct⟩
      erw [Figure5SlotHybrid.dec (scheme pr) (targetKeys u),run_bind]
      unfold allowedDecaps
      by_cases eq : ct=c
      · subst ct;simp only [singleton,List.mem_singleton,if_true,run_pure,ih]
        change _ = external pr u real h (k (if some c=some c then none else _)) (some c)
        rw [if_pos rfl];exact ih none
      · have ne : (some c:Option (Cipher p))≠some ct := by simpa using Ne.symm eq
        simp only [singleton,List.mem_singleton,eq,if_false]
        change run u.g h u.f (some <$> decapsAt pr (u.pk,u.sk,u.fallback) ct) _ = _
        rw [show (some <$> decapsAt (Z:=Z) pr (u.pk,u.sk,u.fallback) ct) =
            (decapsAt pr (u.pk,u.sk,u.fallback) ct >>= fun y => pure (some y)) by simp]
        rw [run_bind,decaps_semantics]
        simp only [run_pure,ih]
        change _ = external pr u real h (k (if some c=some ct then none else _)) (some c)
        rw [if_neg ne];exact ih _

/-- Equality for an arbitrary free controller, including intermediate quantum
measurements, early exit, refused queries and legal postchallenge decapsulations. -/
theorem fresh (pr : Ietf.Primitives) (u : Setup p) (h : G₂ p) (b : Bool) (A : OracleComp (Source p Z 1) Bool)
    (v : State Z) :
    run u.g h u.f (Figure5SlotHybrid.eval (scheme pr) (targetKeys u) b A (Hist.empty : Hist 1 1 _)) initialScore v =
      mean (flat (ChallengeCoins p)) (fun c => external pr (withChallenge u c) (!b) h A none v) := by
  induction A using OracleComp.inductionOn generalizing v with
  | pure x => exact (const_mean _ _).symm
  | failure => exact (const_mean _ _).symm
  | query_bind i x k ih =>
    rcases i with op | (tag|tag)
    · erw [Figure5SlotHybrid.raw (scheme pr) (targetKeys u),run_public]
      simp_rw [funext (ih _)]
      exact mean_public ..
    · cases tag
      change Fin 1 at x
      have eq : x=0 := Subsingleton.elim _ _
      subst x
      erw [Figure5SlotHybrid.enc (scheme pr) (targetKeys u),dif_pos (by simp [Hist.empty]),run_bind,issue_score]
      apply congrArg (mean (flat (ChallengeCoins p)));funext c
      erw [new_history]
      let e := publication pr (withChallenge u c) (!b) (h (targetAddress (withChallenge u c)))
      have done := congrFun (used pr (withChallenge u c) h (!b) (k e) e.1) v
      simpa only [Bool.not_not] using! done
    · cases tag
      rcases x with ⟨j,ct⟩
      erw [Figure5SlotHybrid.dec (scheme pr) (targetKeys u),run_bind]
      unfold allowedDecaps
      simp only [Hist.empty,List.not_mem_nil,if_false]
      change run u.g h u.f (some <$> decapsAt pr (u.pk,u.sk,u.fallback) ct) _ v = _
      rw [show (some <$> decapsAt (Z:=Z) pr (u.pk,u.sk,u.fallback) ct) =
        (decapsAt pr (u.pk,u.sk,u.fallback) ct >>= fun y => pure (some y)) by simp]
      rw [run_bind,decaps_semantics]
      exact ih _ _

def initialSetup (pr : Ietf.Primitives) (c : KeyCoins p) (g : G₁ p) (f : F p) : Setup p :=
  let k := key pr c
  ⟨k.1,k.2.2.1,k.2.2.2,g,f,Vector.replicate _ 0,Vector.replicate _ 0,Vector.replicate _ 0⟩

theorem slot_evaluation (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u)
    (j : Fin u) (s : Fin cap) (b : Bool) :
    singleSlot base ψ A j s b =
    mean (flat (Fin u → KeyCoins p)) (fun coins => mean (tableLaw p) (fun T => mean (flat (Raw p)) (fun raw =>
      let pr := primitives p base T
      let t := restrictions p raw
      let ks := keys base (coins,T,raw)
      let B := QuantumSlotHybrid.localSlot (scheme pr) j s (fun i _ => ks i) (ks j).1 A
      mean (flat (ChallengeCoins p)) (fun v => external pr (withChallenge (initialSetup pr (coins j) t.1 t.2.2) v) (!b) t.2.1 B none
        (ψ fun i => (ks i).1))))) := by
  unfold singleSlot score
  apply congrArg (mean _);funext ks
  apply congrArg (mean _);funext T
  apply congrArg (mean _);funext raw
  exact fresh _ (initialSetup _ (ks j) _ _) _ _ _ _

end
end Frodo.Security.QuantumMultiSource
