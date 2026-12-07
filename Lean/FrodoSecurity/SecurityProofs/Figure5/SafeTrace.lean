import SecurityProofs.Figure5.GameSelected
import SecurityProofs.Figure5.DecapExclusion

/-! A trace with a single hidden address and only different ordinary reads
after it cannot trigger the stopped final-hash experiment. -/
namespace Frodo.Security.Figure5SafeTrace
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5GameStage UChallenge UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
abbrev Bits := List Bool
inductive Action | coin | ordinary (a : Bits) | hidden (a : Bits)

private def next (a : Action) (s : Option Bits) (cont : Option Bits → Prop) : Prop :=
  match a with
  | .coin => cont s
  | .ordinary x => ∃ y, s = some y ∧ x ≠ y ∧ cont s
  | .hidden x => s = none ∧ cont (some x)

abbrev Actions (O : OracleSpec I) := (i : I) → O.domain i → Action

def wp {O : OracleSpec I} (op : Actions O) (p : OracleComp O α)
    (s : Option Bits) (post : α → Option Bits → Prop) : Prop :=
  p.construct' (fun v s => post v s)
    (fun i a _ k s => next (op i a) s (fun t => ∀ v, k v t)) (fun _ => True) s

theorem bind_wp {O : OracleSpec I} {op : Actions O} (p : OracleComp O α) (f : α → OracleComp O β)
    (s : Option Bits) (post : β → Option Bits → Prop) (mid : α → Option Bits → Prop)
    (hp : wp op p s mid) (hf : ∀ x t, mid x t → wp op (f x) t post) :
    wp op (p >>= f) s post := by
  induction p using OracleComp.inductionOn generalizing s with
  | pure x => rw [pure_bind]; exact hf x s hp
  | failure => rw [failure_bind]; trivial
  | query_bind i a k ih =>
    rw [bind_assoc]
    change next (op i a) s (fun t => ∀ v, wp op (k v) t mid) at hp
    change next (op i a) s (fun t => ∀ v, wp op (k v >>= f) t post)
    cases h : op i a <;> rw [h] at hp
    · exact fun v => ih v s (hp v)
    · obtain ⟨y,e,ne,hp⟩ := hp; exact ⟨y,e,ne,fun v => ih v s (hp v)⟩
    · exact ⟨hp.1, fun v => ih v _ (hp.2 v)⟩

def markOp : Actions (Marked D R K SS) := fun i x => match i,x with
  | .inl (.inr .F),a => .ordinary a
  | .inr (),a => .hidden a
  | _,_ => .coin

def labelOp : Actions (PublicOracles ((Bits ⊕ Bits) →ₒ SS)) := fun i x => match i,x with
  | .inl _,_ => .coin
  | .inr (),.inl a => .ordinary a
  | .inr (),.inr a => .hidden a

private theorem draw (d : ProbComp α) (s : Option Bits) (post : α → Option Bits → Prop)
    (h : ∀ x, post x s) : wp (labelOp (SS:=SS)) (liftM d) s post := by
  induction d using OracleComp.inductionOn with
  | pure => exact h _
  | failure => trivial
  | query_bind _ _ _ ih => exact fun y => ih y

private theorem cache_step [SelectableType D] [SelectableType (R × K)] (i : GIndex)
    (a : (GSpec D R K).domain i) (c : GCache D R K) (s : Option Bits)
    (post : (GSpec D R K).range i × GCache D R K → Option Bits → Prop)
    (h : ∀ x t, post (x,t) s) : wp (labelOp (SS:=SS)) ((cached i a).run c) s post := by
  cases hit : c i a with
  | some v =>
    have hrun : (cached (H := ((Bits ⊕ Bits) →ₒ SS)) i a).run c = pure (v, c) := by
      change (match c i a with | some v => pure (v, c) | none => _) = _; rw [hit]
    rw [hrun]
    exact h v c
  | none =>
    have hrun : (cached (H := ((Bits ⊕ Bits) →ₒ SS)) i a).run c =
        (liftM ($ᵗ ((GSpec D R K).range i)) >>= fun v => pure (v, c.cacheQuery i a v)) := by
      change (match c i a with | some v => pure (v, c) | none => _) = _; rw [hit]
    rw [hrun]
    apply bind_wp _ _ _ _ (fun _ t => t = s) (draw _ _ _ (fun _ => rfl))
    intro x _ eq; subst_vars; exact h _ _

theorem staged [SelectableType D] [SelectableType (R × K)] (p : Program D R K SS α)
    (c : GCache D R K) (s : Option Bits) (post : α → Option Bits → Prop) (h : wp markOp p s post) :
    wp labelOp ((simulateQ labels p).run c) s (fun x t => post x.1 t) := by
  induction p using OracleComp.inductionOn generalizing c s with
  | pure => simp only [simulateQ_pure,StateT.run_pure]; exact h
  | failure => simp only [simulateQ_failure,StateT.run_failure']; trivial
  | query_bind i x k ih =>
    rw [simulateQ_query_bind,StateT.run_bind]
    rcases i with (n | (⟨⟩|⟨⟩|⟨⟩)) | ⟨⟩
    · exact fun v => ih v _ _ (h v)
    · apply bind_wp _ _ _ _ (fun v t => wp markOp (k v.1) t post)
      · apply cache_step; intro v _; exact h v
      · rintro ⟨v,t⟩ _ hv; exact ih v t _ hv
    · apply bind_wp _ _ _ _ (fun v t => wp markOp (k v.1) t post)
      · apply cache_step; intro v _; exact h v
      · rintro ⟨v,t⟩ _ hv; exact ih v t _ hv
    · obtain ⟨y,e,ne,h⟩ := h
      exact ⟨y,e,ne,fun v => ih v _ _ (h v)⟩
    · exact ⟨h.1,fun v => ih v _ _ (h.2 v)⟩

private def covered (s : Option Bits) : Finset Bits := s.elim ∅ (fun a => {a})

private theorem zero_bind (q : ProbComp X) (f : X → ProbComp Bool) (h : ∀ x, probOutput (f x) true = 0) :
    probOutput (q >>= f) true = 0 := by simp [probOutput_bind_eq_tsum,h]

private theorem detect_safe [SelectableType SS] (p : Prog Bits SS α) (c : Cache Bits SS) (s : Option Bits)
    (emptyBefore : s = none → c = ∅) (safe : wp labelOp p s (fun _ _ => True)) :
    probOutput (detectTree p.run c (covered s)) true = 0 := by
  induction p using OracleComp.inductionOn generalizing c s with
  | pure => simp [detectTree]
  | failure => simp [detectTree]
  | query_bind j x k ih =>
    rcases j with n | ⟨⟩
    · apply zero_bind; intro v; exact ih v c s emptyBefore (safe v)
    · rcases x with a | a
      · obtain ⟨y,rfl,ne,h⟩ := safe
        have hstep : detectTree (.roll (query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (Sum.inr ()) (Sum.inl a)) (fun v => (k v).run)) c {y} =
            (match c () a with
              | some v => detectTree (k v).run c {y}
              | none => ($ᵗ SS) >>= fun v => detectTree (k v).run (c.cacheQuery () a v) {y}) := by
          conv_lhs => unfold detectTree; dsimp only
          rw [if_neg (by simpa using ne : a ∉ ({y} : Finset Bits))]
          cases c () a <;> rfl
        change probOutput (detectTree (.roll (query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (Sum.inr ()) (Sum.inl a)) (fun v => (k v).run)) c {y}) true = 0
        rw [hstep]
        cases hit : c () a with
        | none => apply zero_bind; intro v; exact ih v (c.cacheQuery () a v) (some y) (by simp) (h v)
        | some v => exact ih v c (some y) (by simp) (h v)
      · obtain ⟨rfl,h⟩ := safe
        specialize emptyBefore rfl; subst c
        have hstep : detectTree (.roll (query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (Sum.inr ()) (Sum.inr a)) (fun v => (k v).run)) ∅ ∅ =
            (($ᵗ SS) >>= fun v => detectTree (k v).run ∅ {a}) := by
          conv_lhs => unfold detectTree; dsimp only
          simp [show ((∅ : UChallenge.Cache Bits SS) () a) = none from rfl]
        change probOutput (detectTree (.roll (query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (Sum.inr ()) (Sum.inr a)) (fun v => (k v).run)) ∅ ∅) true = 0
        rw [hstep]
        apply zero_bind; intro v; exact ih v ∅ (some a) (by simp) (h v)

theorem touch_zero [SelectableType D] [SelectableType (R × K)] [SelectableType SS]
    (p : Program D R K SS α) (safe : wp markOp p none (fun _ _ => True)) :
    probOutput (touch (labelStage p)) true = 0 := by
  apply detect_safe _ ∅ none (fun _ => rfl)
  unfold labelStage
  rw [StateT.run'_eq,map_eq_bind_pure_comp]
  apply bind_wp _ _ _ _ (fun _ _ => True) (staged p ∅ none _ safe)
  intro _ _ _; trivial

end
end Frodo.Security.Figure5SafeTrace
