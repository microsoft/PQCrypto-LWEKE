import SecurityProofs.AppendixC.UMultiTouchGame

/-! A per-key exclusion list rules out a post-challenge matching decapsulation
at that same user. It leaves such a query admissible at a different user. -/
namespace Frodo.Security.UMultiTouch
open OracleSpec OracleComp Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M K α β PK SK C Salt R : Type}

/-- A path property of the raw oracle tree. It remembers issued
ciphertexts and rules out a labelled decapsulation at a listed ciphertext. -/
private def pathTree {J T : Type} [DecidableEq J] [DecidableEq T] :
    FreeMonad (OracleQuery (PublicOracles (Request J (M × T) →ₒ K))) α →
    (J → Finset T) → (α → (J → Finset T) → Prop) → Prop
  | .pure a, issued, post => post a issued
  | .roll (.query (.inl _) _) next, issued, post => ∀ y, pathTree (next y) issued post
  | .roll (.query (.inr ()) t) next, issued, post =>
    match (t : Request J (M × T)) with
    | .publicF _ _ => ∀ y, pathTree (next y) issued post
    | .decaps j a => a.2 ∉ issued j ∧ ∀ y, pathTree (next y) issued post
    | .challenge j a => ∀ y, pathTree (next y) (Function.update issued j (insert a.2 (issued j))) post

private def Path {J T : Type} [DecidableEq J] [DecidableEq T] (p : Prog J (M × T) K α)
    (issued : J → Finset T) (post : α → (J → Finset T) → Prop) : Prop :=
  pathTree p.run issued (fun a s => match a with | none => True | some x => post x s)

private theorem path_bind {J T : Type} [DecidableEq J] [DecidableEq T] {p : Prog J (M × T) K α}
    {f : α → Prog J (M × T) K β} {s : J → Finset T} {P : α → (J → Finset T) → Prop} {Q : β → (J → Finset T) → Prop}
    (first : Path p s P) (next : ∀ x t, P x t → Path (f x) t Q) : Path (p >>= f) s Q := by
  induction p using OracleComp.inductionOn generalizing s with
  | pure x => rw [pure_bind]; exact next x s first
  | failure => rw [failure_bind]; trivial
  | query_bind j t k ih =>
    rw [bind_assoc]
    rcases j with n | ⟨⟩
    · exact fun y => ih y (first y)
    · cases t with
      | publicF => exact fun y => ih y (first y)
      | challenge => exact fun y => ih y (first y)
      | decaps => exact ⟨first.1, fun y => ih y (first.2 y)⟩

private theorem path_coins {J T : Type} [DecidableEq J] [DecidableEq T] (p : ProbComp α) (s : J → Finset T)
    (Q : α → (J → Finset T) → Prop) (doneP : ∀ x, Q x s) :
    Path (liftM p : Prog J (M × T) K α) s Q := by
  induction p using OracleComp.inductionOn with
  | pure x => exact doneP x
  | failure => trivial
  | query_bind n t k ih => exact fun y => ih y


variable [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M]
  [Fintype Salt] [Nonempty Salt] [DecidableEq M]

private def issued {T : Type} [DecidableEq T] (h : Hist u cap T) (j : Fin u) := (h.entries j).toFinset

private theorem issued_record {T : Type} [DecidableEq T] (h : Hist u cap T) (j : Fin u) (t : T) (room) :
    issued (h.record j t room) = Function.update (issued h) j (insert t (issued h j)) := by
  funext i
  by_cases e : i = j
  · subst i; simp [issued]
  · simp [issued,Function.update_of_ne e,e]

private theorem path_play (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (p : OracleComp (Source u M Salt C R K) α)
    (h : Hist u cap (CT C Salt)) :
    Path (markedPlay P G keys p h) (issued h) (fun v s => s = issued v.2) := by
  induction p using OracleComp.inductionOn generalizing h with
  | pure => rfl
  | failure => trivial
  | query_bind j t k ih =>
    simp only [markedPlay, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
    apply path_bind (P := fun v s => s = issued v.2)
    · cases j with
      | inl q =>
        rcases q with n | (⟨⟩ | ⟨⟩)
        · exact fun _ => rfl
        · obtain ⟨m,salt⟩ := t; rfl
        · obtain ⟨m,ct⟩ := t; exact fun _ => rfl
      | inr q =>
        rcases q with ⟨⟩ | ⟨⟩
        · change Fin u at t
          change Path (Games.challenge t _ h) _ _
          by_cases room : (h.entries t).length < cap
          · rw [Games.challenge, dif_pos room]
            simp only [bind_assoc, pure_bind]
            apply path_bind (P := fun _ s => s = (issued h))
            · exact path_coins _ _ _ (fun _ => rfl)
            · rintro m _ rfl
              apply path_bind (P := fun _ s => s = (issued h))
              · exact path_coins _ _ _ (fun _ => rfl)
              · rintro salt _ rfl
                intro key
                exact (issued_record h t _ room).symm
          · rw [Games.challenge, dif_neg room]; trivial
        · obtain ⟨i,ct⟩ := t
          change Path (if ct ∈ h.entries i then _ else _) _ _
          split
          · rfl
          · exact ⟨by simpa [issued], fun _ => rfl⟩
    · rintro ⟨x,h'⟩ _ rfl; exact ih x h'


private theorem path_keys (P : STU.Base PK SK C M R) (n : ℕ) (s : Fin u → Finset (CT C Salt)) :
    Path (drawKeys (markKeys (K:=K) P) n) s (fun _ v => v = s) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [drawKeys,markKeys,bind_assoc,pure_bind]
    apply path_bind (P:=fun _ v => v = s) (path_coins _ _ _ (fun _ => rfl))
    rintro ⟨pk,sk⟩ v hv
    subst v
    apply path_bind (P:=fun _ v => v = s) (path_coins _ _ _ (fun _ => rfl))
    rintro f v hv
    subst v
    exact path_bind ih (fun _ _ e => e)

private theorem path_marked (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    Path (marked P G u cap A) (fun _ => ∅) (fun _ _ => True) := by
  unfold marked
  apply path_bind (path_keys P u _)
  rintro ks _ rfl
  exact path_bind (path_play P G ks (A _) Hist.empty) (fun _ _ _ => trivial)
private def safeOutput {T : Type} (p : ProbComp (Cert T)) : Prop :=
  ∀ x ∈ p.support, ¬ hasReason .laterSame x

private theorem safeOutput_bind {T Z : Type} (d : ProbComp Z) (f : Z → ProbComp (Cert T))
    (safe : ∀ z, safeOutput (f z)) : safeOutput (d >>= f) := by
  intro x hx
  obtain ⟨z,_,hz⟩ := (mem_support_bind_iff ..).mp hx
  exact safe z x hz

private theorem safeOutput_pure {T : Type} (v : Cert T) (h : ¬ hasReason .laterSame v) :
    safeOutput (pure v) := by
  intro x hx
  simpa using (show ¬ hasReason .laterSame x from (by
    have eq : x = v := by simpa using hx
    simpa [eq] using h))


private theorem earlier_ne_later [DecidableEq J] (r : SourceOfRead J) (j : J) :
    classify false r j ≠ .laterSame := by
  cases r with
  | pub f => cases e : f j <;> simp [classify,publicReason,e]
  | dec i => by_cases e : i = j <;> simp [classify,e]

private theorem path_no_later {J T : Type} [DecidableEq J] [DecidableEq T] [SelectableType K]
    (p : Prog J (M × T) K α) (s : J → Finset T) (good : Path p s (fun _ _ => True))
    (c : Seen J (M × T) K) (own : M × T → Option J)
    (cover : ∀ a j, own a = some j → a.2 ∈ s j) : safeOutput (diagnoseTree p.run c own) := by
  induction p using OracleComp.inductionOn generalizing s c own with
  | pure => exact safeOutput_pure none (by simp [hasReason])
  | failure => exact safeOutput_pure none (by simp [hasReason])
  | query_bind i t k ih =>
    rcases i with n | ⟨⟩
    · exact safeOutput_bind _ _ (fun y => ih y s (good y) c own cover)
    · cases t with
      | publicF a f =>
        change safeOutput (ordinary c own a (.pub f) _)
        unfold ordinary
        cases ho : own a with
        | some j =>
          apply safeOutput_pure
          cases e : f j <;> simp [hasReason,classify,publicReason,e]
        | none =>
          cases hc : c a with
          | some z => obtain ⟨v,src⟩ := z; exact ih v s (good v) _ own cover
          | none => exact safeOutput_bind _ _ (fun y => ih y s (good y) _ own cover)
      | decaps i a =>
        change safeOutput (ordinary c own a (.dec i) _)
        unfold ordinary
        cases ho : own a with
        | some j =>
          have ne : i ≠ j := fun eq => good.1 (eq ▸ cover a j ho)
          exact safeOutput_pure _ (by simp [hasReason,classify,ne])
        | none =>
          cases hc : c a with
          | some z => obtain ⟨v,src⟩ := z; exact ih v s (good.2 v) _ own cover
          | none => exact safeOutput_bind _ _ (fun y => ih y s (good.2 y) _ own cover)
      | challenge i a =>
        change safeOutput (diagnoseTree (.roll (query (spec:=PublicOracles (Request J (M × T) →ₒ K)) (Sum.inr ()) (Request.challenge i a)) (fun y => (k y).run)) c own)
        simp only [diagnoseTree]
        cases ho : own a with
        | some j => exact safeOutput_pure _ (by simp [hasReason])
        | none =>
          cases hc : c a with
          | some z => obtain ⟨v,src⟩ := z; exact safeOutput_pure _ (earlier_ne_later src i)
          | none =>
            apply safeOutput_bind
            intro y
            apply ih y (Function.update s i (insert a.2 (s i))) (good y)
            intro b j hj
            by_cases e : b = a
            · subst b; simp at hj; subst j; simp
            · rw [Function.update_of_ne e] at hj
              by_cases same : j = i
              · subst j; simp only [Function.update_self]; exact Finset.mem_insert_of_mem (cover b i hj)
              · simpa [Function.update_of_ne same] using cover b j hj

variable [SelectableType K]

/-- A decapsulation matching a previously issued challenge cannot be made
at the user who owns that challenge, with arbitrary many users and calls. -/
theorem later_same_zero (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    probEvent (diagnose (marked P G u cap A)) (hasReason .laterSame) = 0 :=
  (probEvent_eq_zero_iff _ _).mpr
    (path_no_later _ (fun _ => ∅) (path_marked P G u cap A) _ _ (by simp))

end
end Frodo.Security.UMultiTouch
