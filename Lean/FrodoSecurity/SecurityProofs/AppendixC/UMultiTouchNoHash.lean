import SecurityProofs.AppendixC.UMultiTouchEarlier

/-! With no public final-hash calls the public overlap events vanish for any
number of users. A single user admits a numerical bound despite arbitrary
adaptive G queries, decapsulations, and challenge placement. -/
namespace Frodo.Security.UMultiTouch
open OracleSpec OracleComp Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {J D K α β PK SK M Salt C R : Type}

private def noPubTree : FreeMonad (OracleQuery (PublicOracles (Request J D →ₒ K))) α → Prop
  | .pure _ => True
  | .roll (.query (.inl _) _) k => ∀ y, noPubTree (k y)
  | .roll (.query (.inr ()) t) k =>
    match (t : Request J D) with
    | .publicF .. => False
    | .challenge .. | .decaps .. => ∀ y, noPubTree (k y)

private def NoPub (p : Prog J D K α) := noPubTree p.run

private theorem nopub_bind (p : Prog J D K α) (f : α → Prog J D K β) (h : NoPub p)
    (hf : ∀ x, NoPub (f x)) : NoPub (p >>= f) := by
  induction p using OracleComp.inductionOn with
  | pure x => simpa using hf x
  | failure => rw [failure_bind]; trivial
  | query_bind i x k ih =>
    rw [bind_assoc]
    rcases i with n|⟨⟩
    · exact fun y => ih y (h y)
    · cases x with
      | publicF => exact False.elim h
      | challenge | decaps => exact fun y => ih y (h y)

private theorem nopub_coins (d : ProbComp α) : NoPub (liftM d : Prog J D K α) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind n x k ih => exact ih

variable [DecidableEq J] [DecidableEq D] [SelectableType K]

private def allowed (J : Type) : Cert D → Prop
  | some (.candidate,_) | some (.incorrect,_) => False
  | some (.laterOther,_) => ∃ i j : J, i ≠ j
  | _ => True

private def Safe (J : Type) (p : ProbComp (Cert D)) := ∀ x ∈ p.support, allowed J x

private theorem safe_draw {J : Type} (d : ProbComp X) (f : X → ProbComp (Cert D)) (safe : ∀ x, Safe J (f x)) :
    Safe J (d >>= f) := by
  intro x hx
  obtain ⟨y,_,hy⟩ := (mem_support_bind_iff ..).mp hx
  exact safe y x hy

private theorem safe_ret {J : Type} (x : Cert D) (hx : allowed J x) : Safe J (pure x) := by
  intro y hy
  have e : y = x := by simpa using hy
  simpa only [e] using hx

private def privateReads (c : Seen J D K) := ∀ a y f, c a ≠ some (y,.pub f)

private theorem private_insert (c : Seen J D K) (h : privateReads c) (a : D) (y : K) (j : J) :
    privateReads (Function.update c a (some (y,.dec j))) := by
  intro b z f
  by_cases e : b = a
  · subst b; simp
  · simpa [Function.update_of_ne e] using h b z f

private theorem nopub_safe (p : Prog J D K α) (h : NoPub p) (c : Seen J D K) (own : D → Option J)
    (privateC : privateReads c) : Safe J (diagnoseTree p.run c own) := by
  induction p using OracleComp.inductionOn generalizing c own with
  | pure | failure => exact safe_ret none trivial
  | query_bind i x k ih =>
    rcases i with n|⟨⟩
    · exact safe_draw _ _ (fun y => ih y (h y) c own privateC)
    · cases x with
      | publicF => exact False.elim h
      | decaps j a =>
        change Safe J (ordinary c own a (.dec j) _)
        unfold ordinary
        cases ho : own a with
        | some j' =>
          apply safe_ret
          by_cases e : j = j'
          · simp [classify,e,allowed]
          · exact (by simpa [classify,e,allowed] using (show ∃ i k : J, i ≠ k from ⟨j,j',e⟩))
        | none =>
          cases hc : c a with
          | some z =>
            obtain ⟨v,src⟩ := z
            cases src with
            | pub f => exact False.elim (privateC _ _ _ hc)
            | dec i => exact ih v (h v) _ own (private_insert c privateC a v j)
          | none => exact safe_draw _ _ fun y => ih y (h y) _ own (private_insert c privateC a y j)
      | challenge j a =>
        change Safe J (diagnoseTree (.roll (query (spec:=PublicOracles (Request J D →ₒ K))
          (.inr ()) (.challenge j a)) (fun y => (k y).run)) c own)
        rw [diagnoseTree]
        cases ho : own a with
        | some _ => exact safe_ret _ trivial
        | none =>
          cases hc : c a with
          | none => exact safe_draw _ _ fun y => ih y (h y) c _ privateC
          | some z =>
            obtain ⟨v,src⟩ := z
            cases src with
            | pub f => exact False.elim (privateC _ _ _ hc)
            | dec i => exact safe_ret _ (by by_cases e : i = j <;> simp [classify,e,allowed])

variable [DecidableEq C] [DecidableEq Salt] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]

private theorem nopub_play (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (A : OracleComp (Source u M Salt C R K) α)
    (within : USimulation.Within UQueryExtraction.fCost A 0) (h : Hist u cap (CT C Salt)) :
    NoPub (markedPlay P G ks A h) := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := within
    simp only [markedPlay, simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
    apply nopub_bind
    · rcases i with (n|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
      · exact fun _ => trivial
      · obtain ⟨m,s⟩ := x; trivial
      · exact False.elim ((by decide : ¬ 1 ≤ 0) hc)
      · change NoPub (Games.challenge x _ h)
        by_cases room : (h.entries x).length < cap
        · rw [Games.challenge,dif_pos room]
          simp only [bind_assoc,pure_bind]
          apply nopub_bind _ _ (nopub_coins _)
          intro m
          apply nopub_bind _ _ (nopub_coins _)
          exact fun _ _ => trivial
        · rw [Games.challenge,dif_neg room]; trivial
      · obtain ⟨j,ct⟩ := x
        change NoPub (if ct ∈ h.entries j then _ else _)
        split
        · trivial
        · exact fun _ => trivial
    · intro v
      have hkv := hk v.1
      simp only [Nat.zero_sub, pure_bind] at hkv
      exact ih v.1 hkv v.2

private theorem nopub_keys (P : STU.Base PK SK C M R) (n : ℕ) :
    NoPub (drawKeys (markKeys (u:=u) (Salt:=Salt) (K:=K) P) n) := by
  induction n with
  | zero => trivial
  | succ n ih =>
    simp only [drawKeys,markKeys,bind_assoc,pure_bind]
    apply nopub_bind _ _ (nopub_coins _)
    rintro ⟨p,s⟩
    apply nopub_bind _ _ (nopub_coins _)
    exact fun _ => nopub_bind _ _ ih (fun _ => trivial)

private theorem nopub_marked (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0) : NoPub (marked P G u cap A) :=
  nopub_bind _ _ (nopub_keys P u) fun ks => nopub_bind _ _ (nopub_play P G ks _ (hF _) _) (fun _ => trivial)

private theorem no_event (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0)
    (r : Reason) (hr : ∀ a : Address M C Salt, ¬ allowed (Fin u) (some (r,a))) :
    event P G u cap A r = 0 := by
  have hs := nopub_safe (marked P G u cap A) (nopub_marked _ _ _ _ _ hF) (fun _ => none)
    (fun _ => none) (fun _ _ _ => by simp)
  have no : probEvent (diagnose (marked P G u cap A)) (hasReason r) = 0 :=
    (probEvent_eq_zero_iff _ _).mpr (fun x hx h => by
      rcases x with _ | ⟨z,a⟩
      · exact h
      · exact hr a (h ▸ hs _ hx))
  simp [event,no]

/-- With no public final-hash reads, neither public-query event is reachable,
regardless of how many users and decapsulations participate. -/
theorem no_public_events (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0) :
    event P G u cap A .candidate = 0 ∧ event P G u cap A .incorrect = 0 :=
  ⟨no_event _ _ _ _ _ hF _ (fun _ => by simp [allowed]),
    no_event _ _ _ _ _ hF _ (fun _ => by simp [allowed])⟩

variable [Fintype C] [Fintype R] [Fintype K] [DecidableEq R] [Nonempty R] [Nonempty K]
  [∀ j, SelectableType ((UJointGame.H M Salt C R K).range j)]

/-- Single-user, arbitrary decapsulations and placements of the challenges.
With zero final-hash queries, only a matching earlier decapsulation or an
honest repeat can distinguish the game. -/
theorem one_user_no_public_hash (P : STU.Base PK SK C M R) (cap qD : ℕ)
    (A : (Fin 1 → PK) → OracleComp (Source 1 M Salt C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (Games.indCCA (STU.u (STU.st P)) 1 cap A)) = 0) :
    indAdvantage (runROM (Games.indCCA (STU.u (STU.st P)) 1 cap A)) legal ≤
      ((cap:ℝ)*qD + cap.choose 2) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  apply (UJointGame.indCCA_to_touch P 1 cap A legal).trans
  rw [← mean_const (X:=M × Salt → R) (_ / _)]
  apply mean_le
  intro g
  rw [touch_six_events]
  let G := fun m s => g (m,s)
  have absent (r : Reason) (h : ∀ a : Address M C Salt, ¬ allowed (Fin 1) (some (r,a))) := no_event P G 1 cap A hF r h
  change event P G 1 cap A _ + event P G 1 cap A _ + event P G 1 cap A _ +
    event P G 1 cap A _ + event P G 1 cap A _ + event P G 1 cap A _ ≤ _
  rw [absent .candidate (fun _ => by simp [allowed]),absent .incorrect (fun _ => by simp [allowed]),
    absent .laterOther (fun _ => by simpa only [allowed,not_exists,not_not] using (Subsingleton.elim : ∀ x y : Fin 1, x = y))]
  have he := earlier_bound P G 1 cap qD A hD
  have hr := repeated_le P G 1 cap A
  simp only [one_mul] at he hr
  simp only [zero_add,add_zero,add_div]
  exact add_le_add he hr

end
end Frodo.Security.UMultiTouch
