import SecurityProofs.AppendixC.UMultiTouch

/-! Connect the multi-user first-overlap certificate to the full Figure 4
experiment, using the original per-key challenge histories. -/
namespace Frodo.Security.UMultiTouch
open OracleSpec OracleComp Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false


variable {J D K α β PK SK C M Salt R : Type} [DecidableEq C] [DecidableEq Salt]
  [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [DecidableEq M]

abbrev Full (u : ℕ) (M C Salt K : Type) := PublicOracles (Request (Fin u) (Address M C Salt) →ₒ K)

private def forward (G : M → Salt → R) (dec : Fin u → CT C Salt → Option M) :
    QueryImpl (PublicOracles (STU.Oracles M Salt C R K)) (OracleComp (Full u M C Salt K)) where
  impl | query i x => match i,x with
    | .inl n, u => OracleComp.lift (query (Sum.inl n) u)
    | .inr (.inl ()), (m,s) => pure (G m s)
    | .inr (.inr ()), (m,ct) => tagged (.publicF (m,ct) (fun j => decide (dec j ct = some m)))

private def service (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) :
    QueryImpl (ccaSpec u (CT C Salt) K) (StateT (Hist u cap (CT C Salt))
      (OracleComp (Full u M C Salt K))) where
  impl | query j t => match j,t with
    | .inl (), j => challenge j (do
        let m ← liftM (STU.draw M)
        let salt ← liftM (STU.draw Salt)
        let ct := (P.enc (keys j).1 m (G m salt),salt)
        let key ← tagged (.challenge j (m,ct))
        return ((ct,key),ct))
    | .inr (), (j,ct) => fun hist =>
        if ct ∈ hist.entries j then pure (none,hist) else do
          let ((sk,pk),s) := (keys j).2
          let m := (STU.checked P G pk sk ct).getD s
          return (some (← tagged (.decaps j (m,ct))), hist)

def markedPlay (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (A : OracleComp (Source u M Salt C R K) α)
    (hist : Hist u cap (CT C Salt)) : OracleComp (Full u M C Salt K) (α × Hist u cap (CT C Salt)) :=
  let dec := fun j => STU.checked P G (keys j).2.1.2 (keys j).2.1.1
  (simulateQ (forward G dec ++ₛₒ service (cap := cap) P G keys :
    QueryImpl _ (StateT (Hist u cap (CT C Salt)) (OracleComp (Full u M C Salt K)))) A).run hist

def markKeys (P : STU.Base PK SK C M R) : OracleComp (Full u M C Salt K) (PK × (SK × PK) × M) := do
  let (pk,sk) ← liftM P.keygen
  let s ← liftM (STU.draw M)
  return (pk,(sk,pk),s)

def marked (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    Prog (Fin u) (Address M C Salt) K Bool := do
  let keys ← drawKeys (markKeys P) u
  let (guess,_) ← markedPlay P G keys (A fun i => (keys i).1) (Hist.empty : Hist u cap (CT C Salt))
  return guess

@[simp] private theorem forget_bind (p : Prog J D K α) (f : α → Prog J D K β) :
    forget (p >>= f) = (forget p >>= fun x => forget (f x)) := simulateQ_bind ..
@[simp] private theorem forget_pure (x : α) :
    forget (pure x : Prog J D K α) = pure x := simulateQ_pure ..
@[simp] private theorem forget_map (p : Prog J D K α) (f : α → β) :
    forget (f <$> p) = f <$> forget p := simulateQ_map ..
@[simp] private theorem forget_tag (a : Request J D) :
    forget (tagged a : Prog J D K K) = UChallengeGame.label (project a) := by
  exact simulateQ_query _ (query (spec := PublicOracles (Request J D →ₒ K)) (Sum.inr ()) a)

@[simp] private theorem forget_coin (p : ProbComp α) :
    forget (liftM p : Prog J D K α) = (liftM p : UChallenge.Prog D K α) := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind j t k ih =>
    change (OracleComp.lift (query (spec := PublicOracles ((D ⊕ D) →ₒ K)) (.inl j) t) >>=
      fun x => forget (liftM (k x) : Prog J D K α)) = _
    simp only [ih]; rfl

@[simp] private theorem forget_liftComp (p : ProbComp α) :
    forget (p.liftComp (PublicOracles (Request J D →ₒ K))) =
      p.liftComp (PublicOracles ((D ⊕ D) →ₒ K)) := forget_coin p

private theorem forget_service (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (j : Unit ⊕ Unit) (t : (ccaSpec u (CT C Salt) K).domain j)
    (h : Hist u cap (CT C Salt)) :
    forget (((service P G keys).impl (query j t)).run h) =
      (((UChallengeGame.service P G keys).impl (query j t)).run h) := by
  rcases j with ⟨⟩ | ⟨⟩
  · change forget (Games.challenge t _ h) = Games.challenge t _ h
    by_cases room : (h.entries t).length < cap
    · simp [service, UChallengeGame.service, Games.challenge, room, project, Function.comp_def]
    · simp [service, UChallengeGame.service, Games.challenge, room, forget]
  · rcases t with ⟨j, ct⟩
    by_cases mem : ct ∈ h.entries j <;> simp [StateT.run, service, UChallengeGame.service, mem, project]

private theorem forget_play (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (p : OracleComp (Source u M Salt C R K) α)
    (h : Hist u cap (CT C Salt)) :
    forget (markedPlay P G keys p h) = UChallengeGame.labelledPlay P G keys p h := by
  induction p using OracleComp.inductionOn generalizing h with
  | pure => simp [markedPlay,UChallengeGame.labelledPlay]
  | failure => simp [markedPlay,UChallengeGame.labelledPlay,forget,StateT.run_failure']
  | query_bind j t k ih =>
    simp only [markedPlay, UChallengeGame.labelledPlay,simulateQ_query_bind, StateT.run_bind,
      Function.comp_apply, forget_bind]
    change (forget (_ : OracleComp (Full u M C Salt K) _) >>= fun v : _ × Hist u cap (CT C Salt) =>
      forget (markedPlay P G keys (k v.1) v.2)) = (_ >>= fun v : _ × Hist u cap (CT C Salt) => UChallengeGame.labelledPlay P G keys (k v.1) v.2)
    simp only [ih]
    congr 1
    cases j with
    | inr j => exact forget_service P G keys j t h
    | inl j =>
      let dec := fun j => STU.checked P G (keys j).2.1.2 (keys j).2.1.1
      change forget ((StateT.lift ((forward G dec).impl (query j t))).run h) =
             (StateT.lift ((UChallengeGame.forward G).impl (query j t))).run h
      simp only [StateT.run_lift, forget_map]
      rcases j with n | (⟨⟩ | ⟨⟩)
      · rfl
      · rcases t with ⟨m,s⟩; rfl
      · rcases t with ⟨m,c⟩; rfl

private theorem forget_keys (P : STU.Base PK SK C M R) (u : ℕ) (n : ℕ) :
    forget (drawKeys (markKeys (u:=u) P (K:=K) (Salt:=Salt)) n) = drawKeys (UChallengeGame.keygen P) n := by
  induction n with
  | zero => simp [drawKeys]
  | succ n ih =>
    simp only [drawKeys,forget_bind,forget_pure,ih]
    simp only [markKeys,UChallengeGame.keygen,forget_bind,forget_pure,forget_coin]

/-- Erasing the provenance bits gives exactly the labelled U experiment
on the original Figure 4 adversary, including all honest coins. -/
theorem forget_marked (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    forget (marked P G u cap A) = UChallengeGame.labelled P G u cap A := by
  simp only [marked,UChallengeGame.labelled,forget_bind,forget_pure,forget_play,forget_keys]

variable [SelectableType K]

/-- The audit of an actual Figure 4 adversary has the same stopping time
and the same hidden-address overlap probability as the labelled KEM game. -/
theorem labelled_touch_eq (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    UChallenge.touch (UChallengeGame.labelled P G u cap A) =
      Option.isSome <$> diagnose (marked P G u cap A) := by
  rw [← forget_marked, touch_eq]


end
end Frodo.Security.UMultiTouch
