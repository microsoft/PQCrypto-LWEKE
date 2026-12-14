import SecurityProofs.GHS.PointMonitor
import SecurityProofs.GHS.LocalSalt
import SecurityProofs.AppendixC.STDummyTrace
import SecurityProofs.AppendixC.UChallengeGame

/-! Replay the public-key-addressed dummy monitor with independent plaintext
and salt tapes. Each user consumes only its own next slot. A transcript can
include arbitrary public keys, even ones outside the challenge list. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventTrace STDummyTrace
open DeferredSampling UChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000

variable {M S R C PK SK α : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]

private def merged (h : Counter u cap) (past future : Index u cap → α) (i : Index u cap) : α :=
  if i.2.val < (h.entries i.1).length then past i else future i

private theorem next_slot (h : Counter u cap) (past future : Index u cap → α)
    (j : Fin u) (room : (h.entries j).length < cap) (v : α) :
    merged h past (Function.update future (j,⟨_,room⟩) v) =
      merged (h.record j () room) (Function.update past (j,⟨_,room⟩) v) future := by
  funext ⟨l,i⟩
  by_cases same : l = j
  · subst l
    by_cases here : i.val = (h.entries j).length
    · have e : i = ⟨_,room⟩ := Fin.ext here
      subst i
      simp [merged]
    · have ne : (j,i) ≠ (j,⟨_,room⟩) := by simp [Fin.ext_iff,here]
      have lt : i.val < (h.entries j).length + 1 ↔ i.val < (h.entries j).length := by omega
      simp [merged,Function.update_of_ne ne,lt]
  · simp [merged,same]

private def acceptance (F : (PK × M) × S → R)
    (p : PublicComp (H (PK × M) S R) Bool) : ℝ :=
  (probOutput (fixed F p) true).toReal

private theorem acceptance_pure (F : (PK × M) × S → R) (b : Bool) :
    acceptance F (pure b) = if b then 1 else 0 := by cases b <;> simp [acceptance,fixed]

private theorem acceptance_coin {X : Type} [Fintype X] [Nonempty X] [SelectableType X]
    (F : (PK × M) × S → R) (k : X → PublicComp (H (PK × M) S R) Bool) :
    acceptance F ((liftM ($ᵗ X) : PublicComp (H (PK × M) S R) X) >>= k) =
      mean (fun x => acceptance F (k x)) := by
  unfold acceptance fixed
  rw [simulateQ_bind, UChallengeGame.unif_forward, uniform_then]
  rfl

private theorem acceptance_pair (F : (PK × M) × S → R) (pk : Fin u → PK) (j : Fin u)
    (k : (PK × M) × S → PublicComp (H (PK × M) S R) Bool) :
    acceptance F (drawAddress pk j >>= k) =
      mean (fun a : M × S => acceptance F (k ((pk j,a.1),a.2))) := by
  let := finiteSampler M
  let := finiteSampler S
  simp only [drawAddress,bind_assoc,pure_bind]
  change acceptance F ((liftM ($ᵗ M) : PublicComp (H (PK × M) S R) M) >>=
    fun m => (liftM ($ᵗ S) : PublicComp (H (PK × M) S R) S) >>= fun s =>
    k ((pk j,m),s)) = _
  rw [mean_prod]
  simp_rw [acceptance_coin]

private def replay (F : (PK × M) × S → R) (pk : Fin u → PK) (enc : Fin u → R → C)
    (t : Index u cap → M × S) (A : STEventIND.Body u (PK × M) S R C α)
    (h : Counter u cap) (seen hid : Finset ((PK × M) × S)) : ℝ :=
  stopped F enc (fun i => (t i).2) (fun i => (pk i.1,(t i).1)) A h seen hid

private theorem acceptance_enc (P : STU.Base PK SK C M R) (F : (PK × M) × S → R)
    (pk : PK) (d : M) (k : C → PublicComp (H (PK × M) S R) Bool) :
    acceptance F ((basePKE (S:=S) P).enc pk d >>= k) =
      mean (fun r => acceptance F (k (P.enc pk d r))) := by
  simp only [basePKE, Games.PKE.enc,bind_assoc,pure_bind]
  exact acceptance_coin F _

/-- With F fixed, draw each fresh plaintext-salt pair by revealing the next
unused entry of a uniform tape. The public-key component is fixed by the
request and is never sampled as part of the plaintext. -/
private theorem replay_eq (P : STU.Base PK SK C M R) (F : (PK × M) × S → R)
    (pk : Fin u → PK) (d : M) (A : STEventIND.Body u (PK × M) S R C α)
    (h : Counter u cap) (seen hid : Finset ((PK × M) × S)) (past : Index u cap → M × S) :
    acceptance F (online P pk d false A h seen hid) =
      mean (fun t => replay F pk (fun j => P.enc (pk j) d) (merged h past t) A h seen hid) := by
  let enc := fun j => P.enc (pk j) d
  induction A using OracleComp.inductionOn generalizing h seen hid past with
  | pure x | failure =>
    change acceptance F (pure false) = mean (fun _ : Index u cap → M × S => (0:ℝ))
    rw [acceptance_pure,mean_const]
    rfl
  | query_bind i x k ih =>
    rcases i with (n|⟨⟩)|⟨⟩
    · cases x
      change acceptance F ((liftM ($ᵗ Fin (n+1)) : PublicComp (H (PK × M) S R) _) >>= _) =
        mean (fun t => mean (fun y : Fin (n+1) => replay F pk enc (merged h past t) (k y) h seen hid))
      rw [acceptance_coin, mean_comm]
      exact congrArg mean (funext (fun y => ih y h seen hid past))
    · by_cases hit : x ∈ hid
      · simp [replay,online,STEventIND.monitor,stopped,OracleComp.construct',hit,acceptance_pure]
      change acceptance F (if x ∈ hid then _ else _) = mean (fun t =>
        if x ∈ hid then 1 else replay F pk enc (merged h past t) (k (F x)) h (insert x seen) hid)
      simp only [ite_eq_right hit]
      change acceptance F (read x >>= _) = _
      unfold acceptance
      rw [MixedROM.fixed_read]
      exact ih (F x) h (insert x seen) hid past
    · by_cases room : (h.entries x).length < cap
      · let i : Index u cap := (x,⟨_,room⟩)
        let h' := h.record x () room
        let atKey := fun a : M × S => ((pk x,a.1),a.2)
        let step := fun (t : Index u cap → M × S) (a : M × S) =>
          if atKey a ∈ seen ∨ atKey a ∈ hid then (1:ℝ) else
            mean (fun r => replay F pk enc (merged h past t) (k (enc x r,a.2)) h' seen
              (insert (atKey a) hid))
        have head (t : Index u cap → M × S) : merged h past t i = t i := by
          simp [merged,i]
        have expand (t : Index u cap → M × S) :
            replay F pk enc (merged h past t)
              (liftM (query (spec:=PublicOracles (H (PK × M) S R) ++ₒ OWSpec u (C × S))
                (.inr ()) x) >>= k) h seen hid = step t (t i) := by
          change (if hh : (h.entries x).length < cap then _ else _) = _
          rw [dite_eq_left room,← head t]
          rfl
        change acceptance F (if hh : (h.entries x).length < cap then _ else _) =
          mean (fun t => replay F pk enc (merged h past t)
            (liftM (query (spec:=PublicOracles (H (PK × M) S R) ++ₒ OWSpec u (C × S))
              (.inr ()) x) >>= k) h seen hid)
        simp_rw [expand]
        rw [dite_eq_left room, acceptance_pair, MixedROM.swap_mean i step]
        apply congrArg mean
        funext a
        change acceptance F (if atKey a ∈ seen ∨ atKey a ∈ hid then pure true else
          (basePKE (S:=S) P).enc (pk x) d >>= fun ct =>
            online P pk d false (k (ct,a.2)) h' seen (insert (atKey a) hid)) = _
        by_cases hit : atKey a ∈ seen ∨ atKey a ∈ hid
        · simp only [step, ite_eq_left hit, acceptance_pure, mean_const, ite_true]
        simp only [step,ite_eq_right hit,acceptance_enc]
        rw [mean_comm]
        apply congrArg mean
        funext r
        simp only [i, next_slot]
        exact ih (enc x r,a.2) h' seen (insert (atKey a) hid) (Function.update past i a)
      · simp [replay,online,STEventIND.monitor,stopped,OracleComp.construct',room,acceptance_pure]

private def splitTape : (Index u cap → M × S) ≃ ((Index u cap → S) × (Index u cap → M)) where
  toFun t := (fun i => (t i).2, fun i => (t i).1)
  invFun z i := (z.2 i,z.1 i)
  left_inv _ := rfl
  right_inv _ := rfl

variable [Fintype PK] [Nonempty PK]

private theorem local_stopped_bound (F : (PK × M) × S → R) (pk : Fin u → PK)
    (inj : Function.Injective pk) (enc : Fin u → R → C)
    (A : STEventIND.Body u (PK × M) S R C α) (cap qG qP width : ℕ)
    (within : USimulation.Within ordinaryCost A (qG+qP)) :
    mean (fun t : Index u cap → M × S => replay F pk enc t A Hist.empty ∅ ∅) ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      (u:ℝ)*cap.choose (width+1)/(Fintype.card S:ℝ)^width +
      (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) := by
  let := finiteSampler (Index u cap → S)
  let := finiteSampler (Index u cap → M)
  let p := fun s => transcript F enc s A (Hist.empty : Counter u cap) ∅
  let Q := fun (_ : Index u cap → S) => clip (M:=PK × M) (S:=S) (qG+qP)
  have qbound (s x) : (Q s x).card ≤ qG+qP := by dsimp [Q,clip]; split <;> simp_all
  have h := LocalSalt.slots_bound pk inj p Q qG qP width qbound
  unfold LocalSalt.game at h
  rw [uniform_then] at h
  simp_rw [uniform_then] at h
  let e := splitTape (M:=M) (S:=S) (u:=u) (cap:=cap)
  let f := fun z => replay F pk enc (e.symm z) A Hist.empty ∅ ∅
  have eq : mean (fun t => f (e t)) = mean f := by
    unfold mean
    rw [e.sum_comp,Fintype.card_congr e]
  change mean (fun t => f (e t)) ≤ _
  rw [eq,mean_prod]
  refine le_trans (mean_le _ _ (fun s => mean_le _ _ (fun m => ?_))) h
  exact (stopped_le_transcript F enc s (fun i => (pk i.1,m i)) A Hist.empty ∅ ∅ (qG+qP) (qG+qP)
    within (by simp) (by simp [history])).1

/-- For injective public keys each guessed address has at most one
recipient. Occupancy and repeated-pair terms count only slots of that user. -/
theorem online_bound (P : STU.Base PK SK C M R) (pk : Fin u → PK)
    (inj : Function.Injective pk) (dummy : M) (A : STEventIND.Body u (PK × M) S R C α)
    (cap qG qP width : ℕ) (within : USimulation.Within ordinaryCost A (qG+qP)) :
    searchAdvantage (runROM (online P pk dummy false A (Hist.empty : Counter u cap) ∅ ∅)) ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      (u:ℝ)*cap.choose (width+1)/(Fintype.card S:ℝ)^width +
      (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) := by
  rw [searchAdvantage, MixedROM.runROM_as_mean]
  refine (mean_le _ _ (fun F => ?_)).trans_eq (mean_const _)
  let past : Index u cap → M × S := fun _ => (dummy, Classical.choice ‹Nonempty S›)
  have empty (t) : merged Hist.empty past t = t := by funext i; simp [merged,Hist.empty]
  have eq := replay_eq P F pk dummy A Hist.empty ∅ ∅ past
  simp only [empty] at eq
  exact eq.trans_le (local_stopped_bound F pk inj (fun j => P.enc (pk j) dummy)
    A cap qG qP width within)

end
end Frodo.Security.GHS.Theorem7
