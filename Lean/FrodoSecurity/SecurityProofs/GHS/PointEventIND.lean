import SecurityProofs.GHS.PointMonitor
import SecurityProofs.AppendixC.STEventIND

/-! The IND-CPA adversary that reports the first address overlap in the
public-key-addressed salted-transform game. Each challenge encrypts either the privately sampled
candidate message or a fixed dummy under the chosen user's public key. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleSpec OracleComp STChallenge STCoinReplace
open STEventIND (Body Addr monitor decision decision_pure decision_public decision_sample decision_challenge
  Total total_pure total_bind total_coin total_read)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {M S R C PK SK α : Type} [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

private def embedPublic : QueryImpl (PublicOracles (H (PK × M) S R)) (INDComp (H (PK × M) S R) u M C) where
  impl | query i x => OracleComp.lift (query (spec := PublicOracles (H (PK × M) S R) ++ₒ cpaSpec u M C) (Sum.inl i) x)

private def eventAt (pub : Fin u → PK) (dummy : M) (A : Body u (PK × M) S R C α)
    (st : Counter u cap) (seen hidden : Finset ((PK × M) × S)) : INDComp (H (PK × M) S R) u M C Bool :=
  monitor embedPublic
    (fun j _ => (drawAddress (M:=M) (S:=S) (R:=R) pub j).liftComp (PublicOracles (H (PK × M) S R) ++ₒ cpaSpec u M C))
    (fun j a => OracleComp.lift
      (query (spec := PublicOracles (H (PK × M) S R) ++ₒ cpaSpec u M C) (Sum.inr ()) (j,dummy,a.2)))
    A st seen hidden

/-- This IND adversary draws candidate messages privately. On a nonoverlapping
challenge it sends the user index, the dummy, and the candidate plaintext to
the ordinary base encryption service. -/
def eventReduction (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → Body u (PK × M) S R C (Fin u × M)) (pub : Fin u → PK) :
    INDComp (H (PK × M) S R) u M C Bool :=
  eventAt pub dummy (A pub) (Hist.empty : Counter u cap) ∅ ∅

private theorem eventAt_correct (P : STU.Base PK SK C M R) (pub : Fin u → PK) (dummy : M) (b : Bool)
    (A : Body u (PK × M) S R C α) (st : Counter u cap) (seen hidden : Finset ((PK × M) × S)) :
    decision (basePKE (S:=S) P) pub b (eventAt pub dummy A st seen hidden) st =
      online P pub dummy b A st seen hidden := by
  induction A using OracleComp.inductionOn generalizing st seen hidden with
  | pure x => exact decision_pure _ _ _ _ _
  | failure => exact decision_pure _ _ _ _ _
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      cases i with
      | inl n =>
        change decision _ _ _ (OracleComp.lift (query (spec := PublicOracles (H (PK × M) S R) ++ₒ cpaSpec u M C) (.inl (.inl n)) x) >>= _) st =
          (OracleComp.lift (query (spec := PublicOracles (H (PK × M) S R)) (.inl n) x) >>= _)
        rw [decision_public]
        congr 1
        funext y
        exact ih y st seen hidden
      | inr i =>
        cases i
        change decision _ _ _ (if x ∈ hidden then _ else _) st = (if x ∈ hidden then _ else _)
        by_cases hx : x ∈ hidden
        · simpa only [ite_eq_left hx] using (decision_pure (basePKE (S:=S) P) pub b true st)
        · rw [ite_eq_right hx,ite_eq_right hx]
          change decision _ _ _ (OracleComp.lift (query (spec := PublicOracles (H (PK × M) S R) ++ₒ cpaSpec u M C) (.inl (.inr ())) x) >>= _) st =
            (OracleComp.lift (query (spec := PublicOracles (H (PK × M) S R)) (.inr ()) x) >>= _)
          rw [decision_public]
          congr 1
          funext y
          exact ih y st (insert x seen) hidden
    | inr i =>
      cases i
      change decision _ _ _ (if room : (st.entries x).length < cap then _ else _) st =
        (if room : (st.entries x).length < cap then _ else _)
      by_cases room : (st.entries x).length < cap
      · rw [dite_eq_left room,dite_eq_left room,decision_sample]
        congr 1
        funext a
        change decision _ _ _ (if a ∈ seen ∨ a ∈ hidden then _ else _) st =
          (if a ∈ seen ∨ a ∈ hidden then _ else _)
        by_cases hit : a ∈ seen ∨ a ∈ hidden
        · rw [ite_eq_left hit,ite_eq_left hit,decision_pure]
        · rw [ite_eq_right hit,ite_eq_right hit,decision_challenge _ _ _ _ _ _ _ room]
          congr 1
          funext y
          exact ih (y,a.2) (st.record x () room) seen (insert a hidden)
      · rw [dite_eq_right room,dite_eq_right room,decision_pure]

theorem indCPA_event (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → Body u (PK × M) S R C (Fin u × M)) :
    Games.indCPA (basePKE (S:=S) P) u cap (eventReduction cap dummy A) =
    (do let b ← liftM (Games.uniform Bool)
        let guess ← branch P u cap dummy b A
        return guess == b) := by
  simp only [Games.indCPA,branch,bind_assoc]
  congr 1
  funext b
  congr 1
  funext ks
  rw [← eventAt_correct]
  simp only [eventReduction,decision,bind_assoc,pure_bind]

theorem closed_event (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → Body u (PK × M) S R C (Fin u × M)) :
    runROM (Games.indCPA (basePKE (S:=S) P) u cap (eventReduction cap dummy A)) =
      bitGame (fun b => runROM (branch P u cap dummy b A)) := by
  rw [indCPA_event]
  simp only [bitGame, rom_eq, close_bind, close_pure, close_coin, bind_assoc, pure_bind]

variable [Fintype PK] [Nonempty PK]

private theorem keys_total (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u : ℕ) :
    Total (drawKeys (basePKE (S:=S) P).keygen u) := by
  induction u with
  | zero => exact total_pure _
  | succ u ih =>
    exact total_bind _ _ (total_coin _ hk) (fun _ => total_bind _ _ ih (fun _ => total_pure _))

set_option maxHeartbeats 600000 in
private theorem online_total (P : STU.Base PK SK C M R) (pub : Fin u → PK) (dummy : M) (b : Bool)
    (A : Body u (PK × M) S R C α) (st : Counter u cap) (seen hidden : Finset ((PK × M) × S)) :
    Total (online P pub dummy b A st seen hidden) := by
  induction A using OracleComp.inductionOn generalizing st seen hidden with
  | pure x => exact total_pure _
  | failure => exact total_pure _
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      cases i with
      | inl n =>
        change STEventIND.Total ((liftM (OracleComp.lift (query (spec:=unifSpec) n x) : ProbComp _) : PublicComp (H (PK × M) S R) _) >>= _)
        exact total_bind _ _ (total_coin (M:=PK × M) (S:=S) (R:=R) (OracleComp.lift (query (spec:=unifSpec) n x)) (probFailure_query (spec:=unifSpec) n x)) (fun y => ih y st seen hidden)
      | inr i =>
        cases i
        change STEventIND.Total (if x ∈ hidden then _ else _)
        split
        · exact total_pure _
        · exact total_bind _ _ (total_read x) (fun y => ih y st (insert x seen) hidden)
    | inr i =>
      cases i
      change STEventIND.Total (if room : (st.entries x).length < cap then _ else _)
      split
      next room =>
        apply total_bind
        · exact total_bind _ _ (total_coin _ (by simp [Games.uniform]))
            (fun _ => total_bind _ _ (total_coin _ (by simp [Games.uniform])) (fun _ => total_pure _))
        · intro a
          split
          · exact total_pure _
          · apply total_bind
            · exact total_bind _ _ (total_coin _ SelectableType.probFailure_selectElem) (fun _ => total_pure _)
            · intro y
              exact ih (y,a.2) (st.record x () room) seen (insert a hidden)
      next => exact total_pure _

/-- The overlap reduction answers with a Boolean even if the original attacker
aborts or exceeds its per-user challenge cap. Total key generation suffices for
its IND game to meet Definition 9's completeness requirement. -/
theorem event_legal (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → Body u (PK × M) S R C (Fin u × M)) :
    probFailure (runROM (Games.indCPA (basePKE (S:=S) P) u cap (eventReduction cap dummy A))) = 0 := by
  rw [indCPA_event,rom_eq]
  have tb (b : Bool) : Total (branch P u cap dummy b A) :=
    total_bind _ _ (keys_total P hk u) (fun keys => online_total P (fun j => (keys j).1) dummy b _ _ _ _)
  have all : Total (do
      let b ← (liftM (Games.uniform Bool) : PublicComp (H (PK × M) S R) Bool)
      let guess ← branch P u cap dummy b A
      return guess == b) :=
    total_bind _ _ (total_coin _ (by simp [Games.uniform]))
      (fun b => total_bind _ _ (tb b) (fun _ => total_pure _))
  simp only [probFailure_bind_eq_tsum,probFailure_pure,mul_zero,tsum_zero,add_zero]
  exact all ∅

omit [Fintype PK] [Nonempty PK] in
/-- Changing every challenge message to a dummy costs one normalized, multi-user,
multi-challenge base IND-CPA advantage. An overlap involving a simulated
plaintext check is scored by the same adversary as an explicit hash query. -/
theorem event_to_ind (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → Body u (PK × M) S R C (Fin u × M))
    (ok : probFailure (runROM (Games.indCPA (basePKE (S:=S) P) u cap (eventReduction cap dummy A))) = 0) :
    Games.searchAdvantage (runROM (branch P u cap dummy true A)) ≤
      Games.indAdvantage (runROM (Games.indCPA (basePKE (S:=S) P) u cap (eventReduction cap dummy A))) ok +
        Games.searchAdvantage (runROM (branch P u cap dummy false A)) := by
  have e := closed_event P u cap dummy A
  have h := bit_game_bound _ (e ▸ ok)
  simpa only [Games.indAdvantage_eq,e] using h

end
end Frodo.Security.GHS.Theorem7
