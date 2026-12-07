import SecurityProofs.AppendixC.STEventProgram

/-! The IND-CPA adversary that reports the first address overlap in the
salted-transform game. Each challenge encrypts either the privately sampled
candidate message or a fixed dummy under the chosen user's public key. -/
namespace Frodo.Security.STEventIND
open Games OracleSpec OracleComp STChallenge STCoinReplace
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

private def embedPublic : QueryImpl (PublicOracles (H M S R)) (INDComp (H M S R) u M C) where
  impl | query i x => OracleComp.lift (query (spec := PublicOracles (H M S R) ++ₒ cpaSpec u M C) (Sum.inl i) x)

def reductionAt (dummy : M) (A : Body u M S R C α)
    (st : Counter u cap) (seen hidden : Finset (Addr M S)) : INDComp (H M S R) u M C Bool :=
  monitor embedPublic
    (fun _ _ => (pairDraw (M:=M) (S:=S) (R:=R)).liftComp (PublicOracles (H M S R) ++ₒ cpaSpec u M C))
    (fun j m => OracleComp.lift
      (query (spec := PublicOracles (H M S R) ++ₒ cpaSpec u M C) (Sum.inr ()) (j,dummy,m)))
    A st seen hidden

/-- Attacker for Definition 9. Its private sets and per-user counters start empty. -/
def reduction (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (pub : Fin u → PK) :
    INDComp (H M S R) u M C Bool :=
  reductionAt dummy (compile P pub (A pub)) (Hist.empty : Counter u cap) ∅ ∅

section play
variable {I : Type} {G : OracleSpec I}
def decision (Q : Games.PKE G PK SK C M) (pub : Fin u → PK) (b : Bool)
    (p : INDComp G u M C Bool) (st : Counter u cap) : PublicComp G Bool := do
  let (guess, _) ← play (cpaHandler Q pub b) p st
  return guess

theorem decision_pure (Q : Games.PKE G PK SK C M) (pub : Fin u → PK)
    (b guess : Bool) (st : Counter u cap) :
    decision Q pub b (pure guess) st = pure guess := by simp [decision,play]

theorem decision_public (Q : Games.PKE G PK SK C M) (pub : Fin u → PK) (b : Bool)
    (st : Counter u cap) (i) (x : (PublicOracles G).domain i) (k : _ → INDComp G u M C Bool) :
    decision Q pub b (OracleComp.lift (query (spec := PublicOracles G ++ₒ cpaSpec u M C) (Sum.inl i) x) >>= k) st =
      (OracleComp.lift (query i x) >>= fun y => decision Q pub b (k y) st) := by
  unfold decision
  rw [play_public, bind_assoc]

theorem decision_sample (Q : Games.PKE G PK SK C M) (pub : Fin u → PK) (b : Bool)
    (st : Counter u cap) (z : PublicComp G α) (k : α → INDComp G u M C Bool) :
    decision Q pub b (z.liftComp (PublicOracles G ++ₒ cpaSpec u M C) >>= k) st =
      (z >>= fun y => decision Q pub b (k y) st) := by
  simp only [decision,play_sample,bind_assoc]

theorem decision_challenge (Q : Games.PKE G PK SK C M) (pub : Fin u → PK) (b : Bool)
    (st : Counter u cap) (j : Fin u) (m₀ m₁ : M) (room : (st.entries j).length < cap)
    (k : C → INDComp G u M C Bool) :
    decision Q pub b (OracleComp.lift (query (spec := PublicOracles G ++ₒ cpaSpec u M C) (Sum.inr ()) (j,m₀,m₁)) >>= k) st =
      (Q.enc (pub j) (if b then m₁ else m₀) >>= fun y => decision Q pub b (k y) (st.record j () room)) := by
  simp only [decision,play_challenge _ _ _ _ _ _ _ room,bind_assoc]
end play

private theorem reductionAt_correct (P : STU.Base PK SK C M R) (pub : Fin u → PK) (dummy : M) (b : Bool)
    (A : Body u M S R C α) (st : Counter u cap) (seen hidden : Finset (Addr M S)) :
    decision (basePKE (S:=S) P) pub b (reductionAt dummy A st seen hidden) st =
      online P pub dummy b A st seen hidden := by
  induction A using OracleComp.inductionOn generalizing st seen hidden with
  | pure x => exact decision_pure _ _ _ _ _
  | failure => exact decision_pure _ _ _ _ _
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      cases i with
      | inl n =>
        change decision _ _ _ (OracleComp.lift (query (spec := PublicOracles (H M S R) ++ₒ cpaSpec u M C) (.inl (.inl n)) x) >>= _) st =
          (OracleComp.lift (query (spec := PublicOracles (H M S R)) (.inl n) x) >>= _)
        rw [decision_public]
        congr 1
        funext y
        exact ih y st seen hidden
      | inr i =>
        cases i
        change decision _ _ _ (if x ∈ hidden then _ else _) st = (if x ∈ hidden then _ else _)
        by_cases hx : x ∈ hidden
        · simpa only [if_pos hx] using (decision_pure (basePKE (S:=S) P) pub b true st)
        · rw [if_neg hx,if_neg hx]
          change decision _ _ _ (OracleComp.lift (query (spec := PublicOracles (H M S R) ++ₒ cpaSpec u M C) (.inl (.inr ())) x) >>= _) st =
            (OracleComp.lift (query (spec := PublicOracles (H M S R)) (.inr ()) x) >>= _)
          rw [decision_public]
          congr 1
          funext y
          exact ih y st (insert x seen) hidden
    | inr i =>
      cases i
      change decision _ _ _ (if room : (st.entries x).length < cap then _ else _) st =
        (if room : (st.entries x).length < cap then _ else _)
      by_cases room : (st.entries x).length < cap
      · rw [dif_pos room,dif_pos room,decision_sample]
        congr 1
        funext a
        change decision _ _ _ (if a ∈ seen ∨ a ∈ hidden then _ else _) st =
          (if a ∈ seen ∨ a ∈ hidden then _ else _)
        by_cases hit : a ∈ seen ∨ a ∈ hidden
        · rw [if_pos hit,if_pos hit,decision_pure]
        · rw [if_neg hit,if_neg hit,decision_challenge _ _ _ _ _ _ _ room]
          congr 1
          funext y
          exact ih (y,a.2) (st.record x () room) seen (insert a hidden)
      · rw [dif_neg room,dif_neg room,decision_pure]

theorem indCPA_reduction (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) :
    Games.indCPA (basePKE (S:=S) P) u cap (reduction P cap dummy A) =
    (do let b ← liftM (Games.uniform Bool)
        let guess ← branch P u cap dummy b A
        return guess == b) := by
  simp only [Games.indCPA,branch,bind_assoc]
  congr 1
  funext b
  congr 1
  funext ks
  rw [← reductionAt_correct]
  simp only [reduction,decision,bind_assoc,pure_bind]

theorem closed_indCPA (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) :
    runROM (Games.indCPA (basePKE (S:=S) P) u cap (reduction P cap dummy A)) =
      bitGame (fun b => runROM (branch P u cap dummy b A)) := by
  rw [indCPA_reduction]
  simp only [bitGame, rom_eq, close_bind, close_pure, close_coin, bind_assoc, pure_bind]

def Total (p : PublicComp (H M S R) α) : Prop :=
  ∀ cache, probFailure (closeAt p cache) = 0

theorem total_pure (x : α) : Total (M:=M) (S:=S) (R:=R) (pure x) := by
  intro cache
  simp [close_pure]

theorem total_bind {β : Type} (p : PublicComp (H M S R) α) (k : α → PublicComp (H M S R) β)
    (hp : Total p) (hk : ∀ x, Total (k x)) : Total (p >>= k) := by
  intro cache
  unfold Total at hk
  simp [close_bind,probFailure_bind_eq_tsum,hp cache,hk]

theorem total_coin (p : ProbComp α) (hp : probFailure p = 0) :
    Total (M:=M) (S:=S) (R:=R) (liftM p) := by
  intro c
  rw [close_coin]
  simp [probFailure_bind_eq_tsum,hp]

theorem total_read (a : M × S) : Total (R:=R) (UChallenge.read a) := by
  intro cache
  simp only [closeAt,UChallenge.read,simulateQ_query]
  change probFailure ((randomOracle.impl (query (spec:=H M S R) () a)).run cache) = 0
  cases old : cache () a with
  | some v => rw [Games.lazy_repeat cache () a v old,probFailure_pure]
  | none =>
    rw [Games.lazy_fresh cache () a old]
    simp [probFailure_bind_eq_tsum,SelectableType.probFailure_selectElem]

theorem total_keys (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u : ℕ) :
    Total (drawKeys (basePKE (S:=S) P).keygen u) := by
  induction u with
  | zero => exact total_pure _
  | succ u ih =>
    exact total_bind _ _ (total_coin _ hk) (fun _ => total_bind _ _ ih (fun _ => total_pure _))

set_option maxHeartbeats 600000 in
theorem total_online (P : STU.Base PK SK C M R) (pub : Fin u → PK) (dummy : M) (b : Bool)
    (A : Body u M S R C α) (st : Counter u cap) (seen hidden : Finset (Addr M S)) :
    Total (online P pub dummy b A st seen hidden) := by
  induction A using OracleComp.inductionOn generalizing st seen hidden with
  | pure x => exact total_pure _
  | failure => exact total_pure _
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      cases i with
      | inl n =>
        change Total ((liftM (OracleComp.lift (query (spec:=unifSpec) n x) : ProbComp _) : PublicComp (H M S R) _) >>= _)
        exact total_bind _ _ (total_coin (M:=M) (S:=S) (R:=R) (OracleComp.lift (query (spec:=unifSpec) n x)) (probFailure_query (spec:=unifSpec) n x)) (fun y => ih y st seen hidden)
      | inr i =>
        cases i
        change Total (if x ∈ hidden then _ else _)
        split
        · exact total_pure _
        · exact total_bind _ _ (total_read x) (fun y => ih y st (insert x seen) hidden)
    | inr i =>
      cases i
      change Total (if room : (st.entries x).length < cap then _ else _)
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
theorem reduction_legal (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) :
    probFailure (runROM (Games.indCPA (basePKE (S:=S) P) u cap (reduction P cap dummy A))) = 0 := by
  rw [indCPA_reduction,rom_eq]
  have tb (b : Bool) : Total (branch P u cap dummy b A) :=
    total_bind _ _ (total_keys P hk u) (fun keys => total_online P (fun j => (keys j).1) dummy b _ _ _ _)
  have all : Total (do
      let b ← (liftM (Games.uniform Bool) : PublicComp (H M S R) Bool)
      let guess ← branch P u cap dummy b A
      return guess == b) :=
    total_bind _ _ (total_coin _ (by simp [Games.uniform]))
      (fun b => total_bind _ _ (tb b) (fun _ => total_pure _))
  simp only [probFailure_bind_eq_tsum,probFailure_pure,mul_zero,tsum_zero,add_zero]
  exact all ∅

/-- Changing every challenge message to a dummy costs one normalized, multi-user,
multi-challenge base IND-CPA advantage. An overlap involving a simulated
plaintext check is scored by the same adversary as an explicit hash query. -/
theorem event_to_ind (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M))
    (ok : probFailure (runROM (Games.indCPA (basePKE (S:=S) P) u cap (reduction P cap dummy A))) = 0) :
    Games.searchAdvantage (runROM (branch P u cap dummy true A)) ≤
      Games.indAdvantage (runROM (Games.indCPA (basePKE (S:=S) P) u cap (reduction P cap dummy A))) ok +
        Games.searchAdvantage (runROM (branch P u cap dummy false A)) := by
  have e := closed_indCPA P u cap dummy A
  have h := bit_game_bound _ (e ▸ ok)
  simpa only [Games.indAdvantage,e] using h

end
end Frodo.Security.STEventIND
