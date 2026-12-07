import SecurityProofs.AppendixC.STSecret
import SecurityProofs.AppendixC.PCOExtraction
import SecurityProofs.AppendixC.UJointGame

/-! Identify both plaintext-check games with the OW-PCA experiments. The secret
check uses the actual Figure 7 decoder. Once G is fixed, a positive answer
requires both public re-encryption and correct base decryption. -/
namespace Frodo.Security.STSecret
open Games OracleComp OracleSpec STU UChallenge
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {u cap : ℕ}
variable {PK SK C M S R K : Type} [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]
variable [Fintype S] [Nonempty S]

private abbrev Short (u : ℕ) (M S C R : Type) :=
  PublicOracles (STCoinReplace.H M S R) ++ₒ STChallenge.OWSpec u (C × S)

private def score (z : (Fin u × M) × Hist u cap M) : Bool :=
  decide (z.1.2 ∈ z.2.entries z.1.1)

private theorem public_play [SelectableType R] (P : Base PK SK C M R) (ks : Fin u → PK × SK)
    (a : OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) (h : Hist u cap M) :
    STSecret.play P false ks a h =
      (Games.play (pcaHandler (STCoinReplace.scheme P S false) ks)
        (STFigure6.embed (STCoinReplace.compile P (fun j => (ks j).1) a)) h >>= fun z => pure (score z)) := by
  induction a using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure =>
    simp [STSecret.play,STCoinReplace.compile,STFigure6.embed,Games.play,StateT.run_failure']
    rfl
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      change (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) i x) >>= _) =
        (Games.play _ (STFigure6.embed (liftM (query (spec:=Short u M S C R) (.inl i) x) >>= _)) h >>= _)
      rw [STCoinReplace.embed_public,bind_assoc]
      congr 1
      funext y
      exact ih _ _
    | inr i =>
      rcases i with ⟨⟩ | ⟨⟩
      · change (if room : (h.entries x).length < cap then _ else _) =
           (Games.play _ (STFigure6.embed (liftM (query (spec:=Short u M S C R) (.inr ()) x) >>= _)) h >>= _)
        rw [STCoinReplace.embed_challenge]
        by_cases room : (h.entries x).length < cap
        · simp only [dif_pos room,STCoinReplace.scheme,PKE.enc,Bool.false_eq_true,if_false,bind_assoc,pure_bind]
          congr 1; funext m; congr 1; funext s; congr 1; funext r; exact ih _ _
        · simp [room]
      · rcases x with ⟨j,m,c,s⟩
        change (read (m,s) >>= _) =
          (Games.play _ (STFigure6.embed (liftM (query (spec:=Short u M S C R) (.inl (.inr ())) (m,s)) >>= _)) h >>= _)
        rw [STCoinReplace.embed_public,bind_assoc]
        congr 1
        funext r
        change STSecret.play P false ks (k (decide (c = P.enc (ks j).1 m r) && true)) h = _
        rw [Bool.and_true]
        exact ih _ _

/-- Public checking has exactly the search program used for the challenge-coin
replacement, including over-cap aborts and private challenge scoring. -/
theorem game_public [SelectableType R] (P : Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) :
    game P false u cap A = Games.owPCA (STCoinReplace.scheme P S false) u cap
      (fun pub => STFigure6.embed (STCoinReplace.compile P pub (A pub))) := by
  unfold game Games.owPCA Games.owPCATrace
  simp only [bind_assoc]
  congr 1; funext ks; exact public_play P ks _ _

/-- Give a Figure 6 participant access to the public coin-derivation oracle G
in the two-oracle ST/U interface. The final hash F is used only by U. -/
def withG (a : OracleComp (STCoinReplace.Full u M S C R) α) :
    OracleComp (PCOExtraction.Full u M S C R K) α :=
  a.construct' pure (fun i x _ next => match i,x,next with
    | .inl (.inl n),t,k => OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inl (.inl n)) t) >>= k
    | .inl (.inr ()),t,k => OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inl (.inr (.inl ()))) t) >>= k
    | .inr i,t,k => OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inr i) t) >>= k) failure

private def store (ks : Fin u → PK × SK) (j : Fin u) : PK × (SK × PK) :=
  ((ks j).1,(ks j).2,(ks j).1)

private theorem evaluated_public (P : Base PK SK C M R) (ks : Fin u → PK × SK)
    (g : M × S → R) (f : M → C × S → K) (h : Hist u cap M)
    (i : ℕ ⊕ (Unit ⊕ Unit)) (x : (PublicOracles (Oracles M S C R K)).domain i) :
    evaluate (fun m s => g (m,s)) f (PCOExtraction.stepAt P (store ks)
      (query (spec:=PCOExtraction.Full u M S C R K) (.inl i) x) h) =
    (do let y ← evaluate (fun m s => g (m,s)) f (liftM (query (spec:=PublicOracles (Oracles M S C R K)) i x))
        pure (y,h)) := by
  change evaluate _ _ ((StateT.lift (OracleComp.lift (query i x))).run h) = _
  simp only [StateT.run_lift,eval_bind,eval_pure]
  rfl

private theorem evaluated_challenge (P : Base PK SK C M R) (ks : Fin u → PK × SK)
    (g : M × S → R) (f : M → C × S → K) (h : Hist u cap M) (j : Fin u) :
    evaluate (fun m s => g (m,s)) f (PCOExtraction.stepAt P (store ks)
      (query (spec:=PCOExtraction.Full u M S C R K) (.inr (.inl ())) j) h) =
    (if room : (h.entries j).length < cap then do
      let m ← Games.uniform M
      let s ← Games.uniform S
      pure ((P.enc (ks j).1 m (g (m,s)),s),h.record j m room)
     else failure) := by
  change evaluate _ _ (Games.challenge j _ h) = _
  by_cases room : (h.entries j).length < cap
  · simp only [Games.challenge,dif_pos room,STU.st,PKE.enc,eval_bind,eval_pure,eval_coin,st_enc_evaluates,
      bind_assoc,pure_bind]
    exact congrArg (fun p : ProbComp M => p >>= fun m => Games.uniform S >>= fun s =>
      pure ((P.enc (ks j).1 m (g (m,s)),s),h.record j m room))
        (UChallengeGame.unif_forward (STU.handler (fun m s => g (m,s)) f) (Games.uniform M))
  · simp [Games.challenge,room,evaluate]

private theorem andDec (p q : Prop) [Decidable p] [Decidable q] :
    decide (p ∧ q) = (decide p && decide q) := by by_cases hp : p <;> simp [hp]

private theorem fixed_play (P : Base PK SK C M R) (ks : Fin u → PK × SK)
    (g : M × S → R) (f : M → C × S → K)
    (a : OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) (h : Hist u cap M) :
    fixed g (STSecret.play P true ks a h) =
      (evaluate (fun m s => g (m,s)) f (Games.play (pcaHandler (st P) (store ks)) (withG a) h) >>=
        fun z => pure (score z)) := by
  induction a using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      rcases i with n | ⟨⟩
      · change fixed g (_ >>= _) =
        (evaluate _ _ (Games.play _
          (OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inl (.inl n)) x) >>= _) h) >>= _)
        rw [PCOExtraction.play_step,evaluated_public]
        simp only [fixed,simulateQ_bind,simulateQ_query,bind_assoc,pure_bind,evaluate]
        congr 1; funext y; exact ih _ _
      · rcases x with ⟨m,s⟩
        change fixed g (read (m,s) >>= _) =
          (evaluate _ _ (Games.play _
            (OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inl (.inr (.inl ()))) (m,s)) >>= _) h) >>= _)
        rw [PCOExtraction.play_step,evaluated_public]
        simp only [fixed,simulateQ_bind,UChallenge.read,simulateQ_query,bind_assoc,pure_bind,evaluate]
        exact ih _ _
    | inr i =>
      rcases i with ⟨⟩ | ⟨⟩
      · change fixed g (if room : (h.entries x).length < cap then _ else _) =
        (evaluate _ _ (Games.play _
          (OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inr (.inl ())) x) >>= _) h) >>= _)
        rw [PCOExtraction.play_step,evaluated_challenge]
        by_cases room : (h.entries x).length < cap
        · simp only [dif_pos room, fixed,simulateQ_bind,UChallenge.read,simulateQ_query,UChallengeGame.unif_forward,Function.comp_def,bind_assoc,pure_bind]
          congr 1; funext m; congr 1; funext s; exact ih _ _
        · simp [room,fixed]
      · rcases x with ⟨j,m,c,s⟩
        change fixed g (read (m,s) >>= _) =
          (evaluate _ _ (Games.play _
            (OracleComp.lift (query (spec:=PCOExtraction.Full u M S C R K) (.inr (.inr ())) (j,m,c,s)) >>= _) h) >>= _)
        rw [PCOExtraction.play_step,PCOExtraction.eval_check]
        simp only [fixed,simulateQ_bind,UChallenge.read,simulateQ_query,pure_bind,store,AdaptivePCO.checked_iff,
          andDec,Bool.not_true,Bool.false_or]
        exact ih _ _

private theorem evaluated_keys (P : Base PK SK C M R) (g : M × S → R) (f : M → C × S → K)
    (n : ℕ) :
    evaluate (fun m s => g (m,s)) f (drawKeys (st (K:=K) P).keygen n) =
      (fixed g (drawKeys (liftM P.keygen) n) >>= fun ks => pure (store ks)) := by
  induction n with
  | zero =>
    simp only [drawKeys,eval_pure,fixed,simulateQ_pure,pure_bind]
    congr 1; funext i; exact i.elim0
  | succ n ih =>
    simp only [drawKeys,eval_bind,eval_pure,ih,bind_assoc,pure_bind]
    simp only [STU.st,eval_bind,eval_coin,eval_pure,bind_assoc,pure_bind]
    simp only [fixed,simulateQ_bind,simulateQ_pure,UChallengeGame.unif_forward,Function.comp_def,bind_assoc,pure_bind]
    apply congrArg P.keygen.bind; funext k
    apply congrArg (fixed g (drawKeys (liftM P.keygen) n)).bind; funext ks
    congr 1; funext i; refine Fin.cases ?_ (fun j => ?_) i <;> rfl

/-- For every fixed table the interpreter with secret checks has exactly the
output law of Figure 6 played against the salted transform of Figure 7. -/
theorem game_secret_fixed (P : Base PK SK C M R) (g : M × S → R) (f : M → C × S → K)
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) :
    evaluate (fun m s => g (m,s)) f (Games.owPCA (st P) u cap (fun pub => withG (A pub))) =
      fixed g (game P true u cap A) := by
  unfold Games.owPCA Games.owPCATrace game
  simp only [eval_bind,eval_pure,evaluated_keys,bind_assoc,pure_bind]
  unfold fixed
  rw [simulateQ_bind]
  congr 1; funext ks
  exact (fixed_play P ks g f _ _).symm

variable [Fintype C] [Fintype R] [Fintype K] [DecidableEq S] [DecidableEq R]
  [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((Oracles M S C R K).range j)]

/-- Under lazy random-oracle semantics the actual Figure 7 experiment and
the single-table interpreter give the same success probability. -/
theorem game_secret (P : Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) :
    Games.searchAdvantage (runROM (Games.owPCA (st (K:=K) P) u cap (fun pub => withG (A pub)))) =
      Games.searchAdvantage (runROM (game P true u cap A)) := by
  unfold Games.searchAdvantage
  rw [UJointGame.averageG]
  trans DeferredSampling.mean (fun g : M × S → R => (probOutput (fixed g (game P true u cap A)) true).toReal)
  · apply congrArg DeferredSampling.mean; funext g
    rw [MixedROM.runROM_as_mean]
    simp only [UChallengeGame.fixed_fixG,game_secret_fixed,DeferredSampling.mean_const]
  · exact (MixedROM.runROM_as_mean (game P true u cap A) true).symm

end
end Frodo.Security.STSecret
