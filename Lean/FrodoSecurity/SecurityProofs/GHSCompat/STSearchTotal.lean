import SecurityProofs.AppendixC.STSearchTotal

/-! Total Figure 3 tester for a hash domain distinct from the message space. -/
namespace Frodo.Security.STSearchTotal
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type}

open private guess_eq evalAt prefix_congr from SecurityProofs.AppendixC.STSearchTotal

variable {D : Type} [Fintype D] [Nonempty D] [DecidableEq D] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

private theorem accepted {Y : Type} (P : PKE (H D S R) PK SK Y M) (pub : Fin u → PK) (b : Bool)
    (A : INDComp (H D S R) u M Y Bool) (st : Counter u cap) (cache : (H D S R).QueryCache) :
    probOutput (evalAt (decision P pub b (finish A st) st) cache) true =
      probOutput (evalAt (decision P pub b A st) cache) true := by
  induction A using OracleComp.inductionOn generalizing st cache with
  | pure => rfl
  | failure =>
    change probOutput (evalAt (decision P pub b (pure false) st) cache) true = _
    simp [decision,play,evalAt,closeAt]
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · change probOutput (evalAt (decision P pub b (OracleComp.lift
        (query (spec:=PublicOracles (H D S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= _) st) cache) true =
        probOutput (evalAt (decision P pub b (OracleComp.lift
          (query (spec:=PublicOracles (H D S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= k) st) cache) true
      rw [decision_public,decision_public]
      exact prefix_congr _ _ _ (fun y ch => ih y st ch) _
    · obtain ⟨j,m₀,m₁⟩ := x
      change probOutput (evalAt (decision P pub b (if room : (st.entries j).length < cap then _
        else pure false) st) cache) true =
        probOutput (evalAt (decision P pub b (OracleComp.lift
          (query (spec:=PublicOracles (H D S R) ++ₒ cpaSpec u M Y) (.inr ()) (j,m₀,m₁)) >>= k) st) cache) true
      by_cases room : (st.entries j).length < cap
      · rw [dite_eq_left room,decision_challenge _ _ _ _ _ _ _ room,decision_challenge _ _ _ _ _ _ _ room]
        exact prefix_congr _ _ _ (fun y ch => ih y _ ch) _
      · rw [dite_eq_right room,decision_pure]
        unfold decision
        rw [SaltPostprocess.play_full _ _ _ _ _ _ _ room]
        simp [evalAt,closeAt]

private theorem branch_accepted {Y : Type} (P : PKE (H D S R) PK SK Y M)
    (B : (Fin u → PK) → INDComp (H D S R) u M Y Bool) (b : Bool) :
    probOutput (runROM (guess P u cap (fun pk => finish (cap:=cap) (B pk) Hist.empty) b)) true =
      probOutput (runROM (guess P u cap B b)) true := by
  simp only [rom_eq,guess]
  exact prefix_congr _ _ _ (fun ks ch => accepted P _ b _ _ ch) _

private theorem branch_search {Y : Type} (P : PKE (H D S R) PK SK Y M)
    (A : (Fin u → PK) → OWBody (H D S R) u Y M) (dummy : M) (b : Bool) :
    guess P u cap (STChallenge.reduction (cap:=cap) dummy A) b =
      STChallenge.branch (cap:=cap) P A dummy b := by
  classical
  simp only [guess,decision,STChallenge.reduction,STChallenge.branch,play_sample,compile_correct,
    bind_assoc,pure_bind]

private theorem legal_finish {Y : Type} (P : PKE (H D S R) PK SK Y M)
    (enc : ∀ pk m, Total (P.enc pk m)) (pub : Fin u → PK) (b : Bool)
    (A : INDComp (H D S R) u M Y Bool) (st : Counter u cap) :
    Total (decision P pub b (finish A st) st) := by
  induction A using OracleComp.inductionOn generalizing st with
  | pure x => rw [show finish (pure x) st = pure x from rfl,decision_pure]; exact total_pure _
  | failure => rw [show finish failure st = pure false from rfl,decision_pure]; exact total_pure _
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · change Total (decision P pub b (OracleComp.lift
        (query (spec:=PublicOracles (H D S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= _) st)
      rw [decision_public]
      apply total_bind
      · rcases i with n | ⟨⟩
        · exact total_coin (M:=D) (S:=S) (R:=R) (OracleComp.lift (query (spec:=unifSpec) n x))
            (probFailure_query (spec:=unifSpec) n x)
        · exact total_read x
      · exact fun y => ih y st
    · obtain ⟨j,m₀,m₁⟩ := x
      change Total (decision P pub b (if room : (st.entries j).length < cap then _ else pure false) st)
      split
      next room => rw [decision_challenge _ _ _ _ _ _ _ room]; exact total_bind _ _ (enc _ _) (fun y => ih y _)
      next => rw [decision_pure]; exact total_pure _

private theorem closed_guess {Y : Type} (P : PKE (H D S R) PK SK Y M) (u cap : ℕ)
    (B : (Fin u → PK) → INDComp (H D S R) u M Y Bool) :
    runROM (Games.indCPA P u cap B) = bitGame (fun b => runROM (guess P u cap B b)) := by
  rw [guess_eq]
  simp only [bitGame,rom_eq,close_bind,close_coin,close_pure,bind_assoc,pure_bind]

/-- Run the ordinary message-recovery test with a total wrapper. The
hash input D can include a public key in addition to the message. -/
def tester (cap : ℕ) (A : (Fin u → PK) → OWBody (H D S R) u C M) (dummy : M)
    (pk : Fin u → PK) : INDComp (H D S R) u M C Bool :=
  finish (STChallenge.reduction (cap:=cap) dummy A pk) (Hist.empty : Counter u cap)

theorem tester_total (P : PKE (H D S R) PK SK C M) (hk : Total P.keygen)
    (henc : ∀ pk m, Total (P.enc pk m)) (u cap : ℕ)
    (A : (Fin u → PK) → OWBody (H D S R) u C M) (dummy : M) :
    probFailure (runROM (Games.indCPA P u cap (tester cap A dummy))) = 0 := by
  rw [guess_eq,rom_eq]
  have keys (n : ℕ) : Total (drawKeys P.keygen n) := by
    induction n with
    | zero => exact total_pure _
    | succ n ih =>
      exact total_bind _ _ hk (fun _ => total_bind _ _ ih (fun _ => total_pure _))
  have hg (b : Bool) : Total (guess P u cap (tester cap A dummy) b) :=
    total_bind _ _ (keys u) (fun _ => legal_finish _ henc _ b _ _)
  have all := total_bind (liftM (Games.uniform Bool) : PublicComp (H D S R) Bool)
    (fun b => guess P u cap (tester cap A dummy) b >>= fun g => pure (g == b))
    (total_coin _ (by simp [Games.uniform]))
    (fun b => total_bind _ _ (hg b) (fun _ => total_pure _))
  simp only [probFailure_bind_eq_tsum,probFailure_pure,mul_zero,tsum_zero,add_zero]
  exact all ∅

theorem tester_bound (P : PKE (H D S R) PK SK C M) (u cap : ℕ)
    (A : (Fin u → PK) → OWBody (H D S R) u C M) (dummy : M)
    (ok : probFailure (runROM (Games.indCPA P u cap (tester cap A dummy))) = 0) :
    Games.searchAdvantage (runROM (Games.owPCA P u cap (fun pub => STFigure6.embed (A pub)))) ≤
      Games.indAdvantage (runROM (Games.indCPA P u cap (tester cap A dummy))) ok +
        (cap:ℝ)/Fintype.card M := by
  let F := fun b => runROM (guess P u cap (tester cap A dummy) b)
  have closed : runROM (Games.indCPA P u cap (tester cap A dummy)) = bitGame F := closed_guess ..
  have bit := bit_game_bound F (closed ▸ ok)
  have acc (b : Bool) : Games.searchAdvantage (F b) =
      Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) P A dummy b)) := by
    unfold Games.searchAdvantage
    apply congrArg ENNReal.toReal
    rw [← branch_search]
    exact branch_accepted P (STChallenge.reduction (cap:=cap) dummy A) b
  rw [acc,acc] at bit
  have real : Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) P A dummy true)) =
      Games.searchAdvantage (runROM (Games.owPCA P u cap (fun pub => STFigure6.embed (A pub)))) := by
    rw [STFigure6.figure6_game P A dummy]
    exact congrArg ENNReal.toReal (STOnline.real_online P A dummy true)
  rw [real] at bit
  simp only [Games.indAdvantage_eq, ← closed] at bit
  simp only [Games.indAdvantage_eq]
  exact bit.trans (add_le_add le_rfl (STChallenge.dummy_bound (cap:=cap) P A dummy))

end
end Frodo.Security.STSearchTotal
