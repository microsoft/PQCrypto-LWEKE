import SecurityProofs.Figure5.FreshMatrixUniform

/-! A public-matrix-dependent admission test for an ordinary, two-stage
IND-CPA participant. On rejection it submits a fixed pair of messages and
guesses an independent fair bit. -/
namespace Frodo.Security.Figure5MatrixGate
open Frodo Algebraic Figure5FreshMatrix
noncomputable section
variable {d n : ℕ} {Msg St : Type}

/-- Store the participant's private state on admission. The rejected state
carries no secret, public-matrix data or challenge information. -/
def gated (gate : Mat d n n → PMF Bool) (dummy : Msg) (A : PKE.Adversary d n Msg St) :
    PKE.Adversary d n Msg (Option St) where
  choose a b := (gate a).bind fun pass =>
    if pass then (A.choose a b).map (fun t => (t.1,t.2.1,some t.2.2))
    else PMF.pure (dummy,dummy,none)
  guess
    | some st,c => A.guess st c
    | none,_ => PKE.coin

private theorem fair_reply (b : Bool) : PKE.coin.map (fun guess => guess == b) = PKE.coin := by
  apply PMF.ext; intro v
  cases b <;> cases v <;> simp [PKE.coin,PMF.map_apply,tsum_fintype,Fintype.sum_bool]

private theorem judge_gate (gate : Mat d n n → PMF Bool) (dummy : Msg) (A : PKE.Adversary d n Msg St)
    (enc : Msg → Mat d 8 8) (X : PKE.Design d n) (rs : Fin 8 → PKE.Row d n) :
    PKE.judge (gated gate dummy A) enc X rs =
      (gate X.1).bind fun pass => if pass then PKE.judge A enc X rs else PKE.coin := by
  unfold PKE.judge
  simp only [gated,PMF.bind_bind]
  apply congrArg (gate X.1).bind
  funext pass
  cases pass <;> simp [PMF.bind_map,Function.comp_def,fair_reply]

private theorem pull_gate {X : Type} (sample : PMF X) (gate : PMF Bool) (f : X → PMF Bool) :
    (sample.bind fun x => gate.bind fun pass => if pass then f x else PKE.coin) =
      gate.bind fun pass => if pass then sample.bind f else PKE.coin := by
  rw [PMF.bind_comm sample gate]
  apply congrArg gate.bind
  funext pass
  cases pass <;> simp

/-- Conditional on each public matrix, this ordinary PKE tester mixes its
original winning distribution with a fair winning bit. The law holds for
arbitrary pass probabilities and arbitrary message and state types. -/
theorem matrix_game (χ : PMF (Residue d)) (gate : Mat d n n → PMF Bool) (dummy : Msg)
    (A : PKE.Adversary d n Msg St) (enc : Msg → Mat d 8 8) (a : Mat d n n) :
    matrixGame χ (gated gate dummy A) enc a =
      (gate a).bind fun pass => if pass then matrixGame χ A enc a else PKE.coin := by
  unfold matrixGame PKE.columnTest
  conv_lhs => arg 2; ext key; arg 2; ext rs; rw [judge_gate]
  simp only [pull_gate]

end
end Frodo.Security.Figure5MatrixGate
