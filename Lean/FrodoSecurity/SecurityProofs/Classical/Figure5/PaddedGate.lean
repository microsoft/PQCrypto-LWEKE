import SecurityProofs.PKE.Theorem3PaddedList
import SecurityProofs.Classical.Figure5.MatrixGate

/-! The admission coin may depend on the published matrix. The rejected
branch has the same law at both hybrid endpoints. On acceptance the fixed
list size gives equal conditional baselines for the two endpoints. -/
namespace Frodo.Security.Figure5PaddedGate
open Frodo.Algebraic PKE Hybrid Theorem3Direct
open Theorem3ListRecovery (Lists tester)
open Theorem3PaddedList (padList pad extend MessageIndex)
open private Theorem3PaddedList.blind_exact Theorem3PaddedList.win_bind_const from SecurityProofs.PKE.Theorem3PaddedList
open private PKE.blinded_guess from SecurityProofs.PKE.Theorem3
open private Figure5MatrixGate.pull_gate from SecurityProofs.Classical.Figure5.MatrixGate
open scoped Classical
noncomputable section
variable {d n : ℕ} {M St : Type} [Fintype M] [Nonempty M] [DecidableEq M] [MessageIndex M]

private theorem ext_win (P Q : PMF Bool) (h : win P = win Q) : P = Q := by
  apply PMF.ext; intro b
  apply (ENNReal.toReal_eq_toReal_iff' (P.apply_ne_top _) (Q.apply_ne_top _)).mp
  cases b with
  | true => exact h
  | false =>
    have a := (AdaptiveNoise.mass_sum P).tsum_eq
    have b := (AdaptiveNoise.mass_sum Q).tsum_eq
    simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at a b
    unfold win at h
    linarith

private def baseline (M : Type) [Fintype M] [Nonempty M] [DecidableEq M] [MessageIndex M] (g : ℕ) : PMF Bool :=
  (PMF.uniformOfFintype M).map fun m => decide (m ∈ (padList g ([]:List M)).take g)

private theorem baseline_win (g : ℕ) : win (baseline M g) = (min g (Fintype.card M):ℕ)/(Fintype.card M:ℝ) := by
  rw [baseline,Theorem3ListRecovery.uniform_count,Theorem3PaddedList.take_pad,← show pad g ([]:List M) = (padList g ([]:List M)).toFinset from rfl,
    (Theorem3PaddedList.pad_spec g []).2]

private theorem dummy_dist (dummy : M) (g : ℕ) (B : Lists d n M) (enc : M → Mat d 8 8)
    (X : Design d n) (rs : Fin 8 → Row d n) :
    guess (tester dummy g (extend g B)) enc false X rs = baseline M g := by
  apply ext_win; rw [baseline_win]
  simpa only [guess,tester,extend,PMF.bind_map,Function.comp_def,Bool.false_eq_true,if_false] using
    Theorem3PaddedList.blind_exact g (B X.1 (columns X.2) (body rs (enc dummy)))

private theorem ideal_dist (dummy : M) (g : ℕ) (B : Lists d n M) (enc : M → Mat d 8 8) (X : Design d n) :
    (inds 8 (fun _ => flatRow d n X)).bind (guess (tester dummy g (extend g B)) enc true X) = baseline M g := by
  let A := tester dummy g (extend g B)
  have erase :
      (inds 8 (fun _ => flatRow d n X)).bind (guess A enc true X) =
        (A.choose X.1 (columns X.2)).bind (fun t => (inds 8 (fun _ => flatRow d n X)).bind fun r =>
          A.guess t.2.2 ⟨fun i => (r i).1,fun i => (r i).2⟩) := by
    unfold guess
    rw [PMF.bind_comm]
    exact congrArg (A.choose X.1 (columns X.2)).bind (funext fun t => PKE.blinded_guess X (A.guess t.2.2) _)
  rw [erase]
  apply ext_win; rw [baseline_win]
  simp only [A,tester,extend,PMF.bind_map,Function.comp_def]
  rw [PMF.bind_comm]
  apply Theorem3PaddedList.win_bind_const; intro r
  exact Theorem3PaddedList.blind_exact g _

omit [Fintype M] [Nonempty M] [DecidableEq M] [MessageIndex M] in
private theorem gate_guess (gate : Mat d n n → PMF Bool) (dummy : M) (A : Adversary d n M St)
    (enc : M → Mat d 8 8) (b : Bool) (X : Design d n) (rs : Fin 8 → Row d n) :
    guess (Figure5MatrixGate.gated gate dummy A) enc b X rs =
      (gate X.1).bind fun pass => if pass then guess A enc b X rs else coin := by
  unfold guess
  simp only [Figure5MatrixGate.gated,PMF.bind_bind]
  apply congrArg (gate X.1).bind; funext pass
  cases pass <;> simp [PMF.bind_map,Function.comp_def]

/-- The actual gated two-stage adversary uses an independent fair guess on
rejection, and the underlying two stages use the same public matrix. -/
theorem normalized (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M)
    (gate : Mat d n n → PMF Bool) (A : Adversary d n M St) (enc : M → Mat d 8 8)
    (same : ∀ b, guess A enc b = guess (tester dummy g (extend g B)) enc b) :
    let U := Figure5MatrixGate.gated gate dummy A
    let F := guess U enc true
    2*|win (indCpaGame χ U enc)-1/2| ≤ 8*colAdv χ (colTest χ F)+8*rowAdv χ (rowTest χ F) := by
  let U := Figure5MatrixGate.gated gate dummy A
  have gateFun (b : Bool) (X : Design d n) : guess U enc b X = fun rs =>
      (gate X.1).bind fun pass => if pass then guess (tester dummy g (extend g B)) enc b X rs else coin := by
    funext rs; rw [gate_guess,same]
  have equality : real χ (guess U enc false) = ideal (guess U enc true) := by
    unfold real ideal game columnsTest drawDesign
    simp only [PMF.bind_bind,PMF.bind_map,Function.comp_def,gateFun,dummy_dist,PMF.bind_const]
    simp only [Figure5MatrixGate.pull_gate,ideal_dist,PMF.bind_const]
  dsimp only
  rw [normalized_eq,equality]
  exact event_gap _ _

end
end Frodo.Security.Figure5PaddedGate
