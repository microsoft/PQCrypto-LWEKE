import SecurityProofs.Figure5.FreshPKEGame

/-! Fixed-message branches of the classical two-stage FrodoPKE game. A raw
acceptance probability moves through eight column and eight row hybrids.
Both real branches have the same ideal acceptance probability, which need
not be one half for the adversary's unscored output. -/
namespace Frodo.Security.Theorem3Direct
open Frodo.Algebraic PKE Hybrid
open scoped Classical ENNReal
noncomputable section
open private PKE.blinded_guess from SecurityProofs.PKE.Theorem3
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame
variable {d n : ℕ} {M St : Type}

def guess (A : PKE.Adversary d n M St) (encode : M → Mat d 8 8) (b : Bool)
    (X : Design d n) (rs : Fin 8 → Row d n) : PMF Bool :=
  (A.choose X.1 (columns X.2)).bind fun t => A.guess t.2.2 (body rs (encode (if b then t.2.1 else t.1)))

def columnsTest (χ : PMF (Residue d)) (F : Design d n → (Fin 8 → Row d n) → PMF Bool)
    (a : Mat d n n) (cs : Cols d n) : PMF Bool :=
  (inds 8 (fun _ => lweRow χ (a,cs))).bind (F (a,cs))

def real (χ : PMF (Residue d)) (F : Design d n → (Fin 8 → Row d n) → PMF Bool) :=
  game 8 (drawA d n) (lweCol χ) (columnsTest χ F)

def ideal (F : Design d n → (Fin 8 → Row d n) → PMF Bool) :=
  game 8 (drawDesign d n) (flatRow d n) F

def colTest (χ : PMF (Residue d)) (F : Design d n → (Fin 8 → Row d n) → PMF Bool) :=
  randomReduce 8 (lweCol χ) (flatCol d n) (columnsTest χ F)

def rowTest (χ : PMF (Residue d)) (F : Design d n → (Fin 8 → Row d n) → PMF Bool) :=
  randomReduce 8 (lweRow χ) (flatRow d n) F

/-- A single unscored acceptance event, with eight ordinary one-secret decision
samples in each sequence of hybrids and one random embedding per distinguisher. -/
theorem event_gap (χ : PMF (Residue d)) (F : Design d n → (Fin 8 → Row d n) → PMF Bool) :
    |win (real χ F) - win (ideal F)| ≤ 8*colAdv χ (colTest χ F) + 8*rowAdv χ (rowTest χ F) := by
  have hc := random_reduction 8 (drawA d n) (lweCol χ) (flatCol d n) (columnsTest χ F)
  have hr := random_reduction 8 (drawDesign d n) (lweRow χ) (flatRow d n) F
  have mid : game 8 (drawA d n) (flatCol d n) (columnsTest χ F) = game 8 (drawDesign d n) (lweRow χ) F := by
    simp only [columnsTest,game,drawDesign,PMF.bind_bind,PMF.bind_map]; rfl
  rw [mid] at hc
  change win (real χ F) - _ = (8:ℝ)*_ at hc
  change _ - win (ideal F) = (8:ℝ)*_ at hr
  have h := abs_sub_le (win (real χ F)) (win (game 8 (drawDesign d n) (lweRow χ) F)) (win (ideal F))
  rw [hc,hr,abs_mul,abs_mul,abs_of_pos (by norm_num : (0:ℝ)<8)] at h
  exact h

/-- Uniform encryption rows mask both chosen messages even conditional on the
public matrix, public key and the two-stage adversary's retained state. -/
theorem ideal_eq (A : PKE.Adversary d n M St) (encode : M → Mat d 8 8) (b : Bool) :
    ideal (guess A encode b) =
      (drawDesign d n).bind fun X => (A.choose X.1 (columns X.2)).bind fun t =>
        (inds 8 (fun _ => flatRow d n X)).bind fun rs =>
          A.guess t.2.2 ⟨fun i => (rs i).1, fun i => (rs i).2⟩ := by
  unfold ideal game guess
  apply congrArg (drawDesign d n).bind
  funext X
  rw [PMF.bind_comm]
  exact congrArg (A.choose X.1 (columns X.2)).bind
    (funext fun t => PKE.blinded_guess X (A.guess t.2.2) _)

private theorem real_score (χ : PMF (Residue d)) (A : PKE.Adversary d n M St) (encode : M → Mat d 8 8) :
    PKE.indCpaGame χ A encode = coin.bind fun b => (real χ (guess A encode b)).map (fun v => v == b) := by
  rw [← real_eq_indCpaGame]
  simp only [realGame,real,game,columnTest,columnsTest,judge,guess,PMF.map_bind]
  rw [PMF.bind_comm coin (drawA d n)]
  apply congrArg (drawA d n).bind
  funext a
  rw [PMF.bind_comm coin]
  congr 1; funext cols
  unfold columnTest judge
  rw [PMF.bind_comm coin]
  congr 1; funext rows
  rw [PMF.bind_comm coin]

/-- Definition 7's normalized advantage is exactly the distance between
the unscored acceptance probabilities on the two candidate messages. -/
theorem normalized_eq (χ : PMF (Residue d)) (A : PKE.Adversary d n M St) (encode : M → Mat d 8 8) :
    2 * |win (PKE.indCpaGame χ A encode) - 1/2| =
      |win (real χ (guess A encode true)) - win (real χ (guess A encode false))| := by
  rw [real_score,coin,Figure5FreshPKE.fair_score]
  let f := real χ (guess A encode false)
  have total := (AdaptiveNoise.mass_sum f).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at total
  calc
    _ = |2 * (((f false).toReal + win (real χ (guess A encode true)))/2 - 1/2)| := by
      rw [abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)]
      rfl
    _ = _ := congrArg abs (by change _ = _ - (f true).toReal; linarith)

end
end Frodo.Security.Theorem3Direct
