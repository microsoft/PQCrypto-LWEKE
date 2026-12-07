import SecurityProofs.Classical.Figure5.FreshMatrixRows

/-! The two normal-form decision problems for a public matrix generated from
a published seed. Each reduction receives the seed along with its sample. -/
namespace Frodo.Security.Figure5FreshMatrix
open Frodo Algebraic
open scoped Classical ENNReal
noncomputable section
open private PKE.uniform_success from SecurityProofs.PKE.Theorem3

variable {Seed Msg St : Type} {d n : ℕ}

def keyDesign (D : PMF Seed) (gen : Seed → Mat d n n) : PMF (Seed × Mat d n n) :=
  D.map fun s => (s,gen s)

def encDesign (D : PMF Seed) (gen : Seed → Mat d n n) : PMF (Seed × PKE.Design d n) :=
  (keyDesign D gen).bind fun x => (Hybrid.inds 8 (fun _ => PKE.flatCol d n x.2)).map fun b => (x.1,x.2,b)

def seededGame (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.game 8 (keyDesign D gen) (fun x => PKE.lweCol χ x.2)
    (fun x => PKE.columnTest χ (A x.1) encode x.2)

def colTest (χ : PMF (Residue d)) (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.randomReduce 8 (fun (x : Seed × Mat d n n) => PKE.lweCol χ x.2) (fun x => PKE.flatCol d n x.2)
    (fun x => PKE.columnTest χ (A x.1) encode x.2)

def rowTest (χ : PMF (Residue d)) (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.randomReduce 8 (fun (x : Seed × PKE.Design d n) => PKE.lweRow χ x.2) (fun x => PKE.flatRow d n x.2)
    (fun x => PKE.judge (A x.1) encode x.2)

def colAdv (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (B : Seed × Mat d n n → PKE.Vec d n → PMF Bool) : ℝ :=
  |Hybrid.win (Hybrid.single (keyDesign D gen) (fun x => PKE.lweCol χ x.2) B) -
    Hybrid.win (Hybrid.single (keyDesign D gen) (fun x => PKE.flatCol d n x.2) B)|

def rowAdv (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (B : Seed × PKE.Design d n → PKE.Row d n → PMF Bool) : ℝ :=
  |Hybrid.win (Hybrid.single (encDesign D gen) (fun x => PKE.lweRow χ x.2) B) -
    Hybrid.win (Hybrid.single (encDesign D gen) (fun x => PKE.flatRow d n x.2) B)|

/-- No pseudorandomness premise about the public matrix generator is needed
when the two decision games themselves retain its published seed. -/
theorem normalized_seeded_bound (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :
    2*|Hybrid.win (seededGame χ D gen A encode)-1/2| ≤
      16*colAdv χ D gen (colTest χ A encode) + 16*rowAdv χ D gen (rowTest χ A encode) := by
  let ct := fun (x : Seed × Mat d n n) => PKE.columnTest χ (A x.1) encode x.2
  let rt := fun (x : Seed × PKE.Design d n) => PKE.judge (A x.1) encode x.2
  have hc := Hybrid.random_reduction 8 (keyDesign D gen) (fun x => PKE.lweCol χ x.2)
    (fun x => PKE.flatCol d n x.2) ct
  have hr := Hybrid.random_reduction 8 (encDesign D gen) (fun x => PKE.lweRow χ x.2)
    (fun x => PKE.flatRow d n x.2) rt
  have mid : Hybrid.game 8 (keyDesign D gen) (fun x => PKE.flatCol d n x.2) ct =
      Hybrid.game 8 (encDesign D gen) (fun x => PKE.lweRow χ x.2) rt := by
    simp only [ct,rt,Hybrid.game,encDesign,PMF.bind_bind,PMF.bind_map,Function.comp_def,PKE.columnTest]
    rfl
  have last : Hybrid.game 8 (encDesign D gen) (fun x => PKE.flatRow d n x.2) rt = PKE.coin := by
    simp only [Hybrid.game,rt,PKE.uniform_success,PMF.bind_const]
  have half : Hybrid.win PKE.coin = 1/2 := by
    simp [Hybrid.win,PKE.coin,PMF.uniformOfFintype_apply]
  rw [mid] at hc
  rw [last,half] at hr
  change _ = (8:ℝ)*_ at hc hr
  unfold colAdv rowAdv colTest rowTest
  dsimp only [ct,rt] at hc hr
  have sum := congrArg₂ (·+·) hc hr
  rw [sub_add_sub_cancel] at sum
  change Hybrid.win (seededGame χ D gen A encode)-1/2 = _ at sum
  rw [sum]
  calc
    _ ≤ (2:ℝ)*(|(8:ℝ)*_| + |(8:ℝ)*_|) := mul_le_mul_of_nonneg_left (abs_add_le _ _) (by norm_num)
    _ = _ := by simp only [abs_mul,abs_of_nonneg (by norm_num : (0:ℝ) ≤ 8)]; ring

end
end Frodo.Security.Figure5FreshMatrix
