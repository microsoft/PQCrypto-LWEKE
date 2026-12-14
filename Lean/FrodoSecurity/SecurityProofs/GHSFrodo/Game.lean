import SecurityProofs.GHSFrodo.Hybrid
import SecurityProofs.GHSFrodo.Blind
import SecurityProofs.GHSFrodo.Product
import SecurityProofs.GHSFrodo.Coins

/-! A batch of ordinary left-or-right ciphertexts, with one hidden bit.
The tester chooses both message vectors after seeing all public keys.
Its output may be any randomized test, including a quantum measurement.
The real and uniform games below use the *same* tester. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE Hybrid
noncomputable section
set_option maxHeartbeats 600000

variable {d n u c : ℕ} {W M Z : Type}
abbrev Slots (u c : ℕ) := Fin u × Fin c
abbrev Select (d n u c : ℕ) (M Z : Type) :=
  (Slots u c → Design d n) → PMF ((Slots u c → M) × (Slots u c → M) × Z)
abbrev Read (d n u c : ℕ) (Z : Type) :=
  Z → (Slots u c → Body d n) → PMF Bool

def encrypt (sample : W → Residue d) (encode : M → Mat d 8 8)
    (X : Design d n) (m : M) (r : Coins W n) : Body d n :=
  body (rowsOf sample X r) (encode m)

def blindEnc (_ : Design d n) (_ : M) (r : Raw d n) : Body d n :=
  body r (fun _ _ => 0)

def tapeTest (encode : M → Mat d 8 8) (choose : Select d n u c M Z)
    (guess : Read d n u c Z) (b : Bool) (xs : Fin u → Block d n c) : PMF Bool :=
  (choose (fun j => (xs j.1).1)).bind fun t =>
    guess t.2.2 fun j => body ((xs j.1).2 j.2) (encode ((if b then t.2.1 else t.1) j))

def oracleBranch {R : Type} [Fintype R] [Nonempty R]
    (keys : PMF (Fin u → Design d n)) (enc : Design d n → M → R → Body d n)
    (choose : Select d n u c M Z) (guess : Read d n u c Z) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (choose (fun j => pk j.1)).bind fun t =>
    (PMF.uniformOfFintype (Slots u c → R)).bind fun r =>
      guess t.2.2 fun j => enc (pk j.1) ((if b then t.2.1 else t.1) j) (r j)

def publicBatch (χ : PMF (Residue d)) (n u : ℕ) :=
  inds u fun _ => publicLaw χ n

def uniformBatch (d n u : ℕ) := inds u fun _ => drawDesign d n

private theorem separate (μ : PMF (Design d n)) (ν : Design d n → PMF (Raw d n))
    (encode : M → Mat d 8 8) (choose : Select d n u c M Z)
    (guess : Read d n u c Z) (b : Bool) :
    batch (μ.bind fun X => (inds c (fun _ => ν X)).map fun rs => (X,rs))
      (tapeTest encode choose guess b) =
    (inds u (fun _ => μ)).bind fun X => (choose (fun j => X j.1)).bind fun t =>
      (inds u (fun i => inds c (fun _ => ν (X i)))).bind fun rs =>
        guess t.2.2 fun j => body (rs j.1 j.2) (encode ((if b then t.2.1 else t.1) j)) := by
  unfold batch
  rw [inds_pair u μ (fun X => inds c (fun _ => ν X)), PMF.bind_bind]
  apply congrArg (inds u (fun _ => μ)).bind
  funext X
  rw [PMF.bind_map]
  simp only [Function.comp_def,tapeTest]
  rw [PMF.bind_comm]

theorem test_real [Fintype W] [Nonempty W] (sample : W → Residue d)
    (encode : M → Mat d 8 8) (choose : Select d n u c M Z) (guess : Read d n u c Z)
    (b : Bool) :
    let χ := (PMF.uniformOfFintype W).map sample
    batch (realBlock χ n c) (tapeTest encode choose guess b) =
      oracleBranch (publicBatch χ n u) (encrypt sample encode) choose guess b := by
  intro χ
  unfold realBlock
  rw [separate (publicLaw χ n) (rowLaw χ)]
  apply congrArg (publicBatch χ n u).bind
  funext X
  apply congrArg (choose (fun j => X j.1)).bind
  funext t
  have h := flat_slots_map u c (fun i => rowsOf sample (X i))
  simp only [rowsOf_law] at h
  rw [← h, PMF.bind_map]
  rfl

/-- The hidden bit disappears when each pre-message ciphertext row is
uniform. This holds conditionally on the entire public design. -/
theorem test_ideal (encode : M → Mat d 8 8) (choose : Select d n u c M Z)
    (guess : Read d n u c Z) (b : Bool) :
    batch (idealBlock d n c) (tapeTest encode choose guess b) =
      oracleBranch (uniformBatch d n u) blindEnc choose guess false := by
  unfold idealBlock
  rw [separate (drawDesign d n) uniformRows]
  apply congrArg (uniformBatch d n u).bind
  funext X
  apply congrArg (choose (fun j => X j.1)).bind
  funext t
  rw [uniform_tape X (fun j => encode ((if b then t.2.1 else t.1) j)) (guess t.2.2)]
  have h := flat_slots (R := Raw d n) u c
  simp only [uniformRows,flatRow,inds_uniform]
  simp only [inds_uniform] at h
  rw [← h, PMF.bind_map]
  rfl

def gameTest (encode : M → Mat d 8 8) (choose : Select d n u c M Z)
    (guess : Read d n u c Z) (xs : Fin u → Block d n c) : PMF Bool :=
  coin.bind fun b => (tapeTest encode choose guess b xs).map fun g => g == b

theorem mix_game (law : PMF (Block d n c)) (encode : M → Mat d 8 8)
    (choose : Select d n u c M Z) (guess : Read d n u c Z) :
    batch law (gameTest encode choose guess) =
      coin.bind fun b => (batch law (tapeTest encode choose guess b)).map fun g => g == b := by
  unfold batch gameTest
  rw [PMF.bind_comm]
  simp only [PMF.map_bind]

private theorem blind_win (r : PMF Bool) :
    win (coin.bind fun b => r.map (fun g => g == b)) = 1/2 := by
  have eq (g : Bool) : coin.map (fun b => g == b) = coin := by
    cases g <;> ext b <;> cases b <;>
      simp [coin, PMF.map_apply, tsum_fintype, PMF.uniformOfFintype_apply]
  change win (coin.bind fun b => r.bind fun g => PMF.pure (g == b)) = _
  rw [PMF.bind_comm]
  change win (r.bind fun g => coin.map (fun b => g == b)) = _
  simp only [eq, PMF.bind_const]
  norm_num [win,coin,PMF.uniformOfFintype_apply]

variable [NeZero u] [NeZero c]

def decisionCost (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) : ℝ :=
  8*(u:ℝ)*colAdv χ (colTest χ T) + 8*((u*c:ℕ):ℝ)*rowAdv χ (rowTest χ T)

/-- A single pair of decision algorithms suffices for the entire batch. -/
theorem multi_bias [Fintype W] [Nonempty W] (sample : W → Residue d)
    (encode : M → Mat d 8 8) (choose : Select d n u c M Z) (guess : Read d n u c Z) :
    let χ := (PMF.uniformOfFintype W).map sample
    |win (coin.bind fun b => (oracleBranch (publicBatch χ n u)
      (encrypt sample encode) choose guess b).map fun g => g == b) - 1/2| ≤
      decisionCost χ (gameTest encode choose guess) := by
  intro χ
  have h := block_bound χ (gameTest encode choose guess)
  rw [mix_game, mix_game] at h
  dsimp only [χ] at h
  simp only [test_real sample, test_ideal, blind_win] at h
  exact h

/-- For an event observed in the right branch we need only one gap,
instead of bounding a difference of two acceptance probabilities. -/
theorem marked_branch [Fintype W] [Nonempty W] (sample : W → Residue d)
    (encode : M → Mat d 8 8) (choose : Select d n u c M Z) (guess : Read d n u c Z) :
    let χ := (PMF.uniformOfFintype W).map sample
    win (oracleBranch (publicBatch χ n u) (encrypt sample encode) choose guess true) ≤
      decisionCost χ (tapeTest encode choose guess true) +
      win (oracleBranch (uniformBatch d n u) blindEnc choose guess false) := by
  intro χ
  have h := (abs_le.mp (block_bound χ (tapeTest encode choose guess true))).2
  rw [test_real sample, test_ideal] at h
  exact sub_le_iff_le_add.mp h

end
end Frodo.Security.GHSFrodo
