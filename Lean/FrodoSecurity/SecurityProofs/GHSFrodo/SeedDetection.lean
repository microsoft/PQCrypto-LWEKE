import SecurityProofs.GHSFrodo.SeedOracle
import SecurityProofs.GHSFrodo.Transcript
import SecurityProofs.GHSFrodo.Detection
import SecurityProofs.Quantum.GHS5.Average

/-! The LWE tests privately generate a single expansion table for the
entire execution. Both decision gaps are taken after averaging over
that table, rather than allowing table-dependent advice. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind
open DeferredSampling (mean mean_const mean_le)
open private uniform_win from SecurityProofs.GHSFrodo.SeedOracle
open scoped Classical
noncomputable section
set_option maxHeartbeats 350000
set_option maxRecDepth 6000
set_option synthInstance.maxSize 8000
set_option linter.unusedSectionVars false

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W M : Type} [Fintype W] [Nonempty W]

section
variable {U Y : Type} [Fintype U] [Nonempty U]

private theorem mixed_batch (p : PMF (Block d n c)) (B : U → (Fin u → Block d n c) → PMF Bool) :
    Hybrid.win (batch p (fun xs => (PMF.uniformOfFintype U).bind fun T => B T xs)) =
      mean (fun T => Hybrid.win (batch p (B T))) := by
  unfold batch
  rw [PMF.bind_comm]
  exact uniform_win _

/-- Only the marked branch is compared. A single randomized test in
each hybrid direction draws the independent simulation randomness. -/
private theorem mix_marked (sample : W → Residue d) (encode : M → Mat d 8 8)
    (choose : U → Select d n u c M Y) (guess : U → Read d n u c Y) :
    let χ := (PMF.uniformOfFintype W).map sample
    mean (fun T => Hybrid.win (oracleBranch (publicBatch χ n u) (encrypt sample encode)
      (choose T) (guess T) true)) ≤
      decisionCost χ (fun xs => (PMF.uniformOfFintype U).bind fun T =>
        tapeTest encode (choose T) (guess T) true xs) +
      mean (fun T => Hybrid.win (oracleBranch (uniformBatch d n u) blindEnc
        (choose T) (guess T) false)) := by
  intro χ
  let B := fun T => tapeTest encode (choose T) (guess T) true
  have h := (abs_le.mp (block_bound χ (fun xs => (PMF.uniformOfFintype U).bind fun T =>
    B T xs))).2
  rw [mixed_batch _ B, mixed_batch _ B] at h
  dsimp only [B,χ] at h
  simp only [test_real sample, test_ideal] at h
  exact sub_le_iff_le_add.mp h

end

variable {I R S K Z : Type} [Fintype I] [Nonempty I] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]
  [Fintype Z] [LinearOrder (Design d n × M × S)]

def seededMarkedCost (sample : W → Residue d) (encode : M → Mat d 8 8)
    (enc : Table W I R n → Public.Encrypt (Design d n) M R (Body d n))
    (E : ∀ T, Online.Adversary Z (Slots u c) S K (enc T)) (mode : Public.Mode) : ℝ :=
  let B := fun T => (E T).reduction (E T).serial mode
  decisionCost ((PMF.uniformOfFintype W).map sample)
    (fun xs => (PMF.uniformOfFintype (Table W I R n)).bind fun T =>
      tapeTest encode (B T).choose (B T).guess true xs)

/-- Short seeds in the marked branch. It suffices to exhibit the cost
of the monitor given the fixed public transcript. -/
theorem seed_detect (sample : W → Residue d) (encode : M → Mat d 8 8)
    (enc : Table W I R n → Public.Encrypt (Design d n) M R (Body d n))
    (E : ∀ T, Online.Adversary Z (Slots u c) S K (enc T)) (mode : Public.Mode)
    (q : ℕ) (cap : ∀ T pk, ((E T).circuit pk).queries ≤ q)
    (Q2 : ℝ) (cost : ∀ z ct, Reprogram.Mixed
      (fun T => Hybrid.win (((E T).reduction (E T).serial mode).guess z ct)) Q2) :
    let B := fun T => (E T).reduction (E T).serial mode
    mean (fun T => Hybrid.win (Public.branch (Public.slotKeys c ((shortKeys sample T u).map GHS5.pub))
      (shortEnc sample encode T) (B T) true)) ≤
    seededMarkedCost sample encode enc E mode + chance u c q M S mode + seedCost I R u c Q2 := by
  intro B
  let f := fun T => (B T).choose
  let g := fun T => (B T).guess
  let T₀ := Classical.arbitrary (Table W I R n)
  have access := transcript_cost sample encode (f T₀) g Q2 cost
  have heq : f = fun _ => f T₀ := by
    funext T
    unfold f B Online.Adversary.reduction Public.adversary
    rfl
  have bridge := short_to_fresh sample encode f g Q2 (by rw [heq]; exact access)
  have bound := mix_marked sample encode f g
  have final : mean (fun T => Hybrid.win (oracleBranch (uniformBatch d n u) blindEnc
      (f T) (g T) false)) ≤ chance u c q M S mode := by
    apply le_trans _ (mean_const (X := Table W I R n) (chance u c q M S mode)).le
    apply mean_le
    intro T
    have h := independent_bound (E T) (uniformBatch d n u) mode q (cap T)
      (blindEnc (d:=d) (n:=n) (M:=M)) (dilation mode) (dilation_nonneg mode) (score_le mode)
    rw [public_branch] at h
    exact h
  simp only [public_branch]
  refine (sub_le_iff_le_add'.mp (abs_le.mp bridge).2).trans ?_
  exact add_le_add (bound.trans (add_le_add le_rfl final)) le_rfl

end
end Frodo.Security.GHSFrodo
