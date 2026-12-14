import SecurityProofs.GHSFrodo.Interface
import SecurityProofs.GHSFrodo.Independent

/-! Apply the multi-user hybrid directly to one observation event.
The final game has independent ciphertexts. It can use a *different*
encryption randomness type while preserving the actual monitor. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind
open scoped Classical
noncomputable section
set_option maxHeartbeats 75000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 5000
set_option linter.unusedSectionVars false

def dilation : Public.Mode → ℝ
  | .once => 1
  | .amplified L _ => (4 * (L:ℝ)^2 - 1) / 3

theorem dilation_nonneg (m : Public.Mode) : 0 ≤ dilation m := by
  cases m with
  | once => exact zero_le_one
  | amplified L pos =>
    have h : (1:ℝ) ≤ (L:ℝ) := by exact_mod_cast pos
    unfold dilation
    nlinarith

theorem score_le (m : Public.Mode) (p : ℝ) (lo : 0 ≤ p) (hi : p ≤ 1) :
    m.score p ≤ dilation m * p := by
  cases m with
  | once => simp [Public.Mode.score,dilation]
  | amplified L pos =>
    exact (RewindAmplify.success_bounds L pos 0 (sq_nonneg _) p lo hi).2

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W M R S K Z : Type}
  [Fintype W] [Nonempty W] [Fintype M] [Nonempty M] [Fintype R] [Nonempty R]
  [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [Fintype Z]
  [LinearOrder (Design d n × M × S)]
  {enc : Public.Encrypt (Design d n) M R (Body d n)}

def markedCost (sample : W → Residue d) (encode : M → Mat d 8 8)
    (E : Online.Adversary Z (Slots u c) S K enc) (m : Public.Mode) : ℝ :=
  let B := E.reduction E.serial m
  decisionCost ((PMF.uniformOfFintype W).map sample) (tapeTest encode B.choose B.guess true)

def chance (u c q : ℕ) (M S : Type) [Fintype M] [Fintype S] (m : Public.Mode) :=
  dilation m * (8 * (q * Public.tau (Slots u c) S) / Fintype.card M)

theorem detect (sample : W → Residue d) (encode : M → Mat d 8 8)
    (E : Online.Adversary Z (Slots u c) S K enc) (mode : Public.Mode)
    (q : ℕ) (cap : ∀ pk, (E.circuit pk).queries ≤ q) :
    let B := E.reduction E.serial mode
    let χ := (PMF.uniformOfFintype W).map sample
    Hybrid.win (oracleBranch (publicBatch χ n u) (encrypt sample encode)
      B.choose B.guess true) ≤ markedCost sample encode E mode + chance u c q M S mode := by
  intro B χ
  have blind := independent_bound E (uniformBatch d n u) mode q cap
    (blindEnc (d:=d) (n:=n) (M:=M)) (dilation mode) (dilation_nonneg mode) (score_le mode)
  rw [public_branch] at blind
  exact (marked_branch sample encode B.choose B.guess).trans (add_le_add le_rfl blind)

end
end Frodo.Security.GHSFrodo
