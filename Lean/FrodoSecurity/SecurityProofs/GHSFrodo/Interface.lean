import SecurityProofs.GHSFrodo.Setup
import SecurityProofs.Quantum.RewindLeftRight

/-! The ordinary GHS left-or-right experiment is exactly the vector
experiment, including its fair-bit normalization. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind
noncomputable section
set_option maxHeartbeats 100000
set_option pp.maxSteps 650
variable {d n u c : ℕ} {W M R Z : Type} [Fintype W] [Nonempty W]

theorem public_branch [Fintype R] [Nonempty R]
    (keys : PMF (Fin u → Design d n)) (enc : Design d n → M → R → Body d n)
    (B : Public.Adversary (Slots u c) (Design d n) M (Body d n) Z) (b : Bool) :
    Public.branch (Public.slotKeys c keys) enc B b =
      oracleBranch keys enc B.choose B.guess b := by
  simp only [Public.branch,Public.slotKeys,PMF.bind_map,Function.comp_def, oracleBranch]
  apply congrArg keys.bind
  funext pk
  apply congrArg (B.choose (fun j => pk j.1)).bind
  funext t
  have eq : (fun a b : Slots u c => Classical.propDecidable (a=b)) =
      (inferInstance : DecidableEq (Slots u c)) := Subsingleton.elim _ _
  rw [eq]
  rfl

/-- Multi-target Theorem 3 in native GHS bias, for a classical transcript
and arbitrary final measurement. The same hidden bit controls all slots. -/
theorem left_right_to_lwe [NeZero u] [NeZero c]
    (sample : W → Residue d) (encode : M → Mat d 8 8)
    (B : Public.Adversary (Slots u c) (Design d n) M (Body d n) Z) :
    let χ := (PMF.uniformOfFintype W).map sample
    LeftRight.advantage (publicBatch χ n u) (encrypt sample encode) B ≤
      decisionCost χ (gameTest encode B.choose B.guess) := by
  intro χ
  rw [← LeftRight.advantage_eq, Public.advantage]
  simp only [public_branch]
  exact multi_bias sample encode B.choose B.guess

theorem one_target [NeZero u] [NeZero c] (hu : u=1) (hc : c=1)
    (sample : W → Residue d) (encode : M → Mat d 8 8)
    (B : Public.Adversary (Slots u c) (Design d n) M (Body d n) Z) :
    let χ := (PMF.uniformOfFintype W).map sample
    let T := gameTest encode B.choose B.guess
    LeftRight.advantage (publicBatch χ n u) (encrypt sample encode) B ≤
      8*colAdv χ (colTest χ T) + 8*rowAdv χ (rowTest χ T) := by
  subst u c
  simpa only [decisionCost,Nat.one_mul,Nat.cast_one,mul_one] using
    left_right_to_lwe sample encode B

end
end Frodo.Security.GHSFrodo
