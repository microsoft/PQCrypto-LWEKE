import SecurityProofs.Quantum.RewindTheorem

/-! The false branch of the GHS plaintext monitor uses independent candidates.
This remains true even if the challenge is supplied by a different encryption
algorithm with another coin type. The compiled quantum circuit stays fixed. -/
namespace Frodo.Security.GHSFrodo
open QuantumPuncture.Rewind Frodo SHAKEMatrix
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000

section
variable {I J PK M S R' C W : Type} [Fintype I]

variable [Fintype J] [Fintype PK] [Fintype M] [Nonempty M] [Fintype R'] [Nonempty R']
  [Fintype S] [Nonempty S] [Fintype W]

/-- For the independent test, its public reference layers suffice. Neither
run needs to program the original encryption oracle on challenge inputs. -/
private def referencePrograms (enc0 : Public.Encrypt PK M R' C)
    (P : Public.Simulation I J PK M S C W) : Public.Programs enc0 P where
  run t _ := (Public.view enc0 P t).probes.map (Probe.layer t.msg)
  agree t _ _ := by
    rw [List.map_map]
    rfl

private theorem independent_public (keys : PMF (J → PK)) (ν : PMF W)
    (enc0 : Public.Encrypt PK M R' C) (P : Public.Simulation I J PK M S C W)
    (mode : Public.Mode) (q : ℕ)
    (slots : ∀ pk s w ct, budget (P pk s w ct).probes ≤ q * occupancy pk s)
    (K0 : ℝ) (pos : 0 ≤ K0)
    (high : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → mode.score p ≤ K0*p) :
    Hybrid.win (Public.branch keys enc0 (Public.adversary P ν mode) false) ≤
      K0 * (8 * (q * Public.tau J S) / Fintype.card M) := by
  let A := referencePrograms enc0 P
  rw [Public.independent keys ν A mode]
  apply le_trans _ (mul_le_mul_of_nonneg_left (Public.cost keys ν A q slots) pos)
  unfold guessCost avg
  rw [Finset.mul_sum]
  apply Finset.sum_le_sum
  intro t _
  rw [mul_left_comm]
  exact mul_le_mul_of_nonneg_left ((A.trial t).independent_test mode.score K0 pos high)
    ENNReal.toReal_nonneg

end

variable {Z PK M S R R' C K : Type} {u c : ℕ} [Fintype Z] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype R'] [Nonempty R'] [Fintype C] [Fintype K] [Nonempty K]
  [LinearOrder (Frame.Address PK M S)]
attribute [local instance 2000] Classical.typeDecidableEq

/-- Charge a single false-branch hit probability. The auxiliary encryption
can output the uniform ciphertexts in the final LWE hybrid. -/
theorem independent_bound {enc : Public.Encrypt PK M R C}
    (E : Online.Adversary Z (Fin u × Fin c) S K enc) (keys : PMF (Fin u → PK))
    (mode : Public.Mode) (q : ℕ) (cap : ∀ pk, (E.circuit pk).queries ≤ q)
    (enc0 : Public.Encrypt PK M R' C) (K0 : ℝ) (pos : 0 ≤ K0)
    (high : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → mode.score p ≤ K0*p) :
    Hybrid.win (Public.branch (Public.slotKeys c keys) enc0 (E.reduction E.serial mode) false) ≤
      K0 * (8 * (q * Public.tau (Fin u × Fin c) S) / Fintype.card M) := by
  refine independent_public (Public.slotKeys c keys) (flat (Serial.Coins (Fin u × Fin c) PK M C S K))
    enc0 E.serial.simulation mode q ?_ K0 pos high
  intro pk s w ct
  rw [E.serial.budget_eq]
  exact Nat.mul_le_mul_right _ ((E.count pk s w.2 ct).trans_le (cap pk))

end
end Frodo.Security.GHSFrodo
