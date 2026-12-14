import SecurityProofs.Quantum.GHS5.Joint

/-! The per-record estimate follows from joint erasure by weakening
the public query and same-salt charges. -/
namespace Frodo.Security.GHS5.Tree
open QuantumDecapInstrument QuantumExtract QuantumDecapInstrument.Sequence
noncomputable section

theorem erase_cost_le (ε : ℝ) (q d : ℕ) (T : ℝ) (hT : 0 ≤ T) :
    (q:ℝ) * (8 * Real.sqrt (d*ε)) + d * (8*T*Real.sqrt ε + 2*sharpScale ε) ≤
      (d:ℝ) * ((q:ℝ)+T+d) * (2*sharpScale ε) := by
  by_cases zero : d = 0
  · simp [zero]
  have hd : (1:ℝ) ≤ d := by exact_mod_cast Nat.one_le_iff_ne_zero.mpr zero
  have hs : 1 ≤ Real.sqrt 2 := by
    rw [Real.le_sqrt (by norm_num) (by norm_num)]
    norm_num
  have grow : Real.sqrt (d:ℝ) ≤ d := Real.sqrt_le_iff.mpr ⟨by positivity,by nlinarith⟩
  have hq : Real.sqrt (d:ℝ) ≤ Real.sqrt 2 * d :=
    grow.trans (le_mul_of_one_le_left (by positivity) hs)
  have ht : T ≤ Real.sqrt 2 * T := le_mul_of_one_le_left hT hs
  rw [Real.sqrt_mul (Nat.cast_nonneg d)]
  unfold sharpScale
  calc
    _ ≤ q * (8 * (Real.sqrt 2 * d * Real.sqrt ε)) +
        d * (8 * (Real.sqrt 2 * T) * Real.sqrt ε + 2 * (4 * Real.sqrt 2 * Real.sqrt ε)) := by
      gcongr
    _ = d * ((q:ℝ)+T+1) * (2*(4 * Real.sqrt 2 * Real.sqrt ε)) := by ring
    _ ≤ _ := by gcongr

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] {J S : Type} [DecidableEq J] [DecidableEq S]

/-- Each private record crosses at most q public G queries, T challenges
in its own bucket and d secret re-encryption checks. -/
theorem erase (bucket : X → S) (s : J → S) (ε : ℝ) (t : Tree X Y Z)
    (slots : Finset J) (q d T : ℕ) (cap : Budget bucket s ε t slots q d)
    (occ : ∀ a, (slots.filter fun j => s j = a).card ≤ T) (v : Ket X Y Z) :
    |real t v - recorded t v| ≤ (d:ℝ) * ((q:ℝ)+T+d) * (2*sharpScale ε) * ‖v‖^2 :=
  (joint_erase bucket s ε t slots q d T cap occ v).trans
    (mul_le_mul_of_nonneg_right (erase_cost_le ε q d T (Nat.cast_nonneg T)) (sq_nonneg _))

end
end Frodo.Security.GHS5.Tree
