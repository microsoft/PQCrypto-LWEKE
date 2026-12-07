import SecurityProofs.Quantum.ChallengeFresh

/-! Averaging the honest-read disturbance over fresh challenge message and
salt on any prechallenge state with at most q live compressed-table cells. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 750000
set_option linter.unusedSectionVars false
variable {A X Y Z : Type} [Fintype A] [Nonempty A] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def distance (x : X) (v : State (Z × DB X Y)) : ℝ :=
  ∑ y, ‖readBranch x y v-independent x y v‖^2

/-- A fresh coordinate is sampled injectively inside the full derivation
domain. No independence between the workspace and the existing table is
required. -/
theorem sum_occupied (a : A ↪ X) (q : ℕ) (v : State (Z × DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0) :
    ∑ i, ‖occupied (a i) v‖^2 ≤ (q:ℝ)*‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2,Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum
  rintro ⟨z,db⟩ _
  let cells := Finset.univ.filter (fun x => db x ≠ none)
  let hit := Finset.univ.filter (fun i => db (a i) ≠ none)
  have inc : hit.card ≤ cells.card := Finset.card_le_card_of_injOn a
    (fun i hi => Finset.mem_filter.mpr ⟨Finset.mem_univ _,(Finset.mem_filter.mp hi).2⟩) a.injective.injOn
  have sum : (∑ i, ‖occupied (a i) v (z,db)‖^2) = hit.card * ‖v (z,db)‖^2 := by
    rw [←nsmul_eq_mul,←Finset.sum_const]
    change _ = ∑ i ∈ (Finset.univ.filter (fun i => db (a i) ≠ none)), ‖v (z,db)‖^2
    rw [Finset.sum_filter]
    apply Finset.sum_congr rfl; intro i _
    by_cases e : db (a i)=none <;> simp [occupied,e]
  rw [sum]
  by_cases live : cells.card ≤ q
  · exact mul_le_mul_of_nonneg_right (by exact_mod_cast inc.trans live) (sq_nonneg _)
  · simp [sparse db z (lt_of_not_ge live)]

theorem fresh_error (a : A ↪ X) (q : ℕ) (v : State (Z × DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0) :
    mean (PMF.uniformOfFintype A)
        (fun i => ∑ y, ‖readBranch (a i) y v-independent (a i) y v‖^2) ≤
      (4*(q:ℝ)/Fintype.card A)*‖v‖^2 := by
  have h := (Finset.sum_le_sum (s:=Finset.univ) (fun i _ => conditioning_error (a i) v))
  rw [←Finset.mul_sum] at h
  have mul := h.trans (mul_le_mul_of_nonneg_left (sum_occupied a q v sparse) (by norm_num))
  simp only [mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
  calc
    _ ≤ (Fintype.card A:ℝ)⁻¹ * (4*(q*‖v‖^2)) := mul_le_mul_of_nonneg_left mul (by positivity)
    _ = _ := by ring

local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _

/-- The fresh secret pair is the message together with the salt, with the
public-key digest held fixed throughout the prefix. This also covers eFrodo's
singleton salt. -/
theorem frodo_fresh_error (p : Profile) (digest : Field p) (q : ℕ)
    (v : State (Z × DB (Derive p) (Pair p)))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0) :
    mean (PMF.uniformOfFintype (Field p × Salt p))
      (fun t : Field p × Salt p => distance (X:=Derive p) (Y:=Pair p) (Z:=Z) (digest,t) v) ≤
      (4*(q:ℝ)/(Fintype.card (Field p)*Fintype.card (Salt p):ℝ))*‖v‖^2 := by
  let a : Field p × Salt p ↪ Derive p := ⟨fun t => (digest,t),fun _ _ e => congrArg Prod.snd e⟩
  apply le_trans (fresh_error (X:=Derive p) (Y:=Pair p) (Z:=Z) a q v ?_)
  · simp only [Fintype.card_prod,Nat.cast_mul] <;> exact le_rfl
  · intro db z high
    exact sparse db z high

end
end Frodo.Security.QuantumChallengeCell
