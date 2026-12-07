import SecurityProofs.Quantum.Puncture

/-! The quantum union bound for the first-hit monitor. Its hit probability
is bounded by the sum of query masses in the wholly unmeasured reference
circuit. Thus the reference trajectory can be held fixed when averaging
over an independently chosen marked set. -/
namespace Frodo.Security.QuantumPuncture
open scoped ENNReal
noncomputable section
variable {I : Type} [Fintype I]

private theorem loss_at (S : Finset I) (u v : State I) :
    ‖u-keep S v‖^2 + QROM.acceptMass S v ≤
      ‖u-v‖^2 + 2*(Real.sqrt (QROM.acceptMass S u)*Real.sqrt (QROM.acceptMass S v)) := by
  classical
  have each (i : I) :
      ‖(u-keep S v) i‖^2 + (if i ∈ S then ‖v i‖^2 else 0) ≤
        ‖(u-v) i‖^2 + 2*(if i ∈ S then ‖u i‖*‖v i‖ else 0) := by
    change ‖u i-(if i ∈ S then 0 else v i)‖^2 + _ ≤ ‖u i-v i‖^2 + _
    by_cases e : i ∈ S
    · simp only [if_pos e,sub_zero]
      have sq := (sq_le_sq).mpr ((abs_norm_sub_norm_le (u i) (v i)).trans (le_abs_self _))
      nlinarith
    · simp [e]
  have summed := Finset.sum_le_sum (s:=Finset.univ) (fun i _ => each i)
  simp only [Finset.sum_add_distrib, ← Finset.mul_sum, ← Finset.sum_filter, Finset.filter_mem_eq_inter,
    Finset.univ_inter, ← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)] at summed
  have cs := Real.sum_mul_le_sqrt_mul_sqrt S (fun i => ‖u i‖) (fun i => ‖v i‖)
  unfold QROM.acceptMass
  linarith

/-- The reference Born mass at query j when no earlier query was measured. -/
def referenceMass : (qs : List (Layer I)) → State I → Fin qs.length → ℝ
  | [],_,j => j.elim0
  | q::qs,ψ,j => Fin.cases (QROM.acceptMass q.marked (q.prepare ψ))
      (referenceMass qs (q.reference (q.prepare ψ))) j

theorem referenceMass_nonneg (qs : List (Layer I)) (ψ : State I) (j : Fin qs.length) : 0 ≤ referenceMass qs ψ j := by
  induction qs generalizing ψ with
  | nil => exact j.elim0
  | cons q qs ih => exact Fin.cases (QROM.acceptMass_nonneg ..) (fun j => ih _ j) j

private theorem telescope (qs : List (Layer I)) (u v : State I) :
    ‖run false qs u - survivor qs v‖^2 + find qs v ≤
      ‖u-v‖^2 + 2*(∑ j, Real.sqrt (referenceMass qs u j)*Real.sqrt (firstHit qs v j)) := by
  induction qs generalizing u v with
  | nil => simp [run,survivor,find]
  | cons q qs ih =>
    change _ ≤ ‖u-v‖^2 + 2*(∑ j : Fin (qs.length+1), Real.sqrt (referenceMass (q::qs) u j)*Real.sqrt (firstHit (q::qs) v j))
    rw [Fin.sum_univ_succ,find_cons]
    simp only [firstHit,referenceMass,Fin.cases_zero,Fin.cases_succ,run,survivor,Bool.false_eq_true,if_false]
    have tail := ih (q.reference (q.prepare u)) (next q v)
    have step := loss_at q.marked (q.prepare u) (q.prepare v)
    simp only [next, ← map_sub, LinearIsometryEquiv.norm_map] at tail
    simp only [←map_sub,LinearIsometryEquiv.norm_map] at step
    unfold next
    linarith

theorem union_bound (qs : List (Layer I)) (ψ : State I) :
    find qs ψ ≤ 4 * ∑ j, referenceMass qs ψ j := by
  have t := telescope qs ψ ψ
  simp only [sub_self,norm_zero,ne_eq,OfNat.ofNat_ne_zero,not_false_eq_true,zero_pow,zero_add] at t
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=referenceMass qs ψ) (g:=firstHit qs ψ)
    (fun i => referenceMass_nonneg qs ψ i) (fun i => firstHit_nonneg qs ψ i)
  let R := ∑ j, referenceMass qs ψ j
  let F := find qs ψ
  have bound : F ≤ 2*(Real.sqrt R * Real.sqrt F) := by
    change _ ≤ Real.sqrt R * Real.sqrt F at cs
    exact le_trans (le_trans (le_add_of_nonneg_left (sq_nonneg _)) t) (mul_le_mul_of_nonneg_left cs (by norm_num))
  have r : 0 ≤ R := Finset.sum_nonneg fun i _ => referenceMass_nonneg qs ψ i
  have f : 0 ≤ F := Finset.sum_nonneg fun i _ => firstHit_nonneg qs ψ i
  by_cases zero : F=0
  · change F ≤ 4*R; rw [zero]; positivity
  · have gt := Real.sqrt_pos.mpr (lt_of_le_of_ne f (Ne.symm zero))
    have s : Real.sqrt F ≤ 2*Real.sqrt R := by
      apply (le_of_mul_le_mul_right · gt)
      rw [Real.mul_self_sqrt f]
      linarith
    have sq := mul_self_le_mul_self (Real.sqrt_nonneg F) s
    change F ≤ 4*R
    nlinarith [Real.mul_self_sqrt f,Real.mul_self_sqrt r]

end
end Frodo.Security.QuantumPuncture
