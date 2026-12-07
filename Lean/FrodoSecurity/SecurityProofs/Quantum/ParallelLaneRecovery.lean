import SecurityProofs.Quantum.HiddenSet
import SecurityProofs.PKE.QuantumPKE

/-! An ordinary parallel-oracle execution stopped at a random physical call.
The choice ranges over active lanes only. No monitored measurement and no
hidden target is supplied to the recovery algorithm. -/
namespace Frodo.Security.QuantumParallel.LaneRecovery
open QROM QuantumPuncture
open scoped Classical
noncomputable section
variable {X W R : Type} [Fintype X] [Fintype W] {lanes w : ℕ}
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

abbrev Physical (ss : List (Step X W lanes w)) :=
  (i : Fin ss.length) × {j : Fin lanes // j ∈ ss[i].active}

theorem count (ss : List (Step X W lanes w)) : Fintype.card (Physical ss) = calls ss := by
  simp only [Physical,Fintype.card_sigma,Fintype.card_coe]
  induction ss with
  | nil => simp [calls]
  | cons s ss ih =>
    change (∑ i : Fin (ss.length+1), (s::ss)[i].active.card) = _
    rw [Fin.sum_univ_succ]
    exact congrArg (s.active.card + ·) ih

def prepared (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (i : Fin ss.length) := ss[i].prepare (execute H (ss.take i.val) ψ)

private theorem execute_unit (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w) :
    ‖execute H ss ψ‖ = ‖ψ‖ := by
  induction ss generalizing ψ with
  | nil => rfl
  | cons s ss ih => simp only [execute,ih,LinearIsometryEquiv.norm_map]

theorem prepared_unit (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (unit : ‖ψ‖ = 1) (i : Fin ss.length) : ‖prepared H ss ψ i‖ = 1 := by
  rw [prepared,LinearIsometryEquiv.norm_map,execute_unit,unit]

/-- Measuring the selected lane's address and applying the public decoding
map. A basis measurement followed by marginalization gives its Born law. -/
def readLane (v : Space X W lanes w) (unit : ‖v‖=1) (j : Fin lanes)
    (read : X → Option R) : PMF (Option R) :=
  (QuantumPKE.measureAll ⟨v,unit⟩).map fun b => read (b.1 j)

def recover (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w) (unit : ‖ψ‖=1)
    (read : X → Option R) : PMF (Option R) :=
  if yes : Nonempty (Physical ss) then
    letI : Nonempty (Physical ss) := yes
    (PMF.uniformOfFintype (Physical ss)).bind fun a =>
      readLane (prepared H ss ψ a.1) (prepared_unit H ss ψ unit a.1) a.2.val read
  else pure none

def laneMass (v : Space X W lanes w) (j : Fin lanes) (read : X → Option R) (y : R) :=
  ∑ b : QuantumParallel.Basis X W lanes w, if read (b.1 j) = some y then ‖v b‖^2 else 0

theorem readLane_mass (v : Space X W lanes w) (unit : ‖v‖=1) (j : Fin lanes)
    (read : X → Option R) (y : R) :
    ((readLane v unit j read) (some y)).toReal = laneMass v j read y := by
  rw [readLane,PMF.map_apply,tsum_fintype,ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro b _
    by_cases e : read (b.1 j) = some y
    · simp [e,QuantumPKE.measureAll_apply,ENNReal.toReal_ofReal (sq_nonneg _)]
    · simp [e,Ne.symm e]
  · intro b _
    split
    · exact PMF.apply_ne_top _ _
    · simp

theorem recover_mass (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (unit : ‖ψ‖=1) (read : X → Option R) (y : R) :
    (calls ss:ℝ)*((recover H ss ψ unit read) (some y)).toReal =
      ∑ a : Physical ss, laneMass (prepared H ss ψ a.1) a.2.val read y := by
  by_cases yes : Nonempty (Physical ss)
  · letI := yes
    rw [recover,dif_pos yes,PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum]
    · simp only [PMF.uniformOfFintype_apply,ENNReal.toReal_mul,ENNReal.toReal_inv,
        ENNReal.toReal_natCast,readLane_mass,←Finset.mul_sum,←count ss,←mul_assoc]
      rw [mul_inv_cancel₀ (by exact_mod_cast Fintype.card_ne_zero (α:=Physical ss)),one_mul]
    · intro a _
      exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)
  · letI : IsEmpty (Physical ss) := not_nonempty_iff.mp yes
    simp [recover,yes,←count ss]

private theorem layer_le (v : Space X W lanes w) (mask : Finset (Fin lanes))
    (S : Finset X) (read : X → Option R) (y : R) (hits : ∀ x ∈ S, read x = some y) :
    acceptMass (marked S mask) v ≤ ∑ j : {j // j ∈ mask}, laneMass v j.val read y := by
  unfold acceptMass marked laneMass
  rw [Finset.sum_filter,Finset.sum_comm]
  apply Finset.sum_le_sum
  intro b _
  split
  · rename_i exists_hit
    obtain ⟨j,mem,s⟩ := exists_hit
    have e := hits _ s
    exact (by simpa [e] using (Finset.single_le_sum (f:=fun i : {j // j ∈ mask} =>
      if read (b.1 i.val) = some y then ‖v b‖^2 else 0)
      (fun i _ => ite_nonneg (sq_nonneg _) le_rfl) (Finset.mem_univ (⟨j,mem⟩ : {j // j ∈ mask}))))
  · exact Finset.sum_nonneg fun _ _ => ite_nonneg (sq_nonneg _) le_rfl

private theorem sum_cons {α : Type} (s : α) (ss : List α) (f : Fin (s::ss).length → ℝ) :
    ∑ i, f i = f (0 : Fin (ss.length + 1)) + ∑ i : Fin ss.length, f i.succ := Fin.sum_univ_succ f

private theorem ref_cons (S : Finset X) (H : X → Word w) (s : Step X W lanes w)
    (ss : List (Step X W lanes w)) (ψ : Space X W lanes w) :
    (∑ j, referenceMass (referenceLayers S H (s::ss)) ψ j) =
      acceptMass (marked S s.active) (s.prepare ψ) +
      ∑ j, referenceMass (referenceLayers S H ss) (query s.active H (s.prepare ψ)) j := by
  change (∑ j : Fin ((referenceLayers S H ss).length + 1),
    Fin.cases (motive := fun _ => ℝ) (acceptMass (marked S s.active) (s.prepare ψ))
      (referenceMass (referenceLayers S H ss) (query s.active H (s.prepare ψ))) j) = _
  simp only [Fin.sum_univ_succ, Fin.cases_zero, Fin.cases_succ]

/-- The first-hit experiment is bounded by the sum of all marked-address
marginals measured on the ordinary, unmonitored circuit. -/
theorem first_hit_le_sum (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (S : Finset X) (read : X → Option R) (y : R) (hits : ∀ x ∈ S, read x = some y) :
    find (referenceLayers S H ss) ψ ≤
      4 * ∑ a : Physical ss, laneMass (prepared H ss ψ a.1) a.2.val read y := by
  apply (union_bound _ _).trans
  apply mul_le_mul_of_nonneg_left _ (by norm_num)
  rw [Fintype.sum_sigma]
  induction ss generalizing ψ with
  | nil =>
    have empty : (∑ j, referenceMass (referenceLayers S H []) ψ j) = 0 := by
      change (∑ j : Fin 0, referenceMass [] ψ j) = 0
      exact Fin.sum_univ_zero _
    simp [empty]
  | cons s ss ih =>
    rw [ref_cons,sum_cons s ss]
    apply add_le_add (layer_le (s.prepare ψ) s.active S read y hits)
    exact ih (query s.active H (s.prepare ψ))

/-- For Q positive calls this is success at least first-hit probability
divided by 4Q. Its multiplicative form covers empty schedules too. -/
theorem find_le_four_calls (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (unit : ‖ψ‖=1) (S : Finset X) (read : X → Option R) (y : R) (hits : ∀ x ∈ S, read x = some y) :
    find (referenceLayers S H ss) ψ ≤
      4*(calls ss:ℝ)*((recover H ss ψ unit read) (some y)).toReal := by
  rw [mul_assoc,recover_mass]
  exact first_hit_le_sum H ss ψ S read y hits

/-- A positive public cap can be shared across different ordinary
schedules. An execution with no active lanes returns no candidate. -/
theorem recovery_lower (H : X → Word w) (ss : List (Step X W lanes w)) (ψ : Space X W lanes w)
    (unit : ‖ψ‖=1) (S : Finset X) (read : X → Option R) (y : R) (hits : ∀ x ∈ S, read x = some y)
    (Q : ℕ) (pos : 0 < Q) (cap : calls ss ≤ Q) :
    find (referenceLayers S H ss) ψ / (4*(Q:ℝ)) ≤ ((recover H ss ψ unit read) (some y)).toReal := by
  apply (div_le_iff₀ (by positivity : (0:ℝ)<4*Q)).mpr
  rw [mul_comm _ (4*(Q:ℝ))]
  apply (find_le_four_calls H ss ψ unit S read y hits).trans
  exact mul_le_mul_of_nonneg_right
    (mul_le_mul_of_nonneg_left (Nat.cast_le.mpr cap) (by norm_num)) ENNReal.toReal_nonneg

end
end Frodo.Security.QuantumParallel.LaneRecovery
