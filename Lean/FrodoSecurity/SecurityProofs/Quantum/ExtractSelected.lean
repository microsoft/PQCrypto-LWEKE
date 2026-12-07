import SecurityProofs.Quantum.ExtractExpansion
import SecurityProofs.Quantum.ExtractTransform

/-! False positives after measuring the extractor's actual first match.
Each verification checks the address returned on its own measured branch.
The branch weights are fibers of one deterministic map of the full database.
Consequently their sum charges the input Born weight only once. -/
namespace Frodo.Security.QuantumExtract
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000

open private project_sub project_smul project_inner from SecurityProofs.Quantum.ExtractCell

/-- Complement of the verification fiber, including the empty symbol. -/
private def complement (S : Finset Y) (v : Cell Y) := v - project S v

private theorem complement_contract (S : Finset Y) (v : Cell Y) : ‖complement S v‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  apply Finset.sum_le_sum
  intro o _
  cases o with
  | none => simp [complement,project]
  | some y => by_cases h : y ∈ S <;> simp [complement,project,h,sq_nonneg]

/-- Rejection in the decompressed oracle basis, followed by recompression. -/
def rejectCell (S : Finset Y) (v : Cell Y) : Cell Y :=
  decompress Y (complement S (decompress Y v))

theorem reject_contract (S : Finset Y) (v : Cell Y) : ‖rejectCell S v‖ ≤ ‖v‖ := by
  simpa only [rejectCell,LinearIsometryEquiv.norm_map] using complement_contract S (decompress Y v)

theorem reject_of_selected (S : Finset Y) (v : Cell Y) (supported : project S v = v) :
    ‖rejectCell S v‖^2 ≤ 2*(S.card/(Fintype.card Y:ℝ))*‖v‖^2 := by
  have ip : inner (𝕜:=ℂ) (axis Y) v = inner (𝕜:=ℂ) (project S (axis Y)) v :=
    (congrArg (fun w => inner (𝕜:=ℂ) (axis Y) w) supported.symm).trans (project_inner S _ _)
  have form : complement S (decompress Y v) = -(inner (𝕜:=ℂ) (axis Y) v • complement S (axis Y)) := by
    rw [complement,decompress_apply,project_sub,project_smul,supported,complement,smul_sub]
    abel
  rw [rejectCell,LinearIsometryEquiv.norm_map,form,norm_neg,norm_smul,ip]
  have h := mul_le_mul (norm_inner_le_norm (𝕜:=ℂ) (project S (axis Y)) v)
    (complement_contract S (axis Y)) (norm_nonneg _) (mul_nonneg (norm_nonneg _) (norm_nonneg _))
  apply (pow_le_pow_left₀ (mul_nonneg (norm_nonneg _) (norm_nonneg _)) h 2).trans
  rw [mul_pow,mul_pow,project_axis_sq,axis_sq]
  apply le_of_eq
  ring

private theorem first_mem (s : Finset X) (x : X) (h : first s = some x) : x ∈ s := by
  unfold first at h
  split at h
  · rename_i ne
    exact Option.some.inj h ▸ s.min'_mem ne
  · contradiction

private theorem selected_value (S : X → Finset Y) (b : Block X Y) (o : Option Y)
    (sel : extraction S (table b o) = some b.1) : inFiber (S b.1) o := by
  have mem := first_mem _ _ sel
  simpa [table] using (Finset.mem_filter.mp mem).2

/-- Full compressed-table amplitudes conditioned on one particular
extractor output. The visible register may choose the target. -/
def chosen (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (x : X) : Amplitudes X Y Z :=
  fun db z => if extraction (S z) db = some x then v db z else 0

/-- Disintegrate each recorded address by the values in its other cells.
Keeping those cells and the visible basis fixed leaves a single pure cell. -/
def chosenCell (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (b : Block X Y) (z : Z) : Cell Y :=
  (WithLp.equiv 2 _).symm (fun o => chosen S v b.1 (table b o) z)

theorem chosen_supported (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (b : Block X Y) (z : Z) :
    project (S z b.1) (chosenCell S v b z) = chosenCell S v b z := by
  ext o
  by_cases h : extraction (S z) (table b o) = some b.1
  · have mem := selected_value (S z) b o h
    cases o with
    | none => simp [inFiber] at mem
    | some y =>
      have yes : y ∈ S z b.1 := by simpa [inFiber] using mem
      simp [chosenCell,chosen,project,yes]
  · cases o <;> simp [chosenCell,chosen,project,h]

def bornWeight (v : Amplitudes X Y Z) : ℝ := ∑ z, ∑ db, ‖v db z‖^2

/-- Probability of a successful extraction on the original compressed state. -/
def selectedWeight (S : Z → X → Finset Y) (v : Amplitudes X Y Z) : ℝ :=
  ∑ z, ∑ db, if (extraction (S z) db).isSome then ‖v db z‖^2 else 0

theorem selected_weight (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    ∑ z, ∑ b : Block X Y, ‖chosenCell S v b z‖^2 = selectedWeight S v := by
  apply Finset.sum_congr rfl; intro z _
  let mass (u : X × (X → Option Y)) := ‖chosen S v u.1 u.2 z‖^2
  have perm := Fintype.sum_equiv (tableEquiv (X:=X) (Y:=Y)) (fun bo => mass (bo.1.1,table bo.1 bo.2))
    mass (fun _ => rfl)
  rw [Fintype.sum_prod_type,Fintype.sum_prod_type] at perm
  calc
    _ = ∑ b : Block X Y, ∑ o : Option Y, mass (b.1,table b o) := by
      apply Finset.sum_congr rfl; intro b _
      exact PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ) (chosenCell S v b z)
    _ = ∑ x : X, ∑ db : X → Option Y, mass (x,db) := perm
    _ = _ := by
      rw [Finset.sum_comm]
      apply Finset.sum_congr rfl; intro db _
      cases e : extraction (S z) db with
      | none => simp [mass,chosen,e]
      | some x => simp [mass,chosen,e,apply_ite]

theorem selected_le_born (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    selectedWeight S v ≤ bornWeight v := by
  apply Finset.sum_le_sum; intro z _
  apply Finset.sum_le_sum; intro db _
  split <;> first | rfl | positivity

/-- Joint mass of returning any address and rejecting verification at exactly
that returned address. The output address has been measured. -/
def falsePositive (S : Z → X → Finset Y) (v : Amplitudes X Y Z) : ℝ :=
  ∑ z, ∑ b : Block X Y, ‖rejectCell (S z b.1) (chosenCell S v b z)‖^2

theorem selected_false_positive (S : Z → X → Finset Y) (ε : ℝ)
    (cap : ∀ z x, (S z x).card/(Fintype.card Y:ℝ) ≤ ε) (v : Amplitudes X Y Z) :
    falsePositive S v ≤ 2*ε*selectedWeight S v := by
  rw [←selected_weight,Finset.mul_sum]
  apply Finset.sum_le_sum; intro z _
  rw [Finset.mul_sum]
  apply Finset.sum_le_sum; intro b _
  exact (reject_of_selected (S z b.1) _ (chosen_supported S v b z)).trans
    (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (cap z b.1) (by norm_num : (0:ℝ) ≤ 2)) (sq_nonneg _))

theorem false_positive_le_born (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    falsePositive S v ≤ bornWeight v := by
  apply le_trans _ (selected_le_born S v)
  rw [←selected_weight]
  apply Finset.sum_le_sum; intro z _
  apply Finset.sum_le_sum; intro b _
  exact pow_le_pow_left₀ (norm_nonneg _) (reject_contract _ _) 2

open Figure5Profile Figure5Expansion Figure5ExpansionAtom Figure5MixtureSecurity
open Frodo.KEM (Profile)

/-- One shared ideal expansion table; on each good table every seed fiber
is bounded simultaneously for all public keys and observable targets. -/
theorem frodo_selected_false_positive (p : Profile) (base : Ietf.Primitives)
    (pk : Table p → Z → Pub p) (d : Table p → Z → Field p) (s : Table p → Z → Salt p)
    (c : Table p → Z → Body p) (input : X → List Bool) (v : Table p → Amplitudes X (G2Answer p) Z)
    (norm : ∀ T, bornWeight (v T) ≤ 1) :
    mean (tableLaw p) (fun T => falsePositive
      (fun z => frozenFiber p base T (pk T z) (d T z) (s T z) (c T z) input) (v T)) ≤
      2*seedMass p + exceptionalBound p := by
  apply average_good p base _ _ (by unfold seedMass; positivity)
  · intro T good
    let S := fun z => frozenFiber p base T (pk T z) (d T z) (s T z) (c T z) input
    have bound := selected_false_positive S (seedMass p) (fun z x => good_fiber p base T good _ _ _ _ _ x) (v T)
    exact bound.trans (mul_le_of_le_one_right (by unfold seedMass; positivity) ((selected_le_born S (v T)).trans (norm T)))
  · intro T
    exact (false_positive_le_born _ (v T)).trans (norm T)

end
end Frodo.Security.QuantumExtract
