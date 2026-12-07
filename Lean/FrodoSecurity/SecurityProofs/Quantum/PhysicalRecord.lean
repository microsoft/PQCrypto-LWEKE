import SecurityProofs.Quantum.PhysicalLeak

/-! One monitored extraction can introduce missing-symbol amplitudes only at
its first matching address. The squared charge sums over the selected cells
and is independent of the size of the address space. -/
namespace Frodo.Security.QuantumExtract.PhysicalLeak
open QuantumPuncture QuantumDecapInstrument
open private QuantumExtract.others QuantumExtract.database_split from SecurityProofs.Quantum.ExtractDatabase
open private QuantumExtract.selected_value from SecurityProofs.Quantum.ExtractSelected
open private QuantumExtract.project_inner from SecurityProofs.Quantum.ExtractCell
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

private def prior (S : X → Finset Y) (b : Block X Y) := extraction S (table b none)

private theorem prior_ne (S : X → Finset Y) (b : Block X Y) : prior S b ≠ some b.1 := by
  intro h
  exact Bool.noConfusion (QuantumExtract.selected_value S b none h)

private theorem insert_first (x : X) (s : Finset X) : first (insert x s) = some x ∨ first (insert x s) = first s := by
  by_cases h : s.Nonempty
  · simp only [first,dif_pos h,dif_pos (s.insert_nonempty x),Finset.min'_insert x s h]
    rcases le_total (s.min' h) x with le | le
    · exact Or.inr (congrArg some (min_eq_right le))
    · exact Or.inl (congrArg some (min_eq_left le))
  · simp [Finset.not_nonempty_iff_eq_empty.mp h,first]

private theorem choice (S : X → Finset Y) (b : Block X Y) (o : Option Y) :
    extraction S (table b o) = some b.1 ∨ extraction S (table b o) = prior S b := by
  simp only [prior,QuantumExtract.database_split,inFiber,Option.elim_none,Bool.false_eq_true,if_false]
  by_cases h : (o.elim false fun y => decide (y ∈ S b.1)) = true
  · erw [if_pos h]
    exact insert_first ..
  · erw [if_neg h]
    exact Or.inr rfl

private theorem atCell (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (b : Block X Y) (z : Z) (t : Option X) :
    Spectral.slice (recordBranch S v t) b.1 b.2 z =
      if t = prior (S z) b then Spectral.slice v b.1 b.2 z - chosenCell S v b z
      else if t = some b.1 then chosenCell S v b z else 0 := by
  ext o
  have h := choice (S z) b o
  have ne := prior_ne (S z) b
  by_cases a : t = prior (S z) b <;> by_cases c : t=some b.1 <;>
    rcases h with h | h <;> simp_all [Spectral.slice,recordBranch,chosenCell,chosen] <;> intro eq <;> first | exact (ne eq.symm).elim | exact (a eq.symm).elim | exact (c eq.symm).elim

private def hit (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) : ℂ :=
  decompress Y (chosenCell S v b z) none

private def correction (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) (t : Option X) : ℂ :=
  if t = prior (S z) b then -hit S v z b else if t = some b.1 then hit S v z b else 0

private theorem missing_record (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) (t : Option X) :
    missing (recorded S v) (z,t) b =
      (if t=prior (S z) b then missing v z b else 0) + correction S v z b t := by
  change decompress Y (Spectral.slice (recordBranch S v t) b.1 b.2 z) none = _
  rw [atCell]
  by_cases a : t = prior (S z) b <;> by_cases e : t = some b.1 <;>
    simp [a,e,missing,correction,hit,sub_eq_add_neg,(prior_ne (S z) b).symm]

private theorem correction_sq (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) :
    (∑ t, ‖correction S v z b t‖^2) = 2*‖hit S v z b‖^2 := by
  have term (t : Option X) : ‖correction S v z b t‖^2 =
      (if t=prior (S z) b then ‖hit S v z b‖^2 else 0) + (if t=some b.1 then ‖hit S v z b‖^2 else 0) := by
    have ne := prior_ne (S z) b
    by_cases a : t = prior (S z) b <;> by_cases e : t = some b.1 <;> simp_all [correction]
  simp only [term,Finset.sum_add_distrib]
  simp [two_mul]

private theorem hit_le (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) :
    ‖hit S v z b‖^2 ≤ ((S z b.1).card / (Fintype.card Y:ℝ))*‖chosenCell S v b z‖^2 := by
  let w := chosenCell S v b z
  have supp : project (S z b.1) w = w := chosen_supported S v b z
  have absent : w none = 0 := by rw [←supp]; rfl
  have ip : inner (𝕜:=ℂ) (axis Y) w = inner (𝕜:=ℂ) (project (S z b.1) (axis Y)) w :=
    (congrArg (fun t => inner (𝕜:=ℂ) (axis Y) t) supp.symm).trans (QuantumExtract.project_inner ..)
  have e : hit S v z b = -inner (𝕜:=ℂ) (axis Y) w := by
    change (decompress Y w) none = _
    simp [decompress_apply,absent,axis,empty,flat]
  rw [e,norm_neg,ip,←project_axis_sq (S z b.1),←mul_pow]
  exact pow_le_pow_left₀ (norm_nonneg _) (norm_inner_le_norm ..) 2

private abbrev Coords (Z X Y : Type) := (Z × Option X) × Block X Y

theorem record_leak (S : Z → X → Finset Y) (ε : ℝ) (cap : ∀ z x, (S z x).card/(Fintype.card Y:ℝ) ≤ ε)
    (v : Amplitudes X Y Z) :
    leak (recorded S v) ≤ leak v + Real.sqrt (2*ε)*Real.sqrt (bornWeight v) := by
  by_cases hx : Nonempty X
  swap
  · letI := not_nonempty_iff.mp hx
    simp [leak,Block]
    positivity
  by_cases hz : Nonempty Z
  swap
  · letI := not_nonempty_iff.mp hz
    simp [leak,bornWeight]
  have pos : 0 ≤ ε := (div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)).trans (cap hz.some hx.some)
  let old : State (Coords Z X Y) := (WithLp.equiv 2 _).symm fun ⟨⟨z,t⟩,b⟩ =>
    if t=prior (S z) b then missing v z b else 0
  let diff : State (Coords Z X Y) := (WithLp.equiv 2 _).symm fun ⟨⟨z,t⟩,b⟩ => correction S v z b t
  have repr : leak (recorded S v) = ‖old+diff‖ := by
    apply (sq_eq_sq₀ (Real.sqrt_nonneg _) (norm_nonneg _)).mp
    change leak (recorded S v)^2 = ‖old+diff‖^2
    rw [leak_sq,PiLp.norm_sq_eq_of_L2]
    simp only [Fintype.sum_prod_type]
    apply Finset.sum_congr rfl; intro z _
    apply Finset.sum_congr rfl; intro t _
    exact Finset.sum_congr rfl fun b _ => congrArg (fun c : ℂ => ‖c‖^2) (missing_record S v z b t)
  have old_norm : ‖old‖ = leak v := by
    apply (sq_eq_sq₀ (norm_nonneg _) (Real.sqrt_nonneg _)).mp
    change ‖old‖^2 = leak v^2
    rw [PiLp.norm_sq_eq_of_L2,leak_sq,Fintype.sum_prod_type,Fintype.sum_prod_type]
    apply Finset.sum_congr rfl; intro z _
    rw [Finset.sum_comm]
    simp [old,apply_ite]
  have diff_sq : ‖diff‖^2 ≤ 2*ε*bornWeight v := by
    rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type,Fintype.sum_prod_type]
    calc
      _ = 2*(∑ z, ∑ b, ‖hit S v z b‖^2) := by
        rw [Finset.mul_sum]
        apply Finset.sum_congr rfl; intro z _
        rw [Finset.sum_comm,Finset.mul_sum]
        exact Finset.sum_congr rfl fun b _ => correction_sq S v z b
      _ ≤ 2*(ε*selectedWeight S v) := by
        apply mul_le_mul_of_nonneg_left _ (by norm_num)
        rw [←selected_weight,Finset.mul_sum]
        apply Finset.sum_le_sum; intro z _
        rw [Finset.mul_sum]
        exact Finset.sum_le_sum fun b _ => (hit_le S v z b).trans (mul_le_mul_of_nonneg_right (cap z b.1) (sq_nonneg _))
      _ ≤ _ := by
        rw [←mul_assoc]
        exact mul_le_mul_of_nonneg_left (selected_le_born S v) (by positivity)
  rw [repr]
  apply (norm_add_le old diff).trans
  rw [old_norm]
  apply add_le_add_right
  rw [←Real.sqrt_mul' _ (by unfold bornWeight; positivity)]
  exact Real.le_sqrt_of_sq_le diff_sq

end
end Frodo.Security.QuantumExtract.PhysicalLeak
