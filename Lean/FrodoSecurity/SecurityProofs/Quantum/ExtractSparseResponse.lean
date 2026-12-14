import SecurityProofs.Quantum.ExtractJointRecord

/-! A response that acts trivially off a small subset of the answer space
can cross any private record, regardless of the number of recorded targets.
This covers the secret-address response used for real decapsulation. -/
namespace Frodo.Security.QuantumExtract
open scoped Classical
open private project_sub project_smul project_inner from SecurityProofs.Quantum.ExtractCell
open private D_sub D_add raw_sub from SecurityProofs.Quantum.ExtractQuery
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z A E W L : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype A] [Fintype E] [Fintype W] [Fintype L]

private theorem reflection_bound (S : Finset Y) (v : Cell Y) :
    ‖decompress Y (project S v) - project S v‖ ≤
      Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ)) * ‖v‖ ∧
    ‖project S (decompress Y v - v)‖ ≤
      Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ)) * ‖v‖ := by
  have eq (w : Cell Y) : decompress Y w - w = -(inner (𝕜:=ℂ) (axis Y) w • axis Y) := by
    rw [decompress_apply]; abel
  rw [eq,project_inner,norm_neg,norm_smul,←project_axis_sq S,Real.sqrt_sq (norm_nonneg _),
    ←axis_sq (Y:=Y),Real.sqrt_sq (norm_nonneg _)]
  constructor
  · apply (mul_le_mul_of_nonneg_right (norm_inner_le_norm ..) (norm_nonneg _)).trans_eq
    ring
  · rw [eq,←neg_smul,project_smul,norm_smul,norm_neg]
    apply (mul_le_mul_of_nonneg_right (norm_inner_le_norm ..) (norm_nonneg _)).trans_eq
    ring

private theorem reflection_joint (S : Finset Y) (v : Joint Y Z) :
    ‖D (P S v) - P S v‖ ≤ Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ)) * ‖v‖ ∧
    ‖P S (D v - v)‖ ≤ Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ)) * ‖v‖ := by
  constructor
  all_goals
    apply (sq_le_sq₀ (norm_nonneg _) (by positivity)).mp
    rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),
      PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),Finset.mul_sum]
    apply Finset.sum_le_sum
    intro z _
    rw [←mul_pow]
    apply pow_le_pow_left₀ (norm_nonneg _)
  · exact (reflection_bound S (v z)).1
  · exact (reflection_bound S (v z)).2

private theorem D_twice (w : Joint Y Z) : D (D w) = w := by
  ext z : 1
  exact Submodule.reflection_reflection _ _

/-- On the two eigenspaces of decompression the commutator has orthogonal
images. Each part pays the sparse norm once. -/
private theorem sparse_compressed (S : Finset Y) (f : Option Y → Equiv.Perm Z)
    (miss : ∀ o, inFiber S o = false → f o = Equiv.refl Z) (v : Joint Y Z) :
    ‖compressed f v - raw f v‖ ≤
      2 * (Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ))) * ‖v‖ := by
  let c := Real.sqrt 2 * Real.sqrt (S.card / (Fintype.card Y:ℝ))
  have hc : 0 ≤ c := by dsimp [c]; positivity
  let C := fun w : Joint Y Z => D (raw f w) - raw f (D w)
  have fixed (w : Joint Y Z) (z : Z) (o : Option Y) (h : inFiber S o = false) :
      raw f w z o = w z o :=
    congrArg (fun z' => w z' o) (congrArg (fun a : Equiv.Perm Z => a.symm z) (miss o h))
  have support (w : Joint Y Z) : P S (raw f w - w) = raw f w - w := by
    ext z o
    cases o with
    | none => simp [P,lift,project,fixed w z none (by simp [inFiber])]
    | some y =>
      by_cases hit : y ∈ S
      · simp [P,lift,project,raw,hit]
      · simp [P,lift,project,hit,fixed w z (some y) (by simp [inFiber,hit])]
  have perm (w : Joint Y Z) : raw f (P S w) = P S (raw f w) := by
    ext z o
    cases o <;> simp [P,lift,project,raw]
  have raw_bound (w : Joint Y Z) : ‖raw f w - w‖ ≤ 2 * ‖w‖ := by
    apply (norm_sub_le ..).trans_eq
    rw [norm_raw,two_mul]
  have pos (w : Joint Y Z) (hw : D w = w) : ‖C w‖ ≤ 2 * c * ‖w‖ := by
    have h := (reflection_joint S (raw f w - w)).1
    rw [support,D_sub,hw,sub_sub_sub_cancel_right] at h
    dsimp only [C]
    rw [hw]
    exact h.trans ((mul_le_mul_of_nonneg_left (raw_bound w) hc).trans_eq (by ring))
  have neg (w : Joint Y Z) (hw : D w = -w) : ‖C w‖ ≤ 2 * c * ‖w‖ := by
    have hp := (reflection_joint S w).2
    have proj : P S (D w - w) = -(P S w + P S w) := by
      rw [hw]
      ext z o
      cases o with
      | none => simp [P,lift,project]
      | some y =>
        by_cases h : y ∈ S <;> simp [P,lift,project,h]
        abel
    rw [proj,norm_neg,←two_smul ℝ,norm_smul,Real.norm_of_nonneg (by norm_num : (0:ℝ) ≤ 2)] at hp
    have small : ‖raw f w - w‖ ≤ c * ‖w‖ := by
      have h := raw_bound (P S w)
      rw [perm,show P S (raw f w) - P S w = P S (raw f w - w) by
        ext z : 1; exact (project_sub S (raw f w z) (w z)).symm,support] at h
      exact h.trans hp
    have eq : C w = D (raw f w - w) + (raw f w - w) := by
      dsimp only [C]
      have h : raw f (-w) = -raw f w := rfl
      rw [D_sub,hw,h]; abel
    rw [eq]
    apply (norm_add_le ..).trans
    rw [norm_D,←two_mul,mul_assoc]
    exact mul_le_mul_of_nonneg_left small (by norm_num)
  have plus : C v + C (D v) = C (v+D v) := by
    have add (u w : Joint Y Z) : raw f (u+w) = raw f u + raw f w := rfl
    simp only [C,add,D_add]
    abel
  have minus : C v - C (D v) = C (v-D v) := by
    simp only [C,raw_sub,D_sub]
    abel
  have same : ‖C (D v)‖ = ‖C v‖ := by
    rw [←norm_D (C v)]
    dsimp only [C]
    rw [D_sub,D_twice,D_twice,norm_sub_rev]
  have par (u w : Joint Y Z) : ‖u+w‖^2 + ‖u-w‖^2 = 2 * (‖u‖^2 + ‖w‖^2) := by
    simpa only [sq] using parallelogram_law_with_norm ℂ u w
  have h := add_le_add
    (pow_le_pow_left₀ (norm_nonneg _) (pos (v+D v) (by rw [D_add,D_twice,add_comm])) 2)
    (pow_le_pow_left₀ (norm_nonneg _) (neg (v-D v) (by rw [D_sub,D_twice,neg_sub])) 2)
  rw [←plus,←minus,par,same,mul_pow (2*c),mul_pow (2*c),←mul_add,par,norm_D] at h
  have goal : ‖C (D v)‖ ≤ 2 * c * ‖v‖ := by
    rw [same]
    apply (sq_le_sq₀ (norm_nonneg _) (by positivity)).mp
    rw [mul_pow]
    linarith
  dsimp only [C] at goal
  rw [D_twice] at goal
  exact goal

open private selectLabel from SecurityProofs.Quantum.ExtractJointRecord

private def direct (answer : Y → Equiv.Perm A) (v : World X Y A E W) : World X Y A E W :=
  (WithLp.equiv 2 _).symm fun b =>
    raw (fun o => writeAnswer (o.elim (Equiv.refl A) answer)) (v b)

private theorem sparse_direct (S : Finset Y) (ε : ℝ)
    (cap : S.card / (Fintype.card Y:ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (miss : ∀ y, y ∉ S → answer y = Equiv.refl A)
    (v : World X Y A E W) :
    ‖readRO answer v - direct answer v‖ ≤ 2 * (Real.sqrt 2 * Real.sqrt ε) * ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (by positivity)).mp
  rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W)),
    PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W)),Finset.mul_sum]
  apply Finset.sum_le_sum
  intro b _
  rw [←mul_pow]
  apply pow_le_pow_left₀ (norm_nonneg _)
  let f := fun o : Option Y => writeAnswer (E:=E) (W:=W) (o.elim (Equiv.refl A) answer)
  have fixed (o : Option Y) (h : inFiber S o = false) : f o = Equiv.refl _ := by
    cases o with
    | none => rfl
    | some y =>
      simp only [f,Option.elim_some,miss y (by simpa [inFiber] using h)]
      rfl
  apply (sparse_compressed S f fixed (v b)).trans
  gcongr

private theorem projection_total (label : (X → Option Y) → L) (v : World X Y A E W) :
    ∑ l, ‖recordProjection label l v‖^2 = ‖v‖^2 := by
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W)),
    PiLp.norm_sq_eq_of_L2 (fun _ : Registers A E W => Cell Y),
    PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro b _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro z _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro o _
  simp [recordProjection,selectLabel,apply_ite]

/-- A query with arbitrary answer-dependent actions on a sparse support
crosses any joint private record at a cost independent of the record count. -/
theorem sparse_query_record (label : (X → Option Y) → L) (S : Finset Y) (ε : ℝ)
    (cap : S.card / (Fintype.card Y:ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (miss : ∀ y, y ∉ S → answer y = Equiv.refl A)
    (v : World X Y A E W) :
    Real.sqrt (∑ l, ‖readRO answer (recordProjection label l v) -
      recordProjection label l (readRO answer v)‖ ^ 2) ≤ 4 * Real.sqrt 2 * Real.sqrt ε * ‖v‖ := by
  let c := 2 * (Real.sqrt 2 * Real.sqrt ε)
  let u := direct answer v - readRO answer v
  have hu : ‖u‖ ≤ c * ‖v‖ := by
    rw [show u = direct answer v - readRO answer v from rfl,norm_sub_rev]
    exact sparse_direct S ε cap answer miss v
  have local_estimate (l : L) :
      ‖readRO answer (recordProjection label l v) - recordProjection label l (readRO answer v)‖^2 ≤
        2 * ((c * ‖recordProjection label l v‖)^2 + ‖recordProjection label l u‖^2) := by
    have comm : direct answer (recordProjection label l v) - recordProjection label l (readRO answer v) =
        recordProjection label l u := by
      ext b z o
      by_cases h : label (table b o) = l <;> simp [direct,recordProjection,selectLabel,u,raw,h]
    have h := norm_sub_le_norm_sub_add_norm_sub
      (readRO answer (recordProjection label l v)) (direct answer (recordProjection label l v))
      (recordProjection label l (readRO answer v))
    rw [comm] at h
    have step := h.trans (add_le_add (sparse_direct S ε cap answer miss (recordProjection label l v))
      (le_refl ‖recordProjection label l u‖))
    apply (pow_le_pow_left₀ (norm_nonneg _) step 2).trans
    change (c * ‖recordProjection label l v‖ + ‖recordProjection label l u‖)^2 ≤ _
    linarith [sq_nonneg (c * ‖recordProjection label l v‖ - ‖recordProjection label l u‖)]
  apply Real.sqrt_le_iff.mpr
  refine ⟨by positivity,?_⟩
  apply (Finset.sum_le_sum fun l _ => local_estimate l).trans
  simp only [←Finset.mul_sum,Finset.sum_add_distrib,mul_pow c,projection_total]
  have sq := pow_le_pow_left₀ (norm_nonneg _) hu 2
  rw [mul_pow] at sq
  conv_rhs => rw [show 4 * Real.sqrt 2 * Real.sqrt ε = 2 * c by dsimp [c];ring,mul_pow,mul_pow]
  linarith

end
end Frodo.Security.QuantumExtract
