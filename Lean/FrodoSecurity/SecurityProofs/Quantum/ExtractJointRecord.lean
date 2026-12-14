import SecurityProofs.Quantum.ExtractSharpQuery

/-! Commute a single addressed query across a joint classical record of
extractions on the same compressed database. For a fixed address and the
untouched cells, changing the addressed cell from empty to a value moves
amplitude between at most two record labels. Summing squared errors over
the labels thus charges the union of the target fibers twice. -/
namespace Frodo.Security.QuantumExtract
open private D_sub raw_sub norm_piLp_le_mul from SecurityProofs.Quantum.ExtractQuery
open private database_split from SecurityProofs.Quantum.ExtractDatabase
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z A E W L I : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype A] [Fintype E] [Fintype W] [Fintype L] [Fintype I]

private theorem sharp_joint (S : Finset Y) (v : Joint Y Z) :
    ‖D (P S v) - P S (D v)‖ ≤ (Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ :=
  norm_piLp_le_mul _ _ (by positivity) (fun z => sharp_cell_commutator S (v z))

/-- Values that change a classical record relative to the empty cell. -/
def changedValues (label : Option Y → L) : Finset Y :=
  Finset.univ.filter fun y => label (some y) ≠ label none

theorem mem_changedValues (label : Option Y → L) (y : Y) :
    y ∈ changedValues label ↔ label (some y) ≠ label none := by
  simp [changedValues]

private def changesAt (label : Option Y → L) (l : L) : Finset Y :=
  Finset.univ.filter fun y => ¬(label (some y) = l ↔ label none = l)

private theorem two_labels (label : Option Y → L) :
    ∑ l, (changesAt label l).card ≤ 2 * (changedValues label).card := by
  unfold changesAt changedValues
  simp_rw [Finset.card_filter]
  rw [Finset.sum_comm, Finset.mul_sum]
  apply Finset.sum_le_sum
  intro y _
  by_cases e : label (some y) = label none
  · simp [e]
  · apply le_trans (b := ∑ l, ((if label (some y) = l then 1 else 0) +
        (if label none = l then 1 else 0)))
    · apply Finset.sum_le_sum
      intro l _
      by_cases a : label (some y) = l <;> by_cases b : label none = l <;> simp [a,b]
    · simp [Finset.sum_add_distrib,e]

private def selectLabel (label : Option Y → L) (l : L) (v : Joint Y Z) : Joint Y Z :=
  (WithLp.equiv 2 _).symm fun z =>
    (WithLp.equiv 2 _).symm fun o => if label o = l then v z o else 0

/-- The default label uses the complement of a small projector. Its
commutator has exactly the same norm as that of the small projector. -/
private theorem select_decompress (label : Option Y → L) (l : L) (v : Joint Y Z) :
    ‖D (selectLabel label l v) - selectLabel label l (D v)‖ ≤
      Real.sqrt 2 * Real.sqrt ((changesAt label l).card / (Fintype.card Y:ℝ)) * ‖v‖ := by
  by_cases e : label none = l
  · have eq (w : Joint Y Z) : selectLabel label l w = w - P (changesAt label l) w := by
      ext z o
      cases o with
      | none => simp [selectLabel,P,lift,project,e]
      | some y =>
        by_cases h : label (some y) = l <;> simp [selectLabel,P,lift,project,changesAt,e,h]
    rw [eq,eq,D_sub,sub_sub_sub_cancel_left,norm_sub_rev]
    exact sharp_joint _ _
  · have eq (w : Joint Y Z) : selectLabel label l w = P (changesAt label l) w := by
      ext z o
      cases o with
      | none => simp [selectLabel,P,lift,project,e]
      | some y =>
        by_cases h : label (some y) = l <;> simp [selectLabel,P,lift,project,changesAt,e,h]
    rw [eq,eq]
    exact sharp_joint _ _

private theorem select_query_sq (label : Option Y → L) (l : L)
    (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z) :
    ‖compressed answer (selectLabel label l v) - selectLabel label l (compressed answer v)‖ ^ 2 ≤
      8 * ((changesAt label l).card / (Fintype.card Y:ℝ)) * ‖v‖ ^ 2 := by
  have commute (w : Joint Y Z) :
      raw answer (selectLabel label l w) = selectLabel label l (raw answer w) := by
    ext z o
    simp [raw, selectLabel]
  let middle := D (raw answer (selectLabel label l (D v)))
  have estimate := norm_sub_le_norm_sub_add_norm_sub
    (compressed answer (selectLabel label l v)) middle (selectLabel label l (compressed answer v))
  dsimp only [middle, compressed] at estimate
  rw [← D_sub, ← raw_sub, norm_D, norm_raw, commute] at estimate
  have left := select_decompress label l v
  have right := select_decompress label l (raw answer (D v))
  rw [norm_raw,norm_D] at right
  have bound := estimate.trans (add_le_add left right)
  apply (pow_le_pow_left₀ (norm_nonneg _) bound 2).trans_eq
  rw [← two_mul, mul_pow, mul_pow, mul_pow, Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2),
    Real.sq_sqrt (by positivity)]
  ring

/-- One compressed query versus the joint projective measurement of an
arbitrary finite label at one addressed cell, with untouched cells fixed. -/
private theorem label_query_sq (label : Option Y → L) (answer : Option Y → Equiv.Perm Z)
    (v : Joint Y Z) :
    ∑ l, ‖compressed answer (selectLabel label l v) - selectLabel label l (compressed answer v)‖ ^ 2 ≤
      16 * ((changedValues label).card / (Fintype.card Y:ℝ)) * ‖v‖ ^ 2 := by
  apply (Finset.sum_le_sum (s:=Finset.univ) (fun l _ => select_query_sq label l answer v)).trans
  rw [← Finset.sum_mul, ← Finset.mul_sum, ← Finset.sum_div]
  have labels : ∑ l, ((changesAt label l).card:ℝ) ≤ 2 * ((changedValues label).card:ℝ) := by
    exact_mod_cast two_labels label
  apply mul_le_mul_of_nonneg_right _ (sq_nonneg _)
  apply (mul_le_mul_of_nonneg_left
    (div_le_div_of_nonneg_right labels (Nat.cast_nonneg (Fintype.card Y))) (by norm_num : (0:ℝ) ≤ 8)).trans_eq
  ring

/-- Unnormalized branch obtained by measuring a function of the compressed
database. The label is private, so a subsequent ordinary query acts
identically in every branch. -/
def recordProjection (label : (X → Option Y) → L) (l : L)
    (v : World X Y A E W) : World X Y A E W :=
  (WithLp.equiv 2 _).symm fun b => selectLabel (fun o => label (table b o)) l (v b)

/-- Per-block density suffices, independent of the number of possible labels. -/
theorem query_record (label : (X → Option Y) → L) (ρ : ℝ)
    (cap : ∀ b : Block X Y, (changedValues (fun o => label (table b o))).card /
      (Fintype.card Y:ℝ) ≤ ρ)
    (answer : Y → Equiv.Perm A) (v : World X Y A E W) :
    Real.sqrt (∑ l, ‖readRO answer (recordProjection label l v) -
      recordProjection label l (readRO answer v)‖ ^ 2) ≤ 4 * Real.sqrt ρ * ‖v‖ := by
  apply Real.sqrt_le_iff.mpr
  refine ⟨by positivity, ?_⟩
  rw [mul_pow]
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W))]
  rw [Finset.sum_comm, Finset.mul_sum]
  apply Finset.sum_le_sum
  intro b _
  let ans := fun o : Option Y => writeAnswer (E:=E) (W:=W) (o.elim (Equiv.refl A) answer)
  apply (label_query_sq (fun o => label (table b o)) ans (v b)).trans
  apply mul_le_mul_of_nonneg_right _ (sq_nonneg _)
  have pos : 0 ≤ ρ := le_trans (by positivity) (cap b)
  rw [mul_pow, Real.sq_sqrt pos]
  norm_num
  exact cap b

/-- The compressed database determines a vector of extraction outcomes. -/
def jointRecord (S : I → X → Finset Y) (db : X → Option Y) (i : I) : Option X :=
  extraction (S i) db

theorem joint_density (S : I → X → Finset Y) (ε : ℝ)
    (cap : ∀ i x, (S i x).card / (Fintype.card Y:ℝ) ≤ ε) (b : Block X Y) :
    (changedValues (fun o => jointRecord S (table b o))).card / (Fintype.card Y:ℝ) ≤
      Fintype.card I * ε := by
  have sub : changedValues (fun o => jointRecord S (table b o)) ⊆
      Finset.univ.biUnion (fun i => S i b.1) := by
    intro y hy
    by_contra miss
    apply (mem_changedValues _ _).mp hy
    funext i
    have outside : y ∉ S i b.1 := fun hit => miss
      (Finset.mem_biUnion.mpr ⟨i, Finset.mem_univ _, hit⟩)
    change extraction (S i) (table b (some y)) = extraction (S i) (table b none)
    rw [database_split,database_split]
    simp [inFiber,outside]
  have count := (Finset.card_le_card sub).trans Finset.card_biUnion_le
  have size : ((changedValues (fun o => jointRecord S (table b o))).card:ℝ) ≤
      ∑ i, ((S i b.1).card:ℝ) := by exact_mod_cast count
  apply (div_le_div_of_nonneg_right size (Nat.cast_nonneg (Fintype.card Y))).trans
  rw [Finset.sum_div]
  simpa using Finset.sum_le_sum (s:=Finset.univ) (fun i _ => cap i b.1)

/-- A single ordinary RO call crosses all private extraction records at cost
at most 4√(d ε), for d targets of fiber density at most ε. Repeated targets
and overlapping fibers are allowed. -/
theorem joint_query_extraction (S : I → X → Finset Y) (ε : ℝ)
    (cap : ∀ i x, (S i x).card / (Fintype.card Y:ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (v : World X Y A E W) :
    Real.sqrt (∑ h : I → Option X,
      ‖readRO answer (recordProjection (jointRecord S) h v) -
        recordProjection (jointRecord S) h (readRO answer v)‖ ^ 2) ≤
      4 * Real.sqrt (Fintype.card I * ε) * ‖v‖ :=
  query_record _ _ (joint_density S ε cap) answer v

end
end Frodo.Security.QuantumExtract
