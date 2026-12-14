import SecurityProofs.Quantum.RewindCombine

/-! Compare the two experiments by induction on the online interaction.
Each request reveals one fresh slot and leaves the other slots uniform on
compatible completions. Centered acceptance handles arbitrary branch mass. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
variable {J PK A R Z : Type} [Fintype J] [Fintype PK] [Fintype A]
  [Fintype R] [Nonempty R] [Fintype Z] {cap q : ℕ} {D : Finset J}

private theorem exposed_card (pk : J → PK) (t : J → A) (j : J) (new : j ∉ D) :
    (Fresh.revealed pk D t).card < Fintype.card J := by
  apply lt_of_le_of_lt Finset.card_image_le
  rw [← Finset.card_univ]
  exact card_lt_card ⟨subset_univ _,fun h => new (h (mem_univ _))⟩

private theorem exposed_mem (pk : J → PK) (D : Finset J) (t : J → A) (x : PK × A) :
    x ∈ Fresh.revealed pk D t ↔ ∃ i ∈ D, (pk i,t i) = x := by
  rw [Fresh.revealed,mem_image]

attribute [local instance 2000] Classical.typeDecidableEq

private theorem exposed_next (pk : J → PK) (t : J → A) (j : J) (new : j ∉ D) (a : A) :
    Fresh.revealed pk (insert j D) (Function.update t j a) =
      insert (pk j,a) (Fresh.revealed pk D t) := by
  ext x
  rw [exposed_mem,exists_mem_insert,Function.update_self,mem_insert,exposed_mem]
  have same (i) (hi : i ∈ D) : Function.update t j a i = t i :=
    Function.update_of_ne (show i ≠ j from fun h => new (h ▸ hi)) _ _
  constructor
  · rintro (eq|⟨i,hi,eq⟩)
    · exact Or.inl eq.symm
    · exact Or.inr ⟨i,hi,by rwa [same i hi] at eq⟩
  · rintro (eq|⟨i,hi,eq⟩)
    · exact Or.inl eq.symm
    · exact Or.inr ⟨i,hi,by rw [same i hi]; exact eq⟩

private theorem weaken {F : Finset (PK × A)} {v : State (Space Z PK A R)}
    (s : Sparse.supported F q v) (le : q ≤ cap) : Sparse.supported F cap v :=
  fun db i h => s db i (le.trans_lt h)

private theorem projected {F : Finset (PK × A)} {v : State (Space Z PK A R)}
    (s : Sparse.supported F q v) (p : Z → Option J) (j : Option J) :
    Sparse.supported F q (project p j v) := by
  intro db i big
  simp [project,s db i big]

private def fee (d a : ℝ) (S : Finset J) : ℝ :=
  d^2/2 + ((Fintype.card J : ℝ) - S.card) * a

private theorem fee_step (d a : ℝ) (j : J) (new : j ∉ D) :
    fee d a (insert j D) + a = fee d a D := by
  simp only [fee,card_insert_of_notMem new,Nat.cast_add,Nat.cast_one]
  ring

private theorem fee_low (d a : ℝ) (ha : 0 ≤ a) (S : Finset J) :
    d^2/2 ≤ fee d a S := by
  exact le_add_of_nonneg_right (mul_nonneg (sub_nonneg.mpr
    (by exact_mod_cast card_le_univ S)) ha)

private def conditional (pk : J → PK) (D : Finset J) (t : J → A) (z : R) (swap : Bool)
    (T : Tree J PK A R Z) (v : State (Space Z PK A R)) : ℝ :=
  (∑ u ∈ Fresh.completions pk D t, T.play pk z swap u v) / (Fresh.completions pk D t).card

private theorem split_conditional (pk : J → PK) (D : Finset J) (t : J → A) (z : R) (swap : Bool)
    (p : Z → Option J) (next : Option J → Tree J PK A R Z) (v : State (Space Z PK A R)) :
    conditional pk D t z swap (.split p next) v =
      ∑ j, conditional pk D t z swap (next j) (project p j v) := by
  simp only [conditional,Tree.play]
  rw [sum_comm,sum_div]

private theorem ask_conditional (pk : J → PK) (D : Finset J) (t : J → A) (z : R) (swap : Bool)
    (j : J) (next : A → R → Tree J PK A R Z) (v : State (Space Z PK A R))
    (new : j ∉ D) (possible : (Fresh.completions pk D t).Nonempty) :
    conditional pk D t z swap (.ask j next) v =
    (∑ a ∈ Fresh.choices pk D t j, ∑ r, conditional pk (insert j D) (Function.update t j a)
      z swap (next a r) (if swap then sampleFrame (pk j,a) r v else honest (pk j,a) z r v)) /
        (Fresh.choices pk D t j).card := by
  unfold conditional
  rw [Fresh.next_mean pk D t j new possible]
  apply congrArg (· / ((Fresh.choices pk D t j).card : ℝ))
  apply sum_congr rfl
  intro a _
  rw [← sum_div,sum_comm]
  apply congrArg (· / ((Fresh.completions pk (insert j D) (Function.update t j a)).card : ℝ))
  apply sum_congr rfl
  intro u hu
  have hit : u j = a := by
    rw [Fresh.next_completions pk D t j new] at hu
    exact (mem_filter.mp hu).2
  rw [Tree.play,hit]

private theorem centered {T : Tree J PK A R Z} (safe : Safe cap D q T)
    (pk : J → PK) (z : R) (t : J → A) (v w : State (Space Z PK A R))
    (sv : Sparse.supported (Fresh.revealed pk D t) q v)
    (sw : Sparse.supported (Fresh.revealed pk D t) q w)
    (possible : (Fresh.completions pk D t).Nonempty)
    (fit : Fintype.card J ≤ Fintype.card A) (small : CellRead.weight R ≤ 1/2)
    (d : ℝ) (hd : 0 ≤ d) :
    d * |(2 * conditional pk D t z true T v - ‖v‖^2) -
      (2 * conditional pk D t z false T w - ‖w‖^2)| ≤ ‖v-w‖^2 +
      fee d (alpha R cap (Fintype.card J) (Fintype.card A)) D * ‖v‖^2 +
      fee d (beta R cap (Fintype.card J) (Fintype.card A)) D * ‖w‖^2 := by
  induction safe generalizing t v w with
  | @finish D q E =>
    have nz : ((Fresh.completions pk D t).card : ℝ) ≠ 0 := by
      exact_mod_cast (card_pos.mpr possible).ne'
    simp only [conditional, Tree.play, sum_const, nsmul_eq_mul, mul_div_cancel_left₀ _ nz]
    apply (terminal E v w d hd).trans
    have pos : 0 ≤ (Fintype.card A : ℝ) - Fintype.card J + 1 := by
      have h : (Fintype.card J:ℝ) ≤ Fintype.card A := by exact_mod_cast fit
      linarith
    rw [mul_add,← add_assoc]
    apply add_le_add (add_le_add le_rfl ?_) ?_
    · exact mul_le_mul_of_nonneg_right (fee_low d _ (by unfold alpha; positivity) D) (sq_nonneg _)
    · exact mul_le_mul_of_nonneg_right (fee_low d _ (by unfold beta; positivity) D) (sq_nonneg _)
  | @gate D q q' U tail preserve _ ih =>
    have bound := ih t (U v) (U w) (preserve _ _ sv) (preserve _ _ sw) possible
    simpa only [conditional,Tree.play,← map_sub,LinearIsometryEquiv.norm_map] using bound
  | @split D q p next _ ih =>
    rw [split_conditional,split_conditional]
    exact combine_split p v w _ _ d _ _ hd
      (fun j => ih j t _ _ (projected sv p j) (projected sw p j) possible)
  | @ask D q j next new budget _ ih =>
    rw [ask_conditional pk D t z true j next v new possible,
      ask_conditional pk D t z false j next w new possible]
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [← fee_step d (alpha ..) j new,← fee_step d (beta ..) j new]
    refine combine_ask (Fresh.embed (pk j)) (Fresh.revealed pk D t) z v w _ _ d _ _ hd
      (weaken sv budget) (weaken sw budget) (exposed_card pk t j new) fit small ?_
    intro a ha r
    apply ih a r (Function.update t j a)
    · rw [exposed_next pk t j new a]
      exact support_swap sv _ _
    · rw [exposed_next pk t j new a]
      exact support_honest sw _ _ _
    · exact Fresh.next_possible pk D t j new possible a ha

/-- Optimize the centered comparison at the absolute gap itself. This
also covers zero slots and zero acceptance gaps. -/
theorem Tree.compare {cap : ℕ} {T : Tree J PK A R Z} (safe : Safe cap ∅ 0 T)
    (pk : J → PK) (z : R) (t : J → A) (v : State (Space Z PK A R))
    (unit : ‖v‖ = 1) (empty : Sparse.supported ∅ 0 v)
    (possible : (Fresh.completions pk ∅ t).Nonempty)
    (fit : Fintype.card J ≤ Fintype.card A) (small : CellRead.weight R ≤ 1/2) :
    |(∑ u ∈ Fresh.completions pk ∅ t, (T.play pk z false u v - T.play pk z true u v)) /
      (Fresh.completions pk ∅ t).card| ≤
      readCost (Fintype.card J) (CellRead.weight R)
        ((cap:ℝ)/((Fintype.card A : ℝ)-Fintype.card J+1)) := by
  let P := conditional pk ∅ t z true T v
  let Q := conditional pk ∅ t z false T v
  have init : Sparse.supported (Fresh.revealed pk ∅ t) 0 v := by
    simpa only [Fresh.revealed,image_empty] using empty
  have h := centered safe pk z t v v init init possible fit small |P-Q| (abs_nonneg _)
  rw [sum_sub_distrib,sub_div,abs_sub_comm]
  change |P-Q| ≤ _
  apply Real.le_sqrt_of_sq_le
  have eq : |(2*P-1)-(2*Q-1)| = 2 * |P-Q| := by
    rw [show 2*P-1-(2*Q-1) = 2*(P-Q) by ring, abs_mul,abs_of_pos (by norm_num : (0:ℝ) < 2)]
  simp only [unit, one_pow, sub_self, norm_zero, zero_pow (by norm_num : (2 : ℕ) ≠ 0),
    fee,card_empty,Nat.cast_zero,sub_zero,alpha,beta] at h
  unfold P Q at eq
  rw [eq] at h
  unfold P Q at *
  linarith only [h]

end
end Frodo.Security.QuantumPuncture.Rewind.Online
