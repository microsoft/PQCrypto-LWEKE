import SecurityProofs.Quantum.GHS5.Witness
import SecurityProofs.Quantum.FirstFailure

/-! Verification after one extraction. If the extracted address is correct,
the rejecting branch and the change to the accepting branch have equal norm.
Keep the two branches orthogonal when charging the discrepancy. -/
namespace Frodo.Security.GHS5.Tree
open QuantumDecapInstrument QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

private theorem score_le (r : Request X Y) (j : X) (v : Ket X Y Z) :
    r.score j v ≤ ‖v‖^2 := by
  unfold Request.score
  refine (Finset.single_le_sum (f := fun b =>
    ‖cut j (fun o => r.fails j (o.getD r.zero)) v b‖^2)
    (fun _ _ => sq_nonneg _) (Finset.mem_univ true)).trans_eq (cut_total ..)

theorem audit_nonneg (r : Request X Y) (next : Option X → Ket X Y Z → ℝ)
    (nn : ∀ i a, 0 ≤ next i a) (i : Option X) (u : Ket X Y Z) :
    0 ≤ audit r next i u := by
  cases i with
  | none => exact nn _ _
  | some j =>
    rw [audit]
    exact Finset.sum_nonneg fun _ _ => ite_nonneg (nn _ _) (sq_nonneg _)

theorem audit_stop (r : Request X Y) (i : Option X) (bad : ¬(i = none ∨ i = r.answer true))
    (u : Ket X Y Z) (next : Option X → Ket X Y Z → ℝ) :
    Real.sqrt (audit r next i u) ≤ ‖u‖ := by
  cases i with
  | none => exact (bad (.inl rfl)).elim
  | some j =>
    have miss (b : Bool) : r.answer b ≠ some j := by
      cases b with
      | false => simp [Request.answer]
      | true => exact fun eq => bad (.inr eq.symm)
    simp only [audit,if_neg (miss _)]
    exact (Real.sqrt_le_left (norm_nonneg u)).mpr
      ((Finset.sum_le_sum fun b _ => score_le r j _).trans_eq (cut_total r.x r.verify u))

private theorem both (a : Bool → ℝ) (ha : ∀ b, 0 ≤ a b)
    (p q e c : ℝ) (he : 0 ≤ e) (hc : 0 ≤ c)
    (hp : Real.sqrt p ≤ a true + e + c) (hq : Real.sqrt q ≤ a false + e) :
    Real.sqrt (p + q) ≤ ltwo a + Real.sqrt 2 * e + c := by
  let k := fun b : Bool => if b then (1:ℝ) else 0
  have bound := ltwo_bound (fun b => a b + e) a (fun _ => 1) e he
    (fun b => add_nonneg (ha b) he) (fun b => by simp)
  have tail := ltwo_bound (fun b => a b + e + c * k b) (fun b => a b + e) k c hc
    (fun b => add_nonneg (add_nonneg (ha b) he)
      (mul_nonneg hc (ite_nonneg zero_le_one le_rfl))) (fun _ => le_rfl)
  have const : ltwo (fun _ : Bool => 1) = Real.sqrt 2 := by
    norm_num [ltwo,Fintype.sum_bool]
  have unit : ltwo k = 1 := by simp [ltwo,k,Fintype.sum_bool]
  rw [const,mul_comm e] at bound
  rw [unit,mul_one] at tail
  apply le_trans _ (tail.trans (add_le_add_left bound c))
  apply Real.sqrt_le_sqrt
  simpa [k,Fintype.sum_bool] using add_le_add (Real.sqrt_le_iff.mp hp).2
    (Real.sqrt_le_iff.mp hq).2

/-- The continuation need only be bounded against the ideal extracted
state. The distance between the actual and reference inputs enters with
coefficient one, even though ST.Dec observes a Boolean outcome. -/
theorem audit_continue (r : Request X Y) (ε : ℝ) (cap : r.Small ε)
    (v : Ket X Y Z) (i : Option X) (good : i = none ∨ i = r.answer true)
    (u w' : Ket X Y Z) (next : Option X → Ket X Y Z → ℝ)
    (C : ℝ) (hC : 0 ≤ C) (ih : ∀ a, Real.sqrt (next i a) ≤ ‖a - w'‖ + C) :
    let w := extPart r.S v i
    Real.sqrt (audit r next i u) ≤ ‖u-w‖ + 2 * Real.sqrt ε * ‖w‖ + ‖w-w'‖ + C := by
  intro w
  cases i with
  | none =>
    exact (ih u).trans (add_le_add
      ((norm_sub_le_norm_sub_add_norm_sub u w w').trans
        (add_le_add (le_add_of_nonneg_right (by positivity)) le_rfl)) le_rfl)
  | some j =>
    have hit : some j = r.answer true := good.resolve_left (by simp)
    have miss : r.answer false ≠ some j := by simp [Request.answer]
    let m := cut (Z:=Z) r.x r.verify
    let a := fun b => ‖m (u-w) b‖
    let e := ‖m w true - w‖
    have total : ltwo a = ‖u-w‖ := by
      rw [ltwo,show (∑ b, a b ^ 2) = ‖u-w‖^2 from cut_total .., Real.sqrt_sq (norm_nonneg _)]
    have equal : ‖m w false‖ = e := by
      have eq : m w true - w = -m w false := by
        ext ⟨z,db⟩
        cases h : r.verify (db r.x) <;> simp [m,cut,h]
      unfold e
      rw [eq,norm_neg]
    have bound : Real.sqrt 2 * e ≤ 2 * Real.sqrt ε * ‖w‖ := by
      have b : e ≤ Real.sqrt 2 * Real.sqrt ε * ‖w‖ := r.verify_close ε cap v j hit
      apply (mul_le_mul_of_nonneg_left b (Real.sqrt_nonneg 2)).trans_eq
      rw [← mul_assoc,← mul_assoc,← pow_two,Real.sq_sqrt (by norm_num : (0 : ℝ) ≤ 2)]
    have pos : Real.sqrt (next (some j) (m u true)) ≤ a true + e + (‖w-w'‖+C) := by
      apply (ih _).trans
      rw [←add_assoc]
      apply add_le_add _ le_rfl
      apply (norm_sub_le_norm_sub_add_norm_sub _ w _).trans
      apply add_le_add _ le_rfl
      have eq : m u true - m w true = m (u-w) true := (cut_sub ..).symm
      exact (norm_sub_le_norm_sub_add_norm_sub _ (m w true) _).trans_eq (by rw [eq])
    have neg : Real.sqrt (r.score j (m u false)) ≤ a false + e := by
      apply ((Real.sqrt_le_left (norm_nonneg _)).mpr (score_le r j (m u false))).trans
      have eq : m u false - m w false = m (u-w) false := (cut_sub ..).symm
      have b := (abs_le.mp (abs_norm_sub_norm_le (m u false) (m w false))).2
      rw [eq,equal] at b
      exact sub_le_iff_le_add.mp b
    simp only [audit,Fintype.sum_bool,if_pos hit.symm,if_neg miss]
    have b := both a (fun _ => norm_nonneg _) _ _ e _ (norm_nonneg _)
      (add_nonneg (norm_nonneg _) hC) pos neg
    rw [total,←add_assoc] at b
    exact b.trans (add_le_add (add_le_add (add_le_add le_rfl bound) le_rfl) le_rfl)

end
end Frodo.Security.GHS5.Tree
