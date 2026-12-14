import SecurityProofs.Quantum.GHS5.Tree
import SecurityProofs.Quantum.GHS5.Check

/-! Compare the reply tested by the real oracle with the zero-initialized
read in the failure-finding game. A wrong extracted address only certifies
a failure to the extent that the sampled coins still belong to its fiber. -/
namespace Frodo.Security.GHS5.Request
open QuantumDecapInstrument QuantumExtract QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

theorem pred_close (r : Request X Y) (ε : ℝ) (cap : r.Small ε) (v : Ket X Y Z)
    (t : Option X) (h : t = none ∨ t = r.answer true) :
    let w := extPart r.S v t
    ‖cut r.x r.pred w t.isSome - w‖ ≤ Real.sqrt 2 * Real.sqrt ε * ‖w‖ := by
  cases hv : r.valid with
  | false =>
    have e : t = none := by simpa [answer,hv] using h
    subst t
    intro w
    have eq : cut r.x r.pred w false = w := by
      ext ⟨z,db⟩
      simp [cut,pred,hv]
    change ‖cut r.x r.pred w false - w‖ ≤ _
    rw [eq,sub_self,norm_zero]
    positivity
  | true =>
    have eq : r.pred = inFiber (r.S r.x) := by funext o; simp [pred,hv]
    rw [eq]
    apply test_close r.S ε cap r.x v t t.isSome
    rcases h with e | e
    · exact .inr ⟨by rw [e]; rfl,e⟩
    · have hx : t = some r.x := by simpa [answer,hv] using e
      exact .inl ⟨by rw [hx]; rfl,hx⟩

/-- A zero answer on a blank cell may accept an extra coin. It cannot
invalidate a nonblank accepted coin. -/
theorem verify_close (r : Request X Y) (ε : ℝ) (cap : r.Small ε) (v : Ket X Y Z)
    (i : X) (h : some i = r.answer true) :
    let w := extPart r.S v (some i)
    ‖cut r.x r.verify w true - w‖ ≤ Real.sqrt 2 * Real.sqrt ε * ‖w‖ := by
  intro w
  apply le_trans _ (r.pred_close ε cap v (some i) (.inr h))
  change ‖cut r.x r.verify w true - w‖ ≤ ‖cut r.x r.pred w true - w‖
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ)]
  apply Finset.sum_le_sum
  rintro ⟨z,db⟩ _
  cases e : db r.x with
  | some y => simp [cut,verify,e]
  | none =>
    cases b : r.verify none <;> simp [cut,e,b,show r.pred none = false by simp [pred,inFiber]]

/-- The private ST.Dec outcome and the final re-encryption test are
diagonal in the same ordinary table basis, including at equal addresses. -/
private theorem score_total (r : Request X Y) (i : X) (w : Ket X Y Z) :
    (∑ b, r.score i (cut r.x r.verify w b)) = r.score i w := by
  let f := fun o : Option Y => r.fails i (o.getD r.zero)
  have comm (b : Bool) :
      cut i f (cut r.x r.verify w b) true = cut r.x r.verify (cut i f w true) b := by
    ext ⟨z,db⟩
    by_cases h : r.verify (db r.x) = b <;> simp [cut,h]
  change (∑ b, ‖cut i f (cut r.x r.verify w b) true‖^2) = ‖cut i f w true‖^2
  simp_rw [comm]
  exact cut_total r.x r.verify _

theorem witness_bound (r : Request X Y) (ε : ℝ) (cap : r.Small ε) (v : Ket X Y Z)
    (i : X) (h : some i ≠ r.answer true) :
    let w := extPart r.S v (some i)
    ‖w‖^2 ≤ (∑ b, r.score i (cut r.x r.verify w b)) + 2 * ε * ‖w‖^2 := by
  intro w
  have bad : r.valid = false ∨ i ≠ r.x := by
    cases hv : r.valid with
    | false => exact Or.inl rfl
    | true => exact Or.inr (by simpa [answer,hv] using h)
  rw [score_total]
  apply (test_success r.S ε cap i v).trans
  apply add_le_add_left
  change ‖test r.S i w true‖^2 ≤ r.score i w
  unfold score
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ)]
  apply Finset.sum_le_sum
  rintro ⟨z,db⟩ _
  cases e : db i with
  | none => simp [test,cut,e,inFiber]
  | some y =>
    by_cases mem : y ∈ r.S i
    · simp [test,cut,e,inFiber,mem,r.witness i bad y mem]
    · simp [test,cut,e,inFiber,mem]

end
end Frodo.Security.GHS5.Request
