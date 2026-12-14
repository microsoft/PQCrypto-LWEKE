import SecurityProofs.Quantum.GHS5.Mask
import SecurityProofs.Quantum.GHS5.Drop
import SecurityProofs.Quantum.GHS5.AuditStep
import SecurityProofs.Quantum.GHS5.Stability

/-! A decapsulation in the failure-finding game. The actual solver uses
the entire compressed database. A reference branch omits all earlier
challenge addresses from extraction and skips the private verification.
Only a wrong extraction can stop that reference branch successfully. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000
set_option maxRecDepth 5000

open QuantumDecapInstrument.FirstFailure QuantumExtract.SelectedMarked Sequence.Growth
open private QuantumExtract.first_mem from SecurityProofs.Quantum.ExtractSelected
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

namespace Tree

private theorem marked_stop (r : Request X Y) (B : X → Finset Y) (F : Finset X)
    (badMark : ∀ i y, y ∈ r.S i → r.fails i y = true → y ∈ B i)
    (i : Option X) (bad : ¬(i = none ∨ i = r.answer true)) (v : Ket X Y Z) :
    stateMark (mask F B) (extPart (mask F r.S) v i) = ‖extPart (mask F r.S) v i‖ := by
  obtain _|x := i
  · exact (bad (.inl rfl)).elim
  have wrong : r.valid = false ∨ x ≠ r.x := by
    cases e : r.valid
    · exact Or.inl rfl
    · exact Or.inr (fun h => bad (.inr (by simp [Request.answer,e,h])))
  let w := extPart (mask F r.S) v (some x)
  have eq : markedAmplitudes (mask F B) (compress w) = compress w := by
    funext db z
    rw [show compress w = _ from ext_mask (mask F r.S) v (some x)]
    by_cases sel : extraction (mask F r.S) db = some x
    · have hit := (Finset.mem_filter.mp (QuantumExtract.first_mem _ _ sel)).2
      have markDB : MarkedDB.marked (mask F B) db := by
        refine ⟨x,?_⟩
        cases e : db x with
        | none => simp [e,inFiber] at hit
        | some y =>
          by_cases seen : x ∈ F
          · simp [mask,seen,e,inFiber] at hit
          · simp [mask,seen,e,inFiber] at hit
            simp [mask,seen,e,inFiber,badMark x y hit (r.witness x wrong y hit)]
      simp only [markedAmplitudes,if_pos markDB]
    · simp [markedAmplitudes,recordBranch,sel]
  change Real.sqrt (bornWeight (markedAmplitudes _ (compress w))) = ‖w‖
  rw [eq,compress_weight,Real.sqrt_sq (norm_nonneg _)]

private theorem split_mark (S B : X → Finset Y) (v : Ket X Y Z) :
    ltwo (fun i => stateMark B (extPart S v i)) = stateMark B v := by
  let label := fun (db : DB X Y) (_ : Z) => extraction S db
  have eq (i : Option X) : compress (extPart S v i) = restrict label i (compress v) := by
    rw [ext_mask]
    funext db z
    by_cases e : extraction S db = i <;> simp [recordBranch,restrict,label,e]
  simp only [stateMark,eq]
  exact restrict_mark label (compress v) B

theorem norm_split {I : Type} [Fintype I] {E : Type} [NormedAddCommGroup E]
    (w : I → E) (v : E) (total : ∑ i, ‖w i‖^2 = ‖v‖^2) :
    ltwo (fun i => ‖w i‖) = ‖v‖ := by
  rw [ltwo,total,Real.sqrt_sq (norm_nonneg _)]

theorem sum_pair {I : Type} [Fintype I] (a b : I → ℝ)
    (nn : ∀ i, 0 ≤ a i + b i) :
    ltwo (fun i => a i + b i) ≤ ltwo a + ltwo b := by
  simpa only [one_mul] using ltwo_bound _ a b 1 (by norm_num) nn (by simp)

private theorem branch_pair {I : Type} [Fintype I] (a b : I → ℝ) (c : ℝ)
    (hc : 0 ≤ c) (ha : ∀ i, 0 ≤ a i) (hb : ∀ i, 0 ≤ b i) :
    ltwo (fun i => a i + c*b i) ≤ ltwo a + c*ltwo b :=
  ltwo_bound _ a b c hc (fun i => add_nonneg (ha i) (mul_nonneg hc (hb i))) (fun _ => le_rfl)

/-- Charge the change in the verification predicate and the omission of
old cells separately. Each cost is paid once in amplitude on this step. -/
theorem audit_bound (B : X → Finset Y) (F : Finset X)
    (r : Request X Y) (ε : ℝ) (lo : 0 ≤ ε) (T : ℕ) (small : r.Small ε)
    (badMark : ∀ i y, y ∈ r.S i → r.fails i y = true → y ∈ B i)
    (few : ∃ H : Finset X, (∀ x ∈ F, x ∉ H → r.S x = ∅) ∧ H.card ≤ T)
    (u v : Ket X Y Z) (miss : ∀ x ∈ F, ∀ z db, inFiber (r.S x) (db x) → v (z,db) = 0)
    (L : ℝ) (hL : 0 ≤ L) (t : Option X → Tree X Y Z)
    (ih : ∀ i a, let w := extPart (mask F r.S) v i
      Real.sqrt ((t i).ffp a) ≤ ‖a-w‖ + (stateMark (mask F B) w + L*‖w‖)) :
    Real.sqrt (ffp (.decap r t) u) ≤ ‖u-v‖ +
      (stateMark (mask F B) v + (L + (2*Real.sqrt ε + 2*Real.sqrt (T*ε))) * ‖v‖) := by
  let next := fun i => (t i).ffp
  let w := extPart r.S v
  let ref := extPart (mask F r.S) v
  let a := extPart r.S u
  let dist := fun i => ‖a i - w i‖
  let diff := fun i => ‖w i - ref i‖
  let fee := fun i => dist i + 2*Real.sqrt ε*‖w i‖
  let rest := fun i => stateMark (mask F B) (ref i) + L*‖ref i‖
  have fee_nn (i) : 0 ≤ fee i := by unfold fee dist; positivity
  have rest_nn (i) : 0 ≤ rest i := add_nonneg (Real.sqrt_nonneg _) (by positivity)
  have bound (i) : Real.sqrt (audit r next i (a i)) ≤ (fee i + diff i) + rest i := by
    by_cases good : i = none ∨ i = r.answer true
    · exact audit_continue r ε small v i good (a i) (ref i) next (rest i) (rest_nn i) (ih i)
    apply (audit_stop r i good (a i) next).trans
    have stop : stateMark (mask F B) (ref i) = ‖ref i‖ := marked_stop r B F badMark i good v
    unfold rest fee diff dist
    rw [stop]
    linarith only [norm_sub_norm_le (a i) (w i), norm_sub_norm_le (w i) (ref i),
      show 0 ≤ 2*Real.sqrt ε*‖w i‖ by positivity, show 0 ≤ L*‖ref i‖ by positivity]
  have sum := sqrt_sum_bound (fun i => audit r next i (a i)) (fun i => fee i + diff i)
    rest 1 (by norm_num) (fun i => audit_nonneg r next (fun j => ffp_nonneg (t j)) i (a i))
    (by simpa only [one_mul] using bound)
  rw [one_mul] at sum
  have fee_bound : ltwo fee ≤ ‖u-v‖ + 2*Real.sqrt ε * ‖v‖ := by
    apply (branch_pair dist (fun i => ‖w i‖) _ (by positivity)
      (fun _ => norm_nonneg _) (fun _ => norm_nonneg _)).trans_eq
    have hd : ltwo dist = ‖u-v‖ := by
      simp only [dist,a,w,←ext_sub,ltwo,ext_total,Real.sqrt_sq (norm_nonneg _)]
    rw [hd,norm_split w v (ext_total ..)]
  obtain ⟨H,possible,size⟩ := few
  have diff_bound : ltwo diff ≤ 2 * Real.sqrt (T*ε) * ‖v‖ :=
    mask_close F H r.S ε T lo small possible size v miss
  have rest_bound : ltwo rest ≤ stateMark (mask F B) v + L*‖v‖ := by
    apply (branch_pair (fun i => stateMark (mask F B) (ref i)) (fun i => ‖ref i‖)
      L hL (fun _ => Real.sqrt_nonneg _) (fun _ => norm_nonneg _)).trans_eq
    rw [norm_split ref v (ext_total ..)]
    exact congrArg (fun x => x + L * ‖v‖) (split_mark (mask F r.S) (mask F B) v)
  apply sum.trans
  apply (add_le_add ((sum_pair fee diff (fun i => add_nonneg (fee_nn i) (norm_nonneg _))).trans
    (add_le_add fee_bound diff_bound)) rest_bound).trans_eq
  ring

end Tree

end
end Frodo.Security.GHS5
