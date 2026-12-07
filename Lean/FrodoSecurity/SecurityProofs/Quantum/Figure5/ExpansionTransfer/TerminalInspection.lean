import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedExpansion

/-! Terminal analysis interfaces for recovery monitors. The private outcome
can score a stopped branch, never a continuation. In the final-query test,
only the stopped tester request gets a replacement final hash. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumExtract hiding flat
open Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 1000000
attribute [local instance] Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

private theorem accept_inspect (mark : Bool) (v : K p Z) :
    QROM.acceptMass (inspectEvent p Z mark) v = if mark then ‖v‖^2 else 0 := by
  cases mark
  · simp [inspectEvent,QROM.acceptMass]
  · simp [inspectEvent, QROM.acceptMass, PiLp.norm_sq_eq_of_L2]
    apply Finset.sum_congr
    · ext i; simp
    · intro i _; rfl

/-- Identical simulated decapsulation, followed by the private-address test. -/
def inspectG2 (r : Request p (Derive p)) (marks : Derive p → Bool) : RefTree p Z :=
  .inspect r (fun t _ => t.elim false marks)

/-- The analysis stop sums out the returned key, hence scores exactly the
projected mass of the private extraction outcomes in the chosen set. -/
theorem inspectG2_eq (pr : Ietf.Primitives) (r : Request p (Derive p))
    (marks : Derive p → Bool) (v : K p Z) :
    run pr (inspectG2 r marks) v = ∑ t : Option (Derive p),
      if t.elim false marks then ‖Measured.projected pr r v t‖^2 else 0 := by
  rw [inspectG2,run_inspect_exact,Fintype.sum_prod_type]
  simp only [accept_inspect]
  apply Finset.sum_congr rfl; intro t _
  split
  · exact Measured.branch_sum_key .sim pr r v t
  · simp

/-- At one terminal-only simulator call, return one of two field values as
an indicator of a mark on the raw final address. No caller receives it. -/
def inspectF (r : Request p (Derive p)) (marks : List Bool → Bool) (no yes : Field p) : RefTree p Z :=
  .inspect (Measured.setFinal r (fun addr => if marks addr then yes else no))
    (fun _ k => decide (k = yes))

/-- The terminal key indicator measures exactly the mark on the ordinary
post-extraction state. It catches both verified re-encryptions and fallback
inputs, and it does not measure which of those selected the final address. -/
theorem inspectF_eq (pr : Ietf.Primitives) (r : Request p (Derive p))
    (marks : List Bool → Bool) (no yes : Field p) (hne : no ≠ yes) (v : K p Z) :
    run pr (inspectF r marks no yes) v = ∑ t : Option (Derive p),
      QROM.acceptMass (Finset.univ.filter (fun a : Idx p Z => marks (Measured.simInput pr r t a.2)))
        (Measured.projected pr r v t) := by
  rw [inspectF,run_inspect_exact,Fintype.sum_prod_type]
  simp only [accept_inspect, decide_eq_true_eq, Finset.sum_ite_eq', Finset.mem_univ, ite_true]
  apply Finset.sum_congr rfl; intro t _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Idx p Z => ℂ)]
  simp only [QROM.acceptMass,Finset.sum_filter]
  apply Finset.sum_congr rfl; rintro ⟨z,db⟩ _
  rw [Measured.branch_sim_final]
  by_cases h : marks (Measured.simInput pr r t db) = true
  · simp [h]
  · simp [h,Ne.symm hne]

/-- Count precisely the same one private decap/verification touch as the
ordinary adaptive node, for either kind of terminal inspection. -/
theorem fits_inspectG2 (r : Request p (Derive p)) (marks : Derive p → Bool) (a d : ℕ) :
    Fits (inspectG2 (Z:=Z) r marks) a d ↔ 0 < a ∧ 0 < d := Iff.rfl

theorem fits_inspectF (r : Request p (Derive p)) (marks : List Bool → Bool) (no yes : Field p) (a d : ℕ) :
    Fits (inspectF (Z:=Z) r marks no yes) a d ↔ 0 < a ∧ 0 < d := Iff.rfl

/-- In isolation, an inspected event pays the very same one-step noise-row
cost, with the budget on its *incoming* compressed state. -/
theorem inspect_patch (base : Ietf.Primitives) (T : Table p) (T' : Seed p → Table p)
    (off : ∀ s x, x ≠ s → T' s .enc x = T .enc x)
    (r : Request p (Derive p)) (mark : Option (Derive p) → Field p → Bool)
    (v : K p Z) (M : ℕ) (small : Sparse.limited M v) :
    mean (flat (Seed p)) (fun s => |run (primitives p base (T' s)) (.inspect r mark) v -
      run (primitives p base T) (.inspect r mark) v|) ≤
      2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p) * ‖v‖^2 :=
  localMean_outcome base T T' off (Measured.eraseSecret r) v M small
    (fun _ o => .done (inspectEvent p Z (mark o.1 o.2)))

end
end Frodo.Security.Figure5SharedExpansion
