import SecurityProofs.Quantum.RewindFreshPlay

/-! A retained classical record may be measured immediately or left
coherent. This applies to a saved copy of an extraction request and its
answer. All outcome states are unnormalized. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online.Circuit
open QuantumChallengeCell Finset
open Rewind.Frame (Address)
open Public (Encrypt)
open Serial (Basis Table)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
attribute [local instance 2000] Classical.typeDecidableEq
variable {I Z J PK M S R C K X : Type} [Fintype I] [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)] [Fintype X]
  {enc : Encrypt PK M R C} {pk : J → PK} {h : Z → Log J}

/-- Check record preservation only at the continuation's local gates and
ordinary ports. Challenge requests and final decisions require no premises. -/
def Retains (p : Z → I) {h : Z → Log J} : Circuit Z S K enc pk h → Prop
  | .done _ => True
  | .localGate U rest =>
    (∀ u i v, U.apply u (part (fun w => p w.1) i v) =
      part (fun w => p w.1) i (U.apply u v)) ∧ rest.Retains p
  | .query o rest =>
    (∀ f i v, o.call.gate f (part (fun w => p w.1) i v) =
      part (fun w => p w.1) i (o.call.gate f v)) ∧ rest.Retains p
  | .request _ _ rest => rest.Retains p

private theorem switch_part (x : X) (p : Z → I) (i : I) (v : State (Z × DB X R)) :
    switchCell x (part (fun w => p w.1) i v) = part (fun w => p w.1) i (switchCell x v) := by
  ext ⟨a,d⟩
  by_cases eq : p a = i <;> simp [switchCell,act_apply,cellGate_at,eq]

/-- The honest challenge read acts on the database alone. -/
theorem honest_part (x : X) (z r : R) (p : Z → I) (i : I) (v : State (Z × DB X R)) :
    honest x z r (part (fun w => p w.1) i v) = part (fun w => p w.1) i (honest x z r v) := by
  rw [honest,honest]
  conv_rhs => rw [←switch_part]
  apply congrArg (switchCell x)
  ext ⟨a,d⟩
  by_cases eq : p a = i <;> simp [switch_part,eq]

private theorem project_part (pick : Z → Option J) (j : Option J) (p : Z → I) (i : I)
    (v : State (Basis Z PK M S R)) :
    project pick j (part (fun w => p w.1) i v) = part (fun w => p w.1) i (project pick j v) := by
  ext ⟨a,d⟩
  by_cases eq : p a = i <;> simp [project,eq]

/-- Measuring a retained record preserves acceptance through arbitrary
subsequent adaptive challenge requests, including skipped requests. -/
theorem observe (B : Circuit Z S K enc pk h) (f : Table PK M C S K) (b : Bool) (z : R)
    (l : Log J) (u : Tape J S K C) (v : State (Basis Z PK M S R))
    (p : Z → I) (keep : B.Retains p) :
    B.interact f b z l u v =
      ∑ i : I, B.interact f b z l u (part (fun w => p w.1) i v) := by
  induction B generalizing l u v with
  | done E =>
    simp only [interact,part_accept]
  | localGate U rest ih =>
    simp only [interact,keep.1]
    exact ih l u _ keep.2
  | query o rest ih =>
    simp only [interact,keep.1]
    exact ih l u _ keep.2
  | request pick fresh rest ih =>
    simp only [interact]
    conv_rhs => rw [sum_comm]
    apply sum_congr rfl
    intro j _
    cases j with
    | none =>
      simp only [project_part]
      exact ih _ _ _ keep
    | some j =>
      by_cases old : j ∈ slots l
      · simp [old]
      simp only [ite_eq_right old,project_part,←sum_div]
      apply congrArg (· / (Fintype.card K:ℝ))
      apply congrArg (· / (Fintype.card (M × S):ℝ))
      conv_rhs => rw [sum_comm]
      apply sum_congr rfl
      intro k _
      conv_rhs => rw [sum_comm]
      apply sum_congr rfl
      intro a _
      conv_rhs => rw [sum_comm]
      apply sum_congr rfl
      intro r _
      refine (ih (some j :: l) (Function.update u j (answer enc pk (f, fun _ => k) b j a r))
        (honest (pk j,a) z r (project pick (some j) v)) keep).trans ?_
      apply sum_congr rfl
      intro i _
      apply congrArg (interact f b z rest _ _)
      exact (honest_part (pk j,a) z r p i (project pick (some j) v)).symm

end
end Frodo.Security.QuantumPuncture.Rewind.Online.Circuit
