import SecurityProofs.Quantum.Figure5.ExtractScheduleCPA
import SecurityProofs.Quantum.ClassicalDecapTree

/-! Exact public observation of a legal terminal decapsulation. The selector
is summed out and the accept decision may depend on the classical reply. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractPoint Figure5ExtractReply QROM QuantumPuncture QuantumDecapInstrument
open QuantumExtract (marginal)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqTerminal (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxHeartbeats 850000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def accepted (pk : Pub p) (V : Field p → Finset Z) : Finset (Reg p Z) :=
  (Finset.univ.filter fun (i : Z × Option (Derive p) × Field p) => i.1 ∈ V i.2.2).image (Figure5ExtractReply.encode pk)

private theorem observe_hardware (h : Figure5ExtractReply.Ket p Z) (U : Finset (Reg p Z)) :
    acceptMass (Figure5ExtractPoint.visibleEvent U) h =
    ∑ b ∈ U, ∑ db, ‖Figure5ExtractBasis.unfolded h db b‖^2 := by
  simp only [acceptMass,Figure5ExtractPoint.visibleEvent,Finset.product_eq_sprod,Finset.sum_product]
  apply Finset.sum_congr rfl; intro b _
  exact (marginal _ (fun db z => h (z,db)) b).symm

def terminal (r : Request p (Derive p)) (V : Field p → Finset Z) : Measured.Tree p (Derive p) Z :=
  .decap r (fun k => .done (V k ×ˢ Finset.univ))

private theorem reorder {I J K D : Type} [Fintype I] [Fintype J] [Fintype K] [Fintype D]
    (V : K → Finset I) (f : I × J × K → D → ℝ) :
    (∑ i, if i.1∈V i.2.2 then ∑ d, f i d else 0)=
      ∑ o : J × K, ∑ i ∈ V o.2, ∑ d, f (i,o) d := by
  rw [Fintype.sum_prod_type,Finset.sum_comm]
  apply Finset.sum_congr rfl; intro o _
  rw [←Finset.sum_filter]
  apply Finset.sum_congr _ (fun _ _ => rfl)
  ext i; simp

/-- For arbitrary input entangled with the shared table, the compiled block
has the same visible acceptance probability as the measured simulator. -/
theorem terminal_block (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (F₀ : List Bool → Field p) (fb : Field p) (ch ct : Cipher p) (legal : ct ≠ ch)
    (V : Field p → Finset Z) (v : Input p Z) :
    acceptMass (Figure5ExtractPoint.visibleEvent (accepted pk V))
      (block pr pk g (typedF p F₀) fb ch (fun _ => ct) (load pk v)) =
      Measured.run .sim pr (terminal (wireRequest p pk sk (g pk) fb ct F₀) V) v := by
  let r : Request p (Derive p) := wireRequest p pk sk (g pk) fb ct F₀
  let u : Sequence.Ket (Derive p) (Pair p) (Sequence.Next (Derive p) Z (Field p)) := Sequence.step true pr (fun _ : Z => r) v
  rw [observe_hardware,accepted,Finset.sum_image (fun i _ j _ e => encode_inj pk e),Finset.sum_filter]
  have row (i : Z × Option (Derive p) × Field p) (d : Database p) :
      Figure5ExtractBasis.unfolded (block pr pk g (typedF p F₀) fb ch (fun _ => ct) (load pk v)) d
        (Figure5ExtractReply.encode pk i) = u (i,d) := by
    rcases i with ⟨z,t,k⟩
    exact step_at pr pk sk g F₀ fb ch (fun _ => ct) v d z legal t k
  simp only [row]
  rw [reorder V (fun i h => ‖u (i,h)‖^2)]
  simp only [terminal,Measured.run,acceptMass,Finset.sum_product]
  apply Finset.sum_congr rfl; intro o _
  apply Finset.sum_congr rfl; intro z _
  apply Finset.sum_congr rfl; intro h _
  have eq := Measured.branch_step true pr r v o.1 o.2
  change ‖u ((z,o.1,o.2),h)‖^2 = ‖Measured.branch .sim pr r v o.1 o.2 (z,h)‖^2
  simp only [if_true] at eq
  rw [eq];rfl

end
end Frodo.Security.Figure5ExtractSchedule
