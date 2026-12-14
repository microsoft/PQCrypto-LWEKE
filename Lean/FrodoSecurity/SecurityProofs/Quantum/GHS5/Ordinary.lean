import SecurityProofs.Quantum.GHS5.Tree
import SecurityProofs.Quantum.MeasuredTable
import SecurityProofs.Quantum.DecapUniform

/-! Before any extraction the source experiment is exactly a mixture over
ordinary functions G. This holds also for adaptive requests and for quantum
queries between two classical reads of the same address. -/
namespace Frodo.Security.GHS5.Tree
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Figure5MixtureSecurity
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private MeasNoRecord.readAt from SecurityProofs.Quantum.MeasuredTable
open private QuantumExtract.weights QuantumExtract.populated from SecurityProofs.Quantum.ExtractTransparency
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

/-- Evaluate one ordinary-basis slice, including those with zero initial mass. -/
private def onSlice (h : X → Option Y) : Tree X Y Z → State Z → ℝ
  | .done E, ψ => QROM.acceptMass E ψ
  | .gate U t, ψ => onSlice h t (U ψ)
  | .read P t, ψ => onSlice h t (MeasNoRecord.readAt P h ψ)
  | .observe l t, ψ => ∑ i, onSlice h (t i) (MeasNoRecord.project l ψ i)
  | .draw x z t, ψ => onSlice h (t ((h x).getD z)) ψ
  | .decap r t, ψ => onSlice h (t (r.answer (r.pred (h r.x)))) ψ

/-- Conventional random oracle semantics at a fixed function f. Only the
adversary workspace remains quantum. All calls share this same f. -/
def ordinary (f : X → Y) : Tree X Y Z → State Z → ℝ :=
  onSlice (fun x => some (f x))

theorem ordinary_done (f : X → Y) (E : Finset Z) (ψ : State Z) :
    ordinary f (.done E) ψ = QROM.acceptMass E ψ := rfl

theorem ordinary_gate (f : X → Y) (U : Unitary Z) (t : Tree X Y Z) (ψ : State Z) :
    ordinary f (.gate U t) ψ = ordinary f t (U ψ) := rfl

theorem ordinary_read (f : X → Y) (P : Port X Y Z) (t : Tree X Y Z) (ψ : State Z) :
    ordinary f (.read P t) ψ = ordinary f t (fixedQuery P f ψ) := rfl

theorem ordinary_observe (f : X → Y) (l : Z → Z) (t : Z → Tree X Y Z) (ψ : State Z) :
    ordinary f (.observe l t) ψ =
      ∑ i, ordinary f (t i) (MeasNoRecord.project l ψ i) := rfl

theorem ordinary_draw (f : X → Y) (x : X) (z : Y) (t : Y → Tree X Y Z) (ψ : State Z) :
    ordinary f (.draw x z t) ψ = ordinary f (t (f x)) ψ := rfl

theorem ordinary_decap (f : X → Y) (r : Request X Y) (t : Option X → Tree X Y Z) (ψ : State Z) :
    ordinary f (.decap r t) ψ = ordinary f (t (r.answer (r.pred (some (f r.x))))) ψ := rfl

private theorem slice_smul (h : X → Option Y) (t : Tree X Y Z) (c : ℂ) (ψ : State Z) :
    onSlice h t (c • ψ) = ‖c‖^2 * onSlice h t ψ := by
  induction t generalizing ψ with
  | done E => simp [onSlice,QROM.acceptMass,Finset.mul_sum,norm_mul,mul_pow]
  | gate U t ih => simp only [onSlice,map_smul,ih]
  | read P t ih =>
    have act : MeasNoRecord.readAt P h (c • ψ) = c • MeasNoRecord.readAt P h ψ := by ext z; rfl
    simp only [onSlice, act, ih]
  | observe l t ih =>
    have act (i : Z) : MeasNoRecord.project l (c • ψ) i = c • MeasNoRecord.project l ψ i := by
      ext z
      by_cases e : l z = i <;> simp [MeasNoRecord.project,e]
    simp only [onSlice,act,ih,Finset.mul_sum]
  | draw x z t ih => exact ih _ _
  | decap r t ih => exact ih _ _

private theorem slice_zero (h : X → Option Y) (t : Tree X Y Z) : onSlice h t 0 = 0 := by
  simpa using slice_smul h t 0 0

private theorem slice_cut {I : Type} [Fintype I] (x : X) (label : Option Y → I)
    (v : Ket X Y Z) (i : I) (h : X → Option Y) :
    Sequence.atTable (cut x label v i) h =
      if label (h x) = i then Sequence.atTable v h else 0 := by
  by_cases e : label (h x) = i <;> (ext z; simp [Sequence.atTable,cut,e])

private theorem decompose (t : Tree X Y Z) (v : Ket X Y Z) :
    real t v = ∑ h, onSlice h t (Sequence.atTable v h) := by
  induction t generalizing v with
  | done E =>
    simp only [real,onSlice,QROM.acceptMass,Finset.sum_product]
    rw [Finset.sum_comm]
    rfl
  | gate U t ih => exact ih _
  | read P t ih => exact ih _
  | observe l t ih =>
    simp only [real,onSlice,ih]
    rw [Finset.sum_comm]
    rfl
  | draw x z t ih =>
    simp only [real,onSlice,ih]
    rw [Finset.sum_comm]
    simp only [slice_cut,apply_ite,slice_zero,Finset.sum_ite_eq,Finset.mem_univ,if_true]
  | decap r t ih =>
    simp only [real,onSlice,ih]
    rw [Finset.sum_comm]
    simp only [slice_cut,apply_ite,slice_zero,Finset.sum_ite_eq,Finset.mem_univ,if_true]

/-- The real game starts with independent uniform G values. Its acceptance
mass includes a single average over G outside the entire interaction. -/
theorem real_eq (t : Tree X Y Z) (ψ : State Z) :
    real t (uniformTable ψ) = mean (SHAKEMatrix.flat (X → Y)) (fun f => ordinary f t ψ) := by
  rw [decompose]
  have slices (h : X → Option Y) :
      Sequence.atTable (uniformTable ψ) h = (∏ x, QuantumExtract.flat Y (h x)) • ψ := rfl
  simp only [slices,slice_smul]
  rw [QuantumExtract.weights (fun h => onSlice h t ψ)]
  simp only [mean,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,←Finset.mul_sum,div_eq_mul_inv]
  exact mul_comm _ _

end
end Frodo.Security.GHS5.Tree
