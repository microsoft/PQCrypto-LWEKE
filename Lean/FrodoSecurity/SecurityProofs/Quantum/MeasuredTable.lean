import SecurityProofs.Quantum.MeasNoRecord

/-! Real unrecorded classical decapsulation with coherent public reads has
exactly the law obtained by sampling a single ordinary G₂ function. The proof
disintegrates the evolving ket at each ordinary-basis table, including after
measurements whose outcomes select subsequent requests and public queries. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.atTable Sequence.update from SecurityProofs.Quantum.DecapCircuit
open private QuantumExtract.weights QuantumExtract.populated from SecurityProofs.Quantum.ExtractTransparency
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
set_option maxRecDepth 6000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

def project (label : Z → Z) (ψ : State Z) (o : Z) : State Z :=
  (WithLp.equiv 2 _).symm fun z => if label z = o then ψ z else 0

private def readAt (P : Port X Y Z) (db : DB X Y) (ψ : State Z) : State Z :=
  (WithLp.equiv 2 _).symm fun z => ψ ((Sequence.update P (db (P.address z))).symm z)

private def ordinary (pr : Ietf.Primitives) (win : Bool) (db : DB X (G2Answer p)) :
    Measured.Tree p X Z → State Z → ℝ
  | .done E,ψ => ∑ z, if (z,db) ∈ (if win then E else Eᶜ) then ‖ψ z‖^2 else 0
  | .gate U t,ψ => ordinary pr win db t (U ψ)
  | .read P t,ψ => ordinary pr win db t (readAt P db ψ)
  | .observe L t,ψ => ∑ o, ordinary pr win db (t o) (project L ψ o)
  | .decap r t,ψ => ordinary pr win db (t (realReply pr r db)) ψ

private theorem ordinary_smul (pr : Ietf.Primitives) (win : Bool) (db : DB X (G2Answer p))
    (t : Measured.Tree p X Z) (c : ℂ) (ψ : State Z) :
    ordinary pr win db t (c • ψ) = ‖c‖^2 * ordinary pr win db t ψ := by
  induction t generalizing ψ with
  | done E =>
    simp only [ordinary,Finset.mul_sum]
    apply Finset.sum_congr rfl; intro z _
    split <;> simp [norm_mul,mul_pow]
  | gate U t ih => simp only [ordinary,map_smul,ih]
  | read P t ih =>
    have act : readAt P db (c • ψ) = c • readAt P db ψ := by ext z; rfl
    simp only [ordinary, act, ih]
  | observe L t ih =>
    have act (o : Z) : project L (c • ψ) o = c • project L ψ o := by
      ext z; by_cases e : L z=o <;> simp [project,e]
    simp only [ordinary,act,ih,Finset.mul_sum]
  | decap r t ih => exact ih _ _

private theorem ordinary_zero (pr : Ietf.Primitives) (win : Bool) (db : DB X (G2Answer p))
    (t : Measured.Tree p X Z) : ordinary pr win db t 0=0 := by
  simpa using ordinary_smul pr win db t 0 0

private theorem decompose (pr : Ietf.Primitives) (win : Bool) (t : Measured.Tree p X Z)
    (v : Ket X (G2Answer p) Z) :
    run pr win t v = ∑ db, ordinary pr win db t (Sequence.atTable v db) := by
  induction t generalizing v with
  | done E =>
    let S := if win then E else Eᶜ
    change (∑ a ∈ S, ‖v a‖^2) = ∑ db, ∑ z, if (z,db) ∈ S then ‖v (z,db)‖^2 else 0
    calc
      _ = ∑ a, if a ∈ S then ‖v a‖^2 else 0 := by simp [Finset.sum_ite_mem]
      _ = _ := by rw [Fintype.sum_prod_type,Finset.sum_comm]
  | gate U t ih => exact ih _
  | read P t ih => exact ih _
  | observe L t ih =>
    simp only [run,ordinary,ih]
    rw [Finset.sum_comm]
    rfl
  | decap r t ih =>
    simp only [run,ordinary,ih]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro db _
    have slice (k : Field p) : Sequence.atTable (reply pr r k v) db =
        if k = realReply pr r db then Sequence.atTable v db else 0 := by
      by_cases e : k = realReply pr r db <;>
        (ext z; simp [Sequence.atTable,reply,e])
    simp only [slice,apply_ite,ordinary_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]

/-- The ordinary fixed-function evaluator has only the caller's quantum state.
A private classical reply is deterministic once the table and request are fixed. -/
def fixed (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p) :
    Measured.Tree p X Z → State Z → ℝ := ordinary pr win (fun x => some (h x))

theorem fixed_done (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p) (E) (ψ : State Z) :
    fixed pr win h (.done E) ψ =
      ∑ z, if (z,fun x => some (h x)) ∈ (if win then E else Eᶜ) then ‖ψ z‖^2 else 0 := rfl

theorem fixed_gate (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p) (U : Unitary Z) (t) (ψ) :
    fixed pr win h (.gate U t) ψ = fixed pr win h t (U ψ) := rfl

theorem fixed_read (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p)
    (P : Port X (G2Answer p) Z) (t) (ψ) :
    fixed pr win h (.read P t) ψ = fixed pr win h t (fixedQuery P h ψ) := rfl

theorem fixed_observe (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p)
    (L : Z → Z) (t) (ψ) :
    fixed pr win h (.observe L t) ψ = ∑ o, fixed pr win h (t o) (project L ψ o) := rfl

theorem fixed_decap (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p)
    (r : Request p X) (t : Field p → Measured.Tree p X Z) (ψ) :
    fixed pr win h (.decap r t) ψ = fixed pr win h (t (realReply pr r (fun x => some (h x)))) ψ := rfl

theorem fixed_zero (pr : Ietf.Primitives) (win : Bool) (h : X → G2Answer p) (t : Measured.Tree p X Z) :
    fixed pr win h t 0=0 := ordinary_zero ..

/-- Every public read and every private decapsulation uses the same uniformly
sampled function, including when a measured outcome selects the remaining tree. -/
theorem uniform_fixed (pr : Ietf.Primitives) (win : Bool) (t : Measured.Tree p X Z) (ψ : State Z) :
    run pr win t (uniformTable ψ) =
      (∑ h : X → G2Answer p, fixed pr win h t ψ)/(Fintype.card (X → G2Answer p):ℝ) := by
  rw [decompose]
  have slices (db : DB X (G2Answer p)) :
      Sequence.atTable (uniformTable ψ) db = (∏ x, flat (G2Answer p) (db x)) • ψ := rfl
  simp only [slices,ordinary_smul]
  exact QuantumExtract.weights (fun db => ordinary pr win db t ψ)

theorem uniform_mean (pr : Ietf.Primitives) (win : Bool) (t : Measured.Tree p X Z) (ψ : State Z) :
    run pr win t (uniformTable ψ) =
      Figure5MixtureSecurity.mean (PMF.uniformOfFintype (X → G2Answer p)) (fun h => fixed pr win h t ψ) := by
  rw [uniform_fixed]
  simp only [Figure5MixtureSecurity.mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,←Finset.mul_sum,div_eq_mul_inv]
  exact mul_comm _ _

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
