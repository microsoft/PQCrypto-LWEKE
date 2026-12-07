import SecurityProofs.Quantum.Figure5.SimAddressClock
import SecurityProofs.Quantum.AddressEnumeration
import SecurityProofs.Quantum.AlignedDatabase
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.TerminalInspection

/-! Local simulation-clock bridge, abstract in the workspace type. The
original simulator remains in charge of every continuing decapsulation. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock.DecapBridge
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumExtract (G2Answer)
open QuantumParallel.Shared QROM
open Figure5MeasuredCompiler (changeDB change_twice_ket)
open SimFactor.AddressRecovery (simStage simFinal simFinal_serialized label0 label1 labels)
open Figure5SharedExpansion (RefTree K)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 400000
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq

variable {p : Profile} {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]

/-- The ordinary-coordinate image of the simulator's two-stage aligned
continuation. Work at generic `X,Z` to avoid reducing a concrete lane basis. -/
theorem continue_basis (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    changeDB (SimFactor.postHash [] pr r r.hashF t k (SimFactor.privateProjection pr r v t)) =
      Measured.branch .sim pr r (changeDB v) t k := by
  have no : ¬ SimFactor.installedHit ([] : List (X × G2Answer p)) t := by simp [SimFactor.installedHit]
  rw [SimFactor.postHash_off_installed (Z:=Z) [] pr r r.hashF t k no,change_twice_ket]
  have e : Measured.setFinal r r.hashF = r := by cases r; rfl
  conv_rhs => rw [← e]
  ext ⟨z,db⟩
  rw [SimFactor.maskDB_at,Measured.branch_sim_final]
  by_cases h : k = r.hashF (Measured.simInput pr r t db) <;>
    simp [h,SimFactor.privateProjection]

variable [LinearOrder (Derive p)]
local notation "B" => Z × DB (Derive p) (Pair p)
local notation "V" => K p Z

private def derivMark (E : Finset (Addr p)) : Derive p → Bool :=
  fun a => decide ((.inr (.inl a) : Addr p) ∈ E)
private def rawMark (E : Finset (Addr p)) : List Bool → Bool :=
  fun a => decide (a ∈ E.image (serialized p))

def stop (r : Request p (Derive p)) (E : Finset (Addr p)) (no yes : Field p) (i : Fin 2) : RefTree p Z :=
  if i.val = 0 then Figure5SharedExpansion.inspectG2 r (derivMark E)
  else Figure5SharedExpansion.inspectF r (rawMark E) no yes

theorem stop_fits (r : Request p (Derive p)) (E : Finset (Addr p)) (no yes : Field p) (i : Fin 2)
    (a d : ℕ) : Figure5SharedExpansion.Fits (stop (Z:=Z) r E no yes i) a d ↔ 0<a ∧ 0<d := by
  unfold stop
  split <;> exact Iff.rfl

private theorem encoded_final (pr : Ietf.Primitives) (r : Request p (Derive p))
    (E : Finset (Addr p)) (t : Option (Derive p)) (db : DB (Derive p) (Pair p)) :
    rawMark E (Measured.simInput pr r t db) = true ↔ (.inr (.inr (simFinal pr r t db)) : Addr p) ∈ E := by
  unfold rawMark
  rw [decide_eq_true_eq,←simFinal_serialized]
  constructor
  · rintro h
    obtain ⟨a,ha,h⟩ := Finset.mem_image.mp h
    rwa [←serialized_injective p h]
  · exact Finset.mem_image_of_mem _

open private Figure5SharedExpansion.accept_inspect
  from SecurityProofs.Quantum.Figure5.ExpansionTransfer.TerminalInspection

/-- Match both stopped positions on an ordinary input ket. The stage's private
projector has already moved the input to this coordinate system. -/
theorem stop_ordinary (pr : Ietf.Primitives) (r : Request p (Derive p)) (E : Finset (Addr p))
    (no yes : Field p) (hne : no ≠ yes) (i : Fin 2) (v : V) :
    Figure5SharedExpansion.run pr (stop r E no yes i) v =
      ∑ t : Option (Derive p), @AddressClock.labelMass B (Addr p) inferInstance E (labels (Z:=Z) pr r t i)
        (Measured.projected (X:=Derive p) (Z:=Z) pr r v t) := by
  have iz : i = 0 ∨ i = 1 := by
    have hi := i.isLt
    by_cases h : i.val = 0
    · exact Or.inl (Fin.ext h)
    · exact Or.inr (Fin.ext (by change i.val = 1; omega))
  rcases iz with rfl | rfl
  · have hz : stop (Z:=Z) r E no yes 0 = Figure5SharedExpansion.inspectG2 r (derivMark E) := by
      unfold stop; exact if_pos rfl
    rw [hz,Figure5SharedExpansion.inspectG2_eq]
    apply Finset.sum_congr rfl; intro t _
    rw [←Figure5SharedExpansion.accept_inspect (Z:=Z)]
    apply congrArg (fun M : Finset B => QROM.acceptMass M (Measured.projected (Z:=Z) pr r v t))
    ext b
    cases t with
    | none => simp [Figure5SharedExpansion.inspectEvent,labels,label0,AddressClock.accepts]
    | some a =>
      by_cases h : (.inr (.inl a) : Addr p) ∈ E <;>
        simp [Figure5SharedExpansion.inspectEvent,derivMark,labels,label0,AddressClock.accepts,h]
  · have h₁ : stop (Z:=Z) r E no yes 1 = Figure5SharedExpansion.inspectF r (rawMark E) no yes := by
      unfold stop; exact if_neg (by decide)
    rw [h₁,Figure5SharedExpansion.inspectF_eq _ _ _ _ _ hne]
    apply Finset.sum_congr rfl; intro t _
    unfold AddressClock.labelMass
    apply congrArg (fun M : Finset B => QROM.acceptMass M (Measured.projected (Z:=Z) pr r v t))
    ext b
    simp only [Finset.mem_filter,Finset.mem_univ,true_and,SimFactor.AddressRecovery.labels_one,label1,AddressClock.accepts]
    constructor
    · intro h
      exact Finset.mem_filter.mpr ⟨Finset.mem_univ _,(encoded_final pr r E t b.2).mp h⟩
    · intro h
      exact (encoded_final pr r E t b.2).mpr (Finset.mem_filter.mp h).2

/-- The same score on a compressed clock input, after the actual private
projection and without modifying any continuing simulator branch. -/
theorem decap_stop_eq (pr : Ietf.Primitives) (r : Request p (Derive p)) (E : Finset (Addr p))
    (no yes : Field p) (hne : no ≠ yes) (i : Fin 2) (v : V) :
    Figure5SharedExpansion.run pr (stop r E no yes i) (changeDB v) =
      ∑ t : Option (Derive p), @AddressClock.labelMass B (Addr p) inferInstance E (labels (Z:=Z) pr r t i)
        (SimFactor.privateProjection (X:=Derive p) (Z:=Z) pr r v t) :=
  stop_ordinary pr r E no yes hne i (changeDB v)

/-- No score depends on the choice of enumeration of the tensor basis. -/
theorem labelMass_enumerate {I A : Type} (i j : Fintype I) (E : Finset A) (L : I → Option A)
    (v : @State I i) : @AddressClock.labelMass I A i E L v = @AddressClock.labelMass I A j E L v := by
  cases Subsingleton.elim i j; rfl

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock.DecapBridge
