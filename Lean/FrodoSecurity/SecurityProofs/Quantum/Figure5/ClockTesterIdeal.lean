import SecurityProofs.Quantum.Figure5.ClockTesterInputs
import SecurityProofs.Quantum.Figure5.ClockSeededBlind

/-! The named mixed seeded tester is the same clock used by the ideal
blinding lemma, including its type, transcript and uniform stop. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5Expansion Figure5MixtureSecurity
open Figure5SharedExpansion
open Figure5MultiParallelCPA (MultiSecrets multiMarked)
open Figure5SharedRows.Seeded (event publicDesigns encLabels pub cts KeyDesign EncLabels)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2100] bankDerive
attribute [local instance 2000] bankDB
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5SharedExpansion.seededKernel_true from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedSeeded
open private Figure5SharedExpansion.mean_comm from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}

def mixedClockTest (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (hidden : MultiSecrets p u cap) (no yes : Field p)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) (realK realE : Bool) : PMF Bool :=
  letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
  (SHAKEMatrix.flat (Fin (2*Q+2*d))).bind fun i =>
    let R := referenceFor E slots A (fun _ => multiMarked p E.salts hidden) i.val no yes D Q d ok
    event base E.matrixCoin (fun j => (slots j).1) (fun j => hidden.1 (slots j))
      (seededKernel R base) realK realE

private theorem mean_swap_cond {I J K : Type} [Fintype I] [Fintype J] [Fintype K]
    (ν : PMF I) (μ : PMF J) (ρ : J → PMF K) (s : I → J → K → ℝ) :
    mean ν (fun i => mean μ (fun j => mean (ρ j) (s i j))) =
    mean μ (fun j => mean (ρ j) (fun k => mean ν (fun i => s i j k))) := by
  rw [Figure5SharedExpansion.mean_comm ν μ]
  apply congrArg (mean μ); funext j
  exact Figure5SharedExpansion.mean_comm ν (ρ j) _

/-- Exact ideal probability of the compiled test, expressed via a mark-blind
clock over the independent public view and the independently drawn table. -/
theorem mixedClockTest_ideal (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (hidden : MultiSecrets p u cap) (no yes : Field p) (neq : no ≠ yes)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) :
    Hybrid.win (mixedClockTest E slots A hidden no yes D Q d ok pos base false false) =
      mean (tableLaw p) (fun T => Hybrid.win (event base E.matrixCoin (fun j => (slots j).1)
        (fun j => hidden.1 (slots j))
        (fun pk ct => Figure5ClockBlind.terminalTest
          (clockFor A (E.publication slots (pk,ct)) (primitives p base T) D Q d ok)
          (multiMarked p E.salts hidden) pos) false false)) := by
  letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
  let μ := SHAKEMatrix.flat (Fin (2*Q+2*d))
  let recv := fun j => (slots j).1
  let msg := fun j => hidden.1 (slots j)
  let M : PublicView p u N → Finset (Addr p) := fun _ => multiMarked p E.salts hidden
  let R := fun i : Fin (2*Q+2*d) => referenceFor E slots A M i.val no yes D Q d ok
  let Ξ := publicDesigns (p:=p) base E.matrixCoin false
  let ρ := fun (X : Fin u → KeyDesign p) => encLabels (p:=p) recv X false
  let view := fun (X : Fin u → KeyDesign p) (rs : Fin N → EncLabels p) => (pub base E.matrixCoin X,cts base msg rs)
  let F := fun (T : Table p) (x : PublicView p u N) => (clockFor A (E.publication slots x) (primitives p base T) D Q d ok).success (M x)
  have main (i : Fin (2*Q+2*d)) :
      Hybrid.win (event base E.matrixCoin recv msg (seededKernel (R i) base) false false) =
      mean Ξ (fun X => mean (ρ X) (fun rs => mean (tableLaw p) (fun T => (R i).eval base T (view X rs)))) := by
    simp only [event,Hybrid.win,Figure5QuantumCPA.atom_bind]
    apply congrArg (mean Ξ); funext X
    apply congrArg (mean (ρ X)); funext rs
    exact Figure5SharedExpansion.seededKernel_true (R i) base _ _
  have H (T : Table p) : Hybrid.win (event base E.matrixCoin recv msg
      (fun pk ct => Figure5ClockBlind.terminalTest (clockFor A (E.publication slots (pk,ct)) (primitives p base T)
        D Q d ok) (M (pk,ct)) pos) false false) = mean Ξ (fun X => mean (ρ X) fun rs => F T (view X rs)) := by
    simp only [event,Hybrid.win,Figure5QuantumCPA.atom_bind]
    apply congrArg (mean Ξ); funext X
    apply congrArg (mean (ρ X)); funext rs
    exact Figure5ClockBlind.terminalTest_win _ _ pos
  change Hybrid.win (μ.bind (fun i => event base E.matrixCoin recv msg (seededKernel (R i) base) false false)) =
    mean (tableLaw p) (fun T => Hybrid.win (event base E.matrixCoin recv msg
      (fun pk ct => Figure5ClockBlind.terminalTest (clockFor A (E.publication slots (pk,ct)) (primitives p base T)
        D Q d ok) (M (pk,ct)) pos) false false))
  rw [show Hybrid.win (μ.bind (fun i => event base E.matrixCoin recv msg (seededKernel (R i) base) false false)) =
      mean μ (fun i => Hybrid.win (event base E.matrixCoin recv msg (seededKernel (R i) base) false false)) by
    simp only [Hybrid.win,Figure5QuantumCPA.atom_bind]]
  simp only [main,H]
  rw [mean_swap_cond μ Ξ ρ]
  rw [mean_swap_cond (tableLaw p) Ξ ρ]
  apply congrArg (mean Ξ); funext X
  apply congrArg (mean (ρ X)); funext rs
  rw [Figure5SharedExpansion.mean_comm μ (tableLaw p)]
  apply congrArg (mean (tableLaw p)); funext T
  exact (public_clock_reference E slots A M no yes neq D Q d ok pos base T (view X rs)).symm

/-- Exact ideal score of the compiled, mixed testers. Salt tails are charged
under the unconditioned law; neither key nor row randomness is conditioned
on the marks. -/
theorem mixedClockTest_ideal_mean (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (no yes : Field p) (neq : no ≠ yes) (η : ℕ)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) :
    mean (SHAKEMatrix.flat (Slot u cap → Salt p)) (fun salts =>
      mean (SHAKEMatrix.flat (MultiSecrets p u cap)) (fun hidden =>
        Hybrid.win (mixedClockTest {E with salts} slots A hidden no yes D Q d ok pos base false false))) ≤
      (η:ℝ)/Fintype.card (Field p) +
        (((u*cap).choose (η+1):ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η := by
  let μ := SHAKEMatrix.flat (Slot u cap → Salt p)
  let ν := SHAKEMatrix.flat (MultiSecrets p u cap)
  let ev := fun (salts : Slot u cap → Salt p) (hidden : MultiSecrets p u cap) (T : Table p) =>
    Hybrid.win (event base E.matrixCoin (fun j => (slots j).1) (fun j => hidden.1 (slots j))
      (fun pk ct => Figure5ClockBlind.terminalTest
        (clockFor A (({E with salts} : ClockCoins p u cap).publication slots (pk,ct)) (primitives p base T) D Q d ok)
        (multiMarked p salts hidden) pos) false false)
  simp only [mixedClockTest_ideal _ slots A _ no yes neq D Q d ok pos base]
  change mean μ (fun salts => mean ν (fun hidden => mean (tableLaw p) (ev salts hidden))) ≤ _
  have reindex := (mean_swap_cond (tableLaw p) μ (fun _ => ν) (fun T s h => ev s h T)).symm
  rw [reindex]
  exact (mean_mono (tableLaw p) (fun T _ => Figure5ClockBlind.ideal_recovery_mean base E.matrixCoin
    (fun j => (slots j).1) (fun h j => h.1 (slots j)) η pos
    (fun salts pk ct => clockFor A (({E with salts} : ClockCoins p u cap).publication slots (pk,ct))
      (primitives p base T) D Q d ok))).trans_eq (const_mean (tableLaw p) _)

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
