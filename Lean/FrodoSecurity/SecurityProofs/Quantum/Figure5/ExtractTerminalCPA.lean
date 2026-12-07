import SecurityProofs.Quantum.Figure5.ExtractTerminal
import SecurityProofs.Quantum.Figure5.ExtractPinned
import SecurityProofs.Quantum.Figure5.MeasuredCCA

/-! Eq. (4) for an actual measured post-challenge simulator with one legal
request, an arbitrary coherent visible input, and a reply-dependent public
decision. The private random table is conditioned at the honest challenge
input before the request. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractPoint Figure5ExtractReply QROM QuantumPuncture QuantumDecapInstrument
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqTerminalCPA (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

structure ResponseTest (p : Profile) (Z : Type) [Fintype Z] (ch : Cipher p) where
  ct : Cipher p
  legal : ct≠ch
  visible : Field p → Finset Z

abbrev ResponseFamily (p : Profile) (Z : Type) [Fintype Z] :=
  (pk : Pub p) → (c : Body p) → (s : Salt p) → Field p → Field p → ResponseTest p Z (c,s)

def finalSchedule (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z) :
    Family p Z := fun pk c s z dig =>
  let t := A pk c s z dig
  ⟨cleanInput pk (ψ pk),(cleanInput_norm pk _).trans (unit pk),[.decap (fun _ => t.ct)],accepted pk t.visible⟩

private theorem typed_f (f : F p) : typedF p (Figure5MeasuredCCA.rawFinal p f) = f := by
  funext ⟨c,s,k⟩
  exact Figure5MeasuredCCA.raw_at f (c,s,k)

/-- The QROM experiment's conditional score is the measured simulator,
on the pinned ordinary table and the same supplied F. -/
theorem pinned_terminal (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (f : F p) (fb : Field p) (c : Body p) (s : Salt p) (z : Field p)
    (a : Derive p) (y : Pair p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z) :
    let t := A pk c s z (g pk)
    let prog := finalSchedule ψ unit A pk c s z (g pk)
    let r := wireRequest p pk sk (g pk) fb t.ct (Figure5MeasuredCCA.rawFinal p f)
    Figure5ExtractSchedule.score pr pk g f fb (c,s) prog (QuantumChallengeCell.conditioned a y prog.input) =
      Measured.run .sim pr (terminal r t.visible) (pinned a y (ψ pk)) := by
  intro t prog r
  change acceptMass _ (block pr pk g f fb (c,s) (fun _ => t.ct)
    (QuantumChallengeCell.conditioned a y (cleanInput pk (ψ pk))))=_
  rw [conditioned_cleanInput]
  have e := terminal_block pr pk sk g (Figure5MeasuredCCA.rawFinal p f) fb (c,s) t.ct t.legal t.visible (pinned a y (ψ pk))
  rw [typed_f] at e
  exact e

def measuredExperiment (pr : Ietf.Primitives) (sk : Pub p → Algebraic.Mat p.d p.n 8)
    (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z) :
    Figure5ExtractGame.Experiment p Bool := fun pk c s z g f a y =>
  let t := A pk c s z (g pk)
  let r := wireRequest p pk (sk pk) (g pk) fb t.ct (Figure5MeasuredCCA.rawFinal p f)
  PMF.bernoulliENNReal (ENNReal.ofReal (Measured.run .sim pr (terminal r t.visible) (pinned a y (ψ pk)))) (by
    rw [←pinned_terminal pr pk (sk pk) g f fb c s z a y ψ unit A,←compile_score,←ENNReal.ofReal_one]
    exact ENNReal.ofReal_le_ofReal (scoreWith_mem _ _ _ _ _ _ _ _
      (QuantumChallengeCell.conditioned_unit a y _ ((finalSchedule ψ unit A pk c s z (g pk)).unit))).2)

theorem measured_eq (pr : Ietf.Primitives) (sk : Pub p → Algebraic.Mat p.d p.n 8)
    (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z) :
    measuredExperiment pr sk fb ψ unit A=experiment pr fb (finalSchedule ψ unit A) := by
  funext pk c s z g f a y
  simp only [measuredExperiment,experiment]
  congr 1
  exact congrArg ENNReal.ofReal (pinned_terminal pr pk (sk pk) g f fb c s z a y ψ unit A).symm

/-- The measured acceptance probability itself enters the premise-free
simulation-to-PKE comparison, with three public calls. -/
theorem terminal_amended (pr : Ietf.Primitives) (keys : PMF (Pub p)) (sk : Pub p → Algebraic.Mat p.d p.n 8)
    (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z)
    (b : Budget) (depth : 3≤b.depth) (queries : 3≤b.totalQueries)
    (messages : (b.messages:ℕ)=Fintype.card (Field p)) :
    let game := Figure5ExtractGame.game pr keys (measuredExperiment pr sk fb ψ unit A)
    let B := Figure5ExtractCPA.WithAccess.tester (Figure5ExtractFlag.access mode) pr
      (attack pr fb (finalSchedule ψ unit A))
    |Hybrid.win (game true)-Hybrid.win (game false)| ≤ cpaBound b (seededAdv pr keys B) := by
  rw [measured_eq]
  exact amended pr keys fb (finalSchedule ψ unit A) b 0 1 (fun _ _ _ _ _ => le_rfl)
    (fun _ _ _ _ _ => le_rfl) depth queries messages

end
end Frodo.Security.Figure5ExtractSchedule
