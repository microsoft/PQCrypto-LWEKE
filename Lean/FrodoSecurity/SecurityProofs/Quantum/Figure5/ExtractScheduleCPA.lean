import SecurityProofs.Quantum.Figure5.ExtractSchedule

/-! Reduction of directly evaluated challenge-first schedules to an explicit
seeded-PKE distinguisher. The cost is the actual number of tagged calls. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractPoint Figure5ExtractReply QROM QuantumPuncture QuantumChallengeCell
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqCPA (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Family (p : Profile) (Z : Type) [Fintype Z] :=
  Pub p → Body p → Salt p → Field p → Field p → Schedule p Z

def attack (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) : Figure5ExtractCPA.DigestAttack p (Work p Z × Bool) :=
  fun pk c s z dig => circuit pr pk dig fb (c,s) (A pk c s z dig)

def experiment (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) : Figure5ExtractGame.Experiment p Bool :=
  fun pk c s z g f a y =>
    let prog := A pk c s z (g pk)
    let v := conditioned a y prog.input
    PMF.bernoulliENNReal (ENNReal.ofReal (Figure5ExtractSchedule.score pr pk g f fb (c,s) prog v)) (by
      rw [←compile_score,←ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (scoreWith_mem _ _ _ _ _ _ _ _ (conditioned_unit a y _ prog.unit)).2)

theorem experiment_eq (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) :
    experiment pr fb A = Figure5ExtractCPA.WithAccess.operation (Figure5ExtractFlag.access mode) pr (attack pr fb A) := by
  funext pk c s z g f a y
  simp only [experiment,Figure5ExtractCPA.WithAccess.operation,attack,circuit,compile_score]
  congr 1
  exact congrArg ENNReal.ofReal (compile_score pr pk g f fb (c,s) (A pk c s z (g pk)) _).symm

/-- Eq. (4) for an operational schedule with arbitrary visible controls and
target-controlled response blocks. Each public query counts once and each
response block counts three times. -/
theorem amended (pr : Ietf.Primitives) (keys : PMF (Pub p)) (fb : Field p) (A : Family p Z)
    (b : Budget) (q d : ℕ) (publicCap : ∀ pk c s z dig, publicReads (A pk c s z dig).instructions ≤ q)
    (decapCap : ∀ pk c s z dig, decaps (A pk c s z dig).instructions ≤ d)
    (depth : q+3*d ≤ b.depth) (queries : q+3*d ≤ b.totalQueries)
    (messages : (b.messages:ℕ)=Fintype.card (Field p)) :
    let game := Figure5ExtractGame.game pr keys (experiment pr fb A)
    let B := Figure5ExtractCPA.WithAccess.tester (Figure5ExtractFlag.access mode) pr (attack pr fb A)
    |Hybrid.win (game true)-Hybrid.win (game false)| ≤ cpaBound b (seededAdv pr keys B) := by
  rw [experiment_eq]
  have bound pk c s z dig : ((attack pr fb A) pk c s z dig).steps.length ≤ q+3*d := by
    rw [attack,circuit,count];gcongr <;> first | apply publicCap | apply decapCap
  exact Figure5ExtractCPA.WithAccess.amended _ _ _ _ _ (fun _ _ _ _ _ => (bound ..).trans depth)
    (fun _ _ _ _ _ => (bound ..).trans queries) messages

end
end Frodo.Security.Figure5ExtractSchedule
