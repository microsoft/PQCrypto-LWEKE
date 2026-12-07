import SecurityProofs.Quantum.Figure5.QuantumParallelCPA

/-! A Figure 5 adversary may make batches of parallel queries before receiving
the challenge. The resulting quantum state, including its lane registers and
workspace, continues in a second circuit selected by the challenge. Both
phases and the encapsulation use one sampled serialized XOF. -/
namespace Frodo.Security.Figure5QuantumParallelPhases
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6000
set_option maxHeartbeats 750000

structure Prefix (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) where
  input : QuantumParallel.Space (Addr p) W lanes (width p)
  unit : ‖input‖ = 1
  steps : List (QuantumParallel.Step (Addr p) W lanes (width p))

structure Suffix (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) where
  steps : List (QuantumParallel.Step (Addr p) W lanes (width p))
  finalGate : Unitary (QuantumParallel.Basis (Addr p) W lanes (width p))
  accept : Finset (QuantumParallel.Basis (Addr p) W lanes (width p))

abbrev Before (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) := Pub p → Prefix p W lanes
abbrev After (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) :=
  Pub p → Body p → Salt p → Field p → Suffix p W lanes

variable {p : Profile} {W : Type} [Fintype W] {lanes : ℕ}

def joined (B : Before p W lanes) (A : After p W lanes) (pk : Pub p) (c : Body p)
    (s : Salt p) (z : Field p) : Figure5QuantumParallelMonitor.Circuit p W lanes :=
  let first := B pk
  let last := A pk c s z
  ⟨first.input, first.unit, first.steps ++ last.steps, last.finalGate, last.accept⟩

private theorem execute_append (H : Addr p → Word (width p))
    (before after : List (QuantumParallel.Step (Addr p) W lanes (width p)))
    (ψ : QuantumParallel.Space (Addr p) W lanes (width p)) :
    QuantumParallel.execute H (before ++ after) ψ =
      QuantumParallel.execute H after (QuantumParallel.execute H before ψ) := by
  induction before generalizing ψ with
  | nil => rfl
  | cons step steps ih => exact ih _

theorem calls_append (before after : List (QuantumParallel.Step (Addr p) W lanes (width p))) :
    QuantumParallel.calls (before ++ after) = QuantumParallel.calls before + QuantumParallel.calls after := by
  induction before with
  | nil => simp [QuantumParallel.calls]
  | cons step steps ih => simp only [List.cons_append,QuantumParallel.calls,ih,Nat.add_assoc]

private def receive (A : Suffix p W lanes) (ψ : QuantumParallel.Space (Addr p) W lanes (width p))
    (hψ : ‖ψ‖ = 1) : Figure5QuantumParallelMonitor.Circuit p W lanes :=
  ⟨ψ,hψ,A.steps,A.finalGate,A.accept⟩

private theorem joined_readout (B : Before p W lanes) (A : After p W lanes) (pk : Pub p) (c : Body p)
    (s : Salt p) (z : Field p) (H : Addr p → Word (width p)) :
    Figure5QuantumParallelCPA.readout (joined B A pk c s z) H =
      Figure5QuantumParallelCPA.readout (receive (A pk c s z) (QuantumParallel.execute H (B pk).steps (B pk).input)
        ((Figure5QuantumParallelCPA.norm_execute ..).trans (B pk).unit)) H := by
  simp only [Figure5QuantumParallelCPA.readout, Figure5QuantumParallelMonitor.score, joined, receive, execute_append]

def game (base : Ietf.Primitives) (keys : PMF (Pub p)) (B : Before p W lanes)
    (A : After p W lanes) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (flat (Raw p)).bind fun t =>
    let w := restrictions p t
    let H := oracle p w.1 w.2.1 w.2.2
    let ψ := QuantumParallel.execute H (B pk).steps (B pk).input
    let normalized : ‖ψ‖ = 1 := (Figure5QuantumParallelCPA.norm_execute ..).trans (B pk).unit
    (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
      let e := encaps p base w.1 w.2.1 w.2.2 pk m s
      let finish := fun z => Figure5QuantumParallelCPA.readout (receive (A pk e.1.1 s z) ψ normalized) H
      if b then finish e.2 else (flat (Field p)).bind finish

/-- Equality of the complete output laws, including the no-query and empty-mask cases. -/
theorem game_eq (base : Ietf.Primitives) (keys : PMF (Pub p)) (B : Before p W lanes)
    (A : After p W lanes) (b : Bool) :
    game base keys B A b =
      Figure5QuantumMonitorGame.game base keys (Figure5QuantumParallelCPA.measure (joined B A)) b := by
  simp only [game, Figure5QuantumMonitorGame.game, Figure5QuantumParallelCPA.measure, joined_readout]

/-- Each stage may adapt its schedule to its classical input. Every active
lane is counted, while an entire batch costs one layer of depth. -/
theorem two_stage (base : Ietf.Primitives) (keys : PMF (Pub p)) (B : Before p W lanes)
    (A : After p W lanes) (d Q : ℕ)
    (depth : ∀ pk c s z, (B pk).steps.length + (A pk c s z).steps.length ≤ d)
    (queries : ∀ pk c s z, QuantumParallel.calls (B pk).steps + QuantumParallel.calls (A pk c s z).steps ≤ Q) :
    |Hybrid.win (game base keys B A true) - Hybrid.win (game base keys B A false)| ≤
      2 * Real.sqrt ((d : ℝ) * (seededAdv base keys (Figure5QuantumParallelCPA.pkeTester (joined B A)) +
        4 * (Q : ℝ) / (Fintype.card (Field p) : ℝ))) := by
  rw [game_eq,game_eq]
  apply Figure5QuantumParallelCPA.single_target
  · simpa only [joined,List.length_append] using depth
  · simpa only [joined,calls_append] using queries

/-- The amended Eq. (4) for one user and one challenge across both phases. -/
theorem amended (base : Ietf.Primitives) (keys : PMF (Pub p)) (B : Before p W lanes)
    (A : After p W lanes) (b : QROM.Budget)
    (depth : ∀ pk c s z, (B pk).steps.length + (A pk c s z).steps.length ≤ b.depth)
    (queries : ∀ pk c s z, QuantumParallel.calls (B pk).steps + QuantumParallel.calls (A pk c s z).steps ≤ b.totalQueries)
    (messages : (b.messages : ℕ) = Fintype.card (Field p)) :
    |Hybrid.win (game base keys B A true) - Hybrid.win (game base keys B A false)| ≤
      QROM.cpaBound b (seededAdv base keys (Figure5QuantumParallelCPA.pkeTester (joined B A))) := by
  rw [game_eq,game_eq]
  apply Figure5QuantumParallelCPA.amended _ _ _ _ _ _ messages
  · simpa only [joined,List.length_append] using depth
  · simpa only [joined,calls_append] using queries

end
end Frodo.Security.Figure5QuantumParallelPhases
