import SecurityProofs.Quantum.Figure5.QuantumParallelMonitor
import SecurityProofs.Quantum.Figure5.QuantumMonitorGame

/-! Equation (4) for one Frodo user and one challenge with parallel coherent
queries to the serialized Figure 5 transform. Depth counts query layers and
the total query count charges each active lane in each layer. -/
namespace Frodo.Security.Figure5QuantumParallelCPA
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open Figure5QuantumParallelMonitor (Circuit score hit)
open Figure5QuantumMonitorIND (Obs Valid tester)
open Figure5QuantumMonitorGame (game Measurement)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 750000
set_option maxRecDepth 6000

abbrev Attack (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) :=
  Pub p → Body p → Salt p → Field p → Figure5QuantumParallelMonitor.Circuit p W lanes

variable {p : Profile} {W : Type} [Fintype W] {lanes : ℕ}

theorem norm_execute (H : Addr p → QROM.Word (width p))
    (steps : List (QuantumParallel.Step (Addr p) W lanes (width p)))
    (v : QuantumParallel.Space (Addr p) W lanes (width p)) :
    ‖QuantumParallel.execute H steps v‖ = ‖v‖ := by
  induction steps generalizing v with
  | nil => rfl
  | cons x xs ih => simp only [QuantumParallel.execute,ih,LinearIsometryEquiv.norm_map]

def readout (C : Figure5QuantumParallelMonitor.Circuit p W lanes) (H : Addr p → QROM.Word (width p)) : PMF Bool :=
  PMF.bernoulliENNReal (ENNReal.ofReal (Figure5QuantumParallelMonitor.score C H)) (by
    rw [←ENNReal.ofReal_one]
    apply ENNReal.ofReal_le_ofReal
    exact QROM.acceptMass_le_one _ _ (by rw [LinearIsometryEquiv.norm_map,norm_execute,C.unit]))

@[simp] theorem win_readout (C : Figure5QuantumParallelMonitor.Circuit p W lanes) (H : Addr p → QROM.Word (width p)) :
    Hybrid.win (readout C H) = Figure5QuantumParallelMonitor.score C H :=
  ENNReal.toReal_ofReal (QROM.acceptMass_nonneg _ _)

def measure (A : Attack p W lanes) : Measurement p :=
  fun pk c s z g h f => readout (A pk c s z) (Figure5QuantumCPA.oracle p g h f)

def monitor (A : Attack p W lanes) : Obs p :=
  fun pk c s g h z f m k => hit (A pk c s z) (Figure5QuantumCPA.oracle p g h f) m k

theorem valid (A : Attack p W lanes) : Valid (monitor A) :=
  fun _ _ _ _ _ _ _ _ _ => ⟨Figure5QuantumParallelMonitor.hit_nonneg ..,Figure5QuantumParallelMonitor.hit_le_one ..⟩

def pkeTester (A : Attack p W lanes) := tester (monitor A) (valid A)

/-- The distinguisher may choose its parallel circuit as a function of the
public challenge; all branches respect the two schedule caps. -/
theorem single_target (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W lanes) (d Q : ℕ)
    (depth : ∀ pk c s z, (A pk c s z).steps.length ≤ d)
    (queries : ∀ pk c s z, QuantumParallel.calls (A pk c s z).steps ≤ Q) :
    |Hybrid.win (game base keys (measure A) true) - Hybrid.win (game base keys (measure A) false)| ≤
      2*Real.sqrt ((d:ℝ)*(seededAdv base keys (pkeTester A) + 4*(Q:ℝ)/(Fintype.card (Field p):ℝ))) := by
  apply Figure5QuantumMonitorGame.advantage base keys (measure A) (monitor A) (valid A)
  · rintro ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
    let c := (pke p base).encrypt pk m r
    let C := A pk c s z
    have hp := Figure5QuantumParallelMonitor.point C g h f pk c s m r k z
    dsimp only [Figure5QuantumMonitorGame.branch,Figure5QuantumMonitorIND.atChallenge,measure,monitor,if_true,Bool.false_eq_true,if_false]
    rw [win_readout,win_readout]
    exact hp.trans (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_right
      (Nat.cast_le.mpr (depth pk c s z)) (Figure5QuantumParallelMonitor.hit_nonneg ..))) (by norm_num))
  · intro pk c s g h z f
    apply (Figure5QuantumParallelMonitor.blind (A pk c s z) (Figure5QuantumCPA.oracle p g h f)).trans
    gcongr
    exact queries pk c s z

/-- The CPA component of amended Theorem 2 for the single-challenge game. -/
theorem amended (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W lanes) (b : QROM.Budget)
    (depth : ∀ pk c s z, (A pk c s z).steps.length ≤ b.depth)
    (queries : ∀ pk c s z, QuantumParallel.calls (A pk c s z).steps ≤ b.totalQueries)
    (messages : (b.messages : ℕ) = Fintype.card (Field p)) :
    |Hybrid.win (game base keys (measure A) true) - Hybrid.win (game base keys (measure A) false)| ≤
      QROM.cpaBound b (seededAdv base keys (pkeTester A)) := by
  apply (single_target base keys A b.depth b.totalQueries depth queries).trans
  apply QROM.singleTarget_cpaBound b _ _ _ _ _ le_rfl le_rfl messages _ le_rfl
  rw [seeded_gap]; exact abs_nonneg _

end
end Frodo.Security.Figure5QuantumParallelCPA
