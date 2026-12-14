import SecurityProofs.Quantum.RewindOnline
import SecurityProofs.Quantum.RewindFreshPlay
import SecurityProofs.Quantum.RewindParallel
import SecurityProofs.Quantum.RewindLanes
import SecurityProofs.Quantum.RewindLeftRight
import SecurityProofs.Quantum.RewindCompute
import SecurityProofs.Quantum.RewindOnlineExtract

/-! GHS multi-user IND-CPA with adaptive challenges and a fixed padded oracle schedule. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
open Rewind.Frame (Address Target undo tag)
open Serial (Call Basis Coins Table Input)
open Public (Encrypt)
open QuantumDecapInstrument.Sequence (Port)
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]
attribute [local instance 2000] Classical.typeDecidableEq

open Figure5MixtureSecurity Frodo SHAKEMatrix
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Public.uniform_product from SecurityProofs.Quantum.RewindIND
open private reorder from SecurityProofs.Quantum.RewindAverage
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix

namespace Adversary
variable {enc : Encrypt PK M R C} (A : Adversary Z J S K enc)

/-- Only the public keys and an independent random H table are chosen
up front. A challenge samples a fresh message and salt, and actually
reads the compressed G oracle. The argument z is the blank output. -/
def accept (keys : PMF (J → PK)) (z : R) (b : Bool) : ℝ :=
  mean keys fun pk => mean (flat (Table PK M C S K)) fun f =>
    (A.circuit pk).interact f b z [] A.blank (A.initial pk)

def advantage (keys : PMF (J → PK)) (z : R) :=
  |A.accept keys z true - A.accept keys z false| / 2

theorem accept_eq (keys : PMF (J → PK)) (z : R) (b : Bool) :
    A.accept keys z b =
      avg (Public.weight keys (flat (Coins J PK M C S K))) ((A.game z).value b) := by
  change _ = mean (Public.law keys (flat (Coins J PK M C S K))) ((A.game z).value b)
  rw [reorder]
  unfold accept
  simp only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]
  apply congrArg (mean keys)
  funext pk
  have eq (w : Coins J PK M C S K) :
      (mean (flat (J → M)) fun m => mean (flat (J → S)) fun s =>
        mean (flat (J → R)) fun r => (A.game z).value b ⟨pk,m,r,s,w⟩) =
      (A.controller pk w b).live pk z (A.initial pk) := by
    simp only [game,const_mean]
    erw [Public.uniform_product, Public.uniform_mean]
    exact Tree.online (A.safe pk w b _ le_rfl) pk z (A.initial pk)
  simp only [eq]
  rw [← SHAKEMatrix.flat_pair]
  simp only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]
  apply congrArg (mean _)
  funext f
  simp only [PMF.map, Function.comp_apply, Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]
  rw [Public.uniform_mean]
  exact ((A.circuit pk).live_keys f b z [] A.blank (A.initial pk)).symm

/-- The GHS per-branch statistical loss and half of the duplicate probability. -/
def overhead (J M S R : Type) [Fintype J] [Fintype M] [Fintype S] [Fintype R]
    (qG : ℕ) : ℝ :=
  let N := Fintype.card J
  let pairs : ℝ := (Fintype.card M : ℝ) * Fintype.card S
  Real.sqrt (N * (5 / (Fintype.card R:ℝ) + 4*qG / (pairs-N+1))) +
    (N.choose 2 : ℝ) / (2*pairs)

private theorem small (large : 4 ≤ Fintype.card R) : CellRead.weight R ≤ 1/2 := by
  have e : 2 ≤ Real.sqrt (Fintype.card R:ℝ) := by
    apply Real.le_sqrt_of_sq_le
    norm_num
    exact_mod_cast large
  unfold CellRead.weight
  rw [← one_div]
  exact one_div_le_one_div_of_le (by norm_num) e

private theorem overhead_eq (J M S R : Type) [Fintype J] [Fintype M] [Fintype S] [Fintype R]
    (qG : ℕ) :
    overhead J M S R qG =
    readCost (Fintype.card J) (CellRead.weight R) (Physical.density J M S qG) +
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 := by
  simp only [overhead, readCost, Physical.density, CellRead.weight, Fintype.card_prod,Nat.cast_mul,
    inv_pow, Real.sq_sqrt (Nat.cast_nonneg _)]
  congr 1
  · congr 1
    ring
  · ring

/-- A fixed serial schedule requires no grouping proof from the caller. -/
def serial : Batch.Grouping (Physical.compile A.physical) where
  groups pk s k c := ((A.physical pk s k c).body.compile).map fun o => [o]
  flatten pk s k c := by
    change (((A.physical pk s k c).body.compile).map fun o => [o]).flatten =
      (A.physical pk s k c).body.compile
    generalize (A.physical pk s k c).body.compile = ops
    induction ops <;> simp_all
  independent pk s k c f ops mem := by
    obtain ⟨o,_,rfl⟩ := List.mem_map.mp mem
    exact Batch.independent_single pk s f o

/-- Explicit PKE adversary. The public grouping determines the simulation
before the challenger draws its hidden bit or any encryption coins. -/
def reduction (B : Batch.Grouping (Physical.compile A.physical)) (mode : Public.Mode) :=
  Public.adversary B.simulation (flat (Coins J PK M C S K)) mode

variable {u c : ℕ} [NeZero u] [NeZero c]

/-- Adaptive multi-user eQROM reduction. The left side uses fresh
message, salt and key draws at the actual requests. The right side uses
the sequential left-or-right encryption oracle, c calls per user. -/
theorem adaptive (A : Adversary Z (Fin u × Fin c) S K enc) (keys : PMF (Fin u → PK))
    (z : R) (B : Batch.Grouping (Physical.compile A.physical))
    (qG q d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (gCount : ∀ pk, (A.circuit pk).gCount ≤ qG)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    A.advantage (Public.slotKeys c keys) z ≤ overhead (Fin u × Fin c) M S R qG +
      min (2*d*LeftRight.advantage keys enc (A.reduction B .once) +
            8*d*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M)
          (4*LeftRight.advantage keys enc (A.reduction B (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M) := by
  have reads := A.reads (Public.slotKeys c keys) z qG gCount
    (by simpa only [Fintype.card_prod,Fintype.card_fin] using fit) (small large)
  have counts pk s k ct := (A.count pk s k ct).trans_le (queries pk)
  have result := Physical.parallel_bridge (Public.slotKeys c keys) A.physical B q d L hL size
    counts depth (A.game z) _ reads
  unfold advantage
  rw [A.accept_eq,A.accept_eq,overhead_eq,add_assoc,← LeftRight.advantage_eq,
    ← LeftRight.advantage_eq]
  exact result

theorem sequential (A : Adversary Z (Fin u × Fin c) S K enc) (keys : PMF (Fin u → PK))
    (z : R) (qG q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (gCount : ∀ pk, (A.circuit pk).gCount ≤ qG)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    A.advantage (Public.slotKeys c keys) z ≤ overhead (Fin u × Fin c) M S R qG +
      min (2*q*LeftRight.advantage keys enc (A.reduction A.serial .once) +
            8*q*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M)
          (4*LeftRight.advantage keys enc (A.reduction A.serial (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M) := by
  apply adaptive A keys z A.serial qG q q L hL size queries gCount _ fit large
  intro pk s k ct
  simp only [serial,List.length_map,A.count]
  exact queries pk

end Adversary

end
end Frodo.Security.QuantumPuncture.Rewind.Online
