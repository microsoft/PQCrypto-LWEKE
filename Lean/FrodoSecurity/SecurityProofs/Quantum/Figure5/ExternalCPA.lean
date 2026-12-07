import SecurityProofs.Quantum.Figure5.ExternalPoint

/-! The reference PKE tester probes only external tagged reads. Each
simulator decapsulation acts as a private unitary between those probes. -/
namespace Frodo.Security.Figure5External
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractReply (Work Reg mode block Ket)
open Figure5ExtractSchedule (Instruction Schedule Family publicReads experiment)
open QuantumPuncture QROM QuantumChallengeCell 
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqCPA (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 300000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def reference (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) : Figure5ExtractMonitor.Family p (Wire p Z) :=
  fun pk c s g _ z f =>
    let C := A pk c s z (g pk)
    let ctx : Context p := ⟨pr,pk,g,f,fb,(c,s)⟩
    ⟨addr,layers ctx (.refl ℂ _) C.instructions,H ctx,emptyInit C.input,emptyInit_unit _ C.unit⟩

def tester (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) :=
  Figure5ExtractMonitor.tester (reference pr fb A)

/-- The compiler's private work wires start each decapsulation in their
designated ready subspace on the reference survivor trajectory. -/
def Fresh (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) : Prop :=
  ∀ (pk : Pub p) (m : Field p) (r : Seed p) (s : Salt p) (g : G₁ p) (z : Field p) (f : F p) (k : Field p),
    let c := (pke p pr).encrypt pk m r
    let C := A pk c s z (g pk)
    ready ⟨pr,pk,g,f,fb,(c,s)⟩ (Figure5ExtractMonitor.locus addr (m,k)) C.instructions (emptyInit C.input)

private theorem win_exp (pr : Ietf.Primitives) (fb : Field p) (A : Family p Z) (pk : Pub p)
    (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p) (a : Derive p) (y : Pair p) :
    Hybrid.win (experiment pr fb A pk c s z g f a y) =
      Figure5ExtractSchedule.score pr pk g f fb (c,s) (A pk c s z (g pk)) (conditioned a y (A pk c s z (g pk)).input) := by
  rw [Figure5ExtractSchedule.experiment_eq,Figure5ExtractCPA.WithAccess.win_operation,
    Figure5ExtractSchedule.attack,Figure5ExtractSchedule.compile_score]
  rfl

theorem single_target (pr : Ietf.Primitives) (keys : PMF (Pub p)) (fb : Field p) (A : Family p Z)
    (q : ℕ) (cap : ∀ pk c s z dig,publicReads (A pk c s z dig).instructions ≤ q) (fresh : Fresh pr fb A) :
    let game := Figure5ExtractGame.game pr keys (experiment pr fb A)
    |Hybrid.win (game true)-Hybrid.win (game false)| ≤ 2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((q:ℝ)*(seededAdv pr keys (tester pr fb A) + 4*(q:ℝ)/(Fintype.card (Field p):ℝ))) := by
  intro game
  apply Figure5ExtractGame.to_pke pr keys (experiment pr fb A) (reference pr fb A) q q
  · intro pk c s g _ z f
    simpa only [reference,layer_count] using cap pk c s z (g pk)
  · rintro ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨_,z,f⟩,k⟩
    let c := (pke p pr).encrypt pk m r
    let C := A pk c s z (g pk)
    have e := point pr pk g f m s (r,k) z fb C (fresh pk m r s g z f k)
    simp only [Figure5ExtractGame.branch,if_true,if_false,Bool.false_eq_true,win_exp]
    apply e.trans
    apply add_le_add_right
    apply mul_le_mul_of_nonneg_left _ (by norm_num)
    apply Real.sqrt_le_sqrt
    change (publicReads C.instructions:ℝ)*_ ≤ (q:ℝ)*_
    exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (cap pk c s z (g pk))) (Figure5ExtractMonitor.hit_nonneg ..)

/-- Amended Equation (4) with only the external read cap in both resource
positions. A positive upper bound may also be used for an empty schedule. -/
theorem amended (pr : Ietf.Primitives) (keys : PMF (Pub p)) (fb : Field p) (A : Family p Z)
    (b : Budget) (q : ℕ) (positive : 0<q) (cap : ∀ pk c s z dig, publicReads (A pk c s z dig).instructions ≤ q)
    (fresh : Fresh pr fb A) (depth : q≤b.depth) (queries : q≤b.totalQueries)
    (messages : (b.messages:ℕ)=Fintype.card (Field p)) :
    let game := Figure5ExtractGame.game pr keys (experiment pr fb A)
    |Hybrid.win (game true)-Hybrid.win (game false)| ≤ cpaBound b (seededAdv pr keys (tester pr fb A)) :=
  (single_target pr keys fb A q cap fresh).trans (Figure5ExtractArithmetic.positive p b q q _ _
    depth queries positive positive messages (mul_nonneg (by norm_num) (abs_nonneg _)) le_rfl)

end
end Frodo.Security.Figure5External
