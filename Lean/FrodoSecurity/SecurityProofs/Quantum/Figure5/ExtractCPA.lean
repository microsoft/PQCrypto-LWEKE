import SecurityProofs.Quantum.Figure5.ExtractArithmetic
import SecurityProofs.Quantum.Figure5.ExtractGame
import SecurityProofs.Quantum.Figure5.ExtractPoint
import SecurityProofs.Quantum.ChallengeRead

/-! One public-key reduction for challenge-first circuits with a compressed
derivation oracle. The attacker chooses its circuit from the public output
of encapsulation alone. Its extraction gates enforce challenge refusal. -/
namespace Frodo.Security.Figure5ExtractCPA
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity
open Figure5ExtractPoint Figure5ExtractQuery QuantumChallengeCell QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 850000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)]

abbrev Attack (p : Profile) (W : Type) [Fintype W] :=
  Pub p → Body p → Salt p → Field p → Figure5ExtractPoint.Circuit p W

/-- A reduction may use the cached digest of the public key. -/
abbrev DigestAttack (p : Profile) (W : Type) [Fintype W] :=
  Pub p → Body p → Salt p → Field p → Field p → Figure5ExtractPoint.Circuit p W

namespace WithAccess

private theorem score_zeroWith (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (pk : Pub p)
    (ct : Figure5ExtractGates.Cipher p) (g : G₁ p) (f f' : F p) (C : Figure5ExtractPoint.Circuit p W)
    (v : QuantumPuncture.State (Basis p W)) (empty : C.steps.length=0) :
    scoreWith O base pk ct g f' C v = scoreWith O base pk ct g f C v := by
  simp only [scoreWith,gates,List.length_eq_zero_iff.mp empty,List.map_nil,execute]

def operation (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (A : DigestAttack p W) : Figure5ExtractGame.Experiment p Bool :=
  fun pk c s z g f a y =>
    let C := A pk c s z (g pk)
    let v := conditioned a y C.input
    PMF.bernoulliENNReal (ENNReal.ofReal (scoreWith O base pk (c,s) g f C v)) (by
      rw [←ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (scoreWith_mem O base pk (c,s) g f C v (conditioned_unit a y _ C.unit)).2)

theorem win_operation (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (A : DigestAttack p W) (pk : Pub p)
    (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p) (a : Derive p) (y : Pair p) :
    Hybrid.win (operation O base A pk c s z g f a y) =
      scoreWith O base pk (c,s) g f (A pk c s z (g pk)) (conditioned a y (A pk c s z (g pk)).input) :=
  ENNReal.toReal_ofReal (scoreWith_mem O base pk (c,s) g f _ _ (conditioned_unit a y _ (A pk c s z (g pk)).unit)).1

def reference (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (A : DigestAttack p W) : Figure5ExtractMonitor.Family p (Basis p W) :=
  fun pk c s g _ z f =>
    let C := A pk c s z (g pk)
    ⟨addr,gates base pk (g pk) (c,s) C,O.call g f,emptyInit C.input,emptyInit_unit _ C.unit⟩

def tester (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (A : DigestAttack p W) := Figure5ExtractMonitor.tester (reference O base A)

theorem single_target (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : DigestAttack p W)
    (q : ℕ) (cap : ∀ pk c s z dig, (A pk c s z dig).steps.length ≤ q) :
    let game := Figure5ExtractGame.game base keys (operation O base A)
    |Hybrid.win (game true) - Hybrid.win (game false)| ≤
      2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((q:ℝ)*(seededAdv base keys (tester O base A) + 4*(q:ℝ)/(Fintype.card (Field p):ℝ))) := by
  intro game
  apply Figure5ExtractGame.to_pke base keys (operation O base A) (reference O base A) q q
  · intro pk c s g h z f
    simpa only [reference,gates,List.length_map] using cap pk c s z (g pk)
  · rintro ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
    let c := (pke p base).encrypt pk m r
    let C := A pk c s z (g pk)
    have e := Figure5ExtractPoint.pointWith O base pk g f m s (r,k) z C
    simp only [Figure5ExtractGame.branch,if_true,if_false,Bool.false_eq_true,win_operation]
    apply e.trans
    apply add_le_add_right
    apply mul_le_mul_of_nonneg_left _ (by norm_num)
    apply Real.sqrt_le_sqrt
    change (C.steps.length:ℝ)*_ ≤ (q:ℝ)*_
    exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (cap pk c s z (g pk))) (Figure5ExtractMonitor.hit_nonneg ..)

/-- If every circuit uses zero public queries, the real and random output
distributions agree, even when its last preparation contains extractors. -/
theorem zero (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : DigestAttack p W)
    (empty : ∀ pk c s z dig, (A pk c s z dig).steps.length = 0) :
    Figure5ExtractGame.game base keys (operation O base A) true =
      Figure5ExtractGame.game base keys (operation O base A) false := by
  simp only [Figure5ExtractGame.coupled]
  apply congrArg (PMF.bind (joint p keys))
  funext t
  rcases t with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
  let c := (pke p base).encrypt pk m r
  let C := A pk c s z (g pk)
  let a : Derive p := (g pk,m,s)
  let v := conditioned a (r,k) C.input
  let f' := Function.update f (c,s,k) z
  have e := score_zeroWith O base pk (c,s) g f f' C v (empty pk c s z (g pk))
  dsimp only [Figure5ExtractGame.branch,operation,if_true,if_false,Bool.false_eq_true]
  congr 2

/-- Amended Equation (4) with a concrete PKE tester, including zero queries.
Each coherent tagged query uses one oracle layer, so every public branch must
fit both the depth and total query budgets. -/
theorem amended (O : Figure5ExtractPoint.Access p W) (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : DigestAttack p W) (b : Budget)
    (depth : ∀ pk c s z dig, (A pk c s z dig).steps.length ≤ b.depth)
    (queries : ∀ pk c s z dig, (A pk c s z dig).steps.length ≤ b.totalQueries)
    (messages : (b.messages : ℕ) = Fintype.card (Field p)) :
    let game := Figure5ExtractGame.game base keys (operation O base A)
    |Hybrid.win (game true) - Hybrid.win (game false)| ≤ cpaBound b (seededAdv base keys (tester O base A)) := by
  let n := min b.depth b.totalQueries
  have cap (pk c s z dig) : (A pk c s z dig).steps.length ≤ n := le_min (depth ..) (queries ..)
  intro game
  rcases Nat.eq_zero_or_pos n with h | h
  · have same := zero O base keys A (fun pk c s z dig => Nat.le_zero.mp ((cap pk c s z dig).trans_eq h))
    change |Hybrid.win (Figure5ExtractGame.game base keys (operation O base A) true) - _| ≤ _
    rw [same,sub_self,abs_zero]
    exact Figure5ExtractArithmetic.cpaBound_nonneg ..
  · apply (single_target O base keys A n cap).trans
    apply Figure5ExtractArithmetic.positive p b n n _ _ (min_le_left ..) (min_le_right ..) h h messages _ le_rfl
    exact mul_nonneg (by norm_num) (abs_nonneg _)

end WithAccess

def operation (base : Ietf.Primitives) (A : Attack p W) : Figure5ExtractGame.Experiment p Bool :=
  WithAccess.operation standard base (fun pk c s z _ => A pk c s z)

theorem win_operation (base : Ietf.Primitives) (A : Attack p W) (pk : Pub p)
    (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p) (a : Derive p) (y : Pair p) :
    Hybrid.win (operation base A pk c s z g f a y) =
      score base pk (c,s) g f (A pk c s z) (conditioned a y (A pk c s z).input) :=
  WithAccess.win_operation standard base (fun pk c s z _ => A pk c s z) pk c s z g f a y

def reference (base : Ietf.Primitives) (A : Attack p W) : Figure5ExtractMonitor.Family p (Basis p W) :=
  WithAccess.reference standard base (fun pk c s z _ => A pk c s z)

def tester (base : Ietf.Primitives) (A : Attack p W) :=
  WithAccess.tester standard base (fun pk c s z _ => A pk c s z)

theorem single_target (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W)
    (q : ℕ) (cap : ∀ pk c s z, (A pk c s z).steps.length ≤ q) :
    let game := Figure5ExtractGame.game base keys (operation base A)
    |Hybrid.win (game true) - Hybrid.win (game false)| ≤
      2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((q:ℝ)*(seededAdv base keys (tester base A) + 4*(q:ℝ)/(Fintype.card (Field p):ℝ))) :=
  WithAccess.single_target standard base keys (fun pk c s z _ => A pk c s z) q (fun pk c s z _ => cap pk c s z)

theorem zero (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W)
    (empty : ∀ pk c s z, (A pk c s z).steps.length = 0) :
    Figure5ExtractGame.game base keys (operation base A) true =
      Figure5ExtractGame.game base keys (operation base A) false :=
  WithAccess.zero standard base keys (fun pk c s z _ => A pk c s z) (fun pk c s z _ => empty pk c s z)

theorem amended (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W) (b : Budget)
    (depth : ∀ pk c s z, (A pk c s z).steps.length ≤ b.depth)
    (queries : ∀ pk c s z, (A pk c s z).steps.length ≤ b.totalQueries)
    (messages : (b.messages : ℕ) = Fintype.card (Field p)) :
    let game := Figure5ExtractGame.game base keys (operation base A)
    |Hybrid.win (game true) - Hybrid.win (game false)| ≤ cpaBound b (seededAdv base keys (tester base A)) :=
  WithAccess.amended standard base keys (fun pk c s z _ => A pk c s z) b
    (fun pk c s z _ => depth pk c s z) (fun pk c s z _ => queries pk c s z) messages

end
end Frodo.Security.Figure5ExtractCPA
