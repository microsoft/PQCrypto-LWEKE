import SecurityProofs.Quantum.RewindDefer
import SecurityProofs.Quantum.RewindCompile
import SecurityProofs.Quantum.RewindInduction
import SecurityProofs.Quantum.RewindFixed

/-! From the online interaction to a public, reversible script. No game endpoint hypotheses. -/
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

open RewindAmplify (prepared)

structure Adversary (Z J S K : Type) [Fintype Z] [Fintype S] (enc : Encrypt PK M R C) where
  start : (J → PK) → Z
  circuit : (pk : J → PK) → Circuit Z S K enc pk (fun _ => [])
  blank : Tape J S K C

namespace Adversary
variable {enc : Encrypt PK M R C} (A : Adversary Z J S K enc)

def initial (pk : J → PK) : State (Basis Z PK M S R) :=
  EuclideanSpace.single (A.start pk,fun _ => none) 1

theorem unit (pk : J → PK) : ‖A.initial pk‖ = 1 := by simp [initial]

theorem empty (pk : J → PK) : Sparse.supported ∅ 0 (A.initial pk) := by
  intro d z large
  have ne : d ≠ fun _ => none := by
    intro e
    simp [e,Sparse.live] at large
  simp [initial,ne,Ne.symm ne]

def controller (pk : J → PK) (w : Coins J PK M C S K) (b : Bool) :
    Tree J PK (M × S) R Z :=
  (A.circuit pk).tree w b [] A.blank

theorem safe (pk : J → PK) (w : Coins J PK M C S K) (b : Bool)
    (qG : ℕ) (lim : (A.circuit pk).gCount ≤ qG) : Safe qG ∅ 0 (A.controller pk w b) :=
  (A.circuit pk).safe w b [] A.blank 0 qG (by simpa)

def game (z : R) : Serial.Fallback (Input J PK M R S C K) where
  value b t := (A.controller t.pk t.aux b).play t.pk z false
    (fun j => (t.msg j,t.salt j)) (A.initial t.pk)
  prob b t := by
    simpa only [unit,one_pow] using (A.controller t.pk t.aux b).play_prob t.pk z false
      (fun j => (t.msg j,t.salt j)) (A.initial t.pk)

def physical : Physical.Strategy Z J K S enc :=
  fun pk s k c =>
    let B := A.circuit pk
    let P := B.compile (fun j => (s j,k j,c j))
    { start := A.start pk
      first := P.first
      last := P.last
      init := P.init
      body := P.body
      decision := B.decision }

theorem count (pk : J → PK) (s : J → S) (k : J → K) (ct : J → C) :
    (A.physical pk s k ct).body.compile.length = (A.circuit pk).queries :=
  (A.circuit pk).compile_count (fun j => (s j,k j,ct j))

theorem swap_eq [Nonempty J] (pk : J → PK) (w : Coins J PK M C S K)
    (b : Bool) (t : J → M × S) (r : J → R) :
    Physical.swapped A.physical b ⟨pk,fun j => (t j).1,r,fun j => (t j).2,w⟩ =
      (A.controller pk w b).fixed pk t r (A.initial pk) := by
  let x := Circuit.addresses pk t
  let u := Circuit.replies enc pk w b t r
  let B := A.circuit pk
  have eq := B.fixed_eq w b t r [] A.blank (A.initial pk)
    (fun _ _ h => (h rfl).elim) (by simp [slots])
  refine Eq.trans ?_ eq.symm
  have comp := B.compile_run x r w.1 u (A.initial pk)
  apply Eq.trans _ (congrArg (QROM.acceptMass (B.decision ×ˢ univ)) comp)
  let c := Public.ciphertexts enc pk (fun j => (t j).1) r
  let k := if b then w.1 ∘ Patch.addresses x c else w.2
  have eqt : (fun j => ((t j).2,k j,c j)) = u := by
    funext j
    cases b <;> simp only [u,Circuit.replies,Circuit.answer,k,Bool.false_eq_true,
      ↓reduceIte,Function.comp_apply] <;> rfl
  rw [← eqt]
  rfl

/-- The good-tape comparison for both challenge bits. The honest branch
reads the live compressed database. The other branch is the physical
script with independent coins. Bad tapes are excluded before averaging. -/
theorem reads [Nonempty J] (keys : PMF (J → PK)) (z : R)
    (qG : ℕ) (lim : ∀ pk, (A.circuit pk).gCount ≤ qG)
    (fit : Fintype.card J ≤ Fintype.card (M × S))
    (small : CellRead.weight R ≤ 1/2) (b : Bool) :
    |Physical.goodPart keys (A.game z).value b -
      Physical.goodPart keys (Physical.swapped A.physical) b| ≤
      readCost (Fintype.card J) (CellRead.weight R) (Physical.density J M S qG) := by
  apply average_good keys _ _ b _ (Real.sqrt_nonneg _)
  intro pk w t possible
  have safe := A.safe pk w b qG (lim pk)
  have bound := Tree.compare safe pk z t (A.initial pk) (A.unit pk) (A.empty pk) possible fit small
  have nz : (Fintype.card (J → R) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  simp only [game,swap_eq,sum_sub_distrib,sub_div,sum_const,card_univ,nsmul_eq_mul,
    mul_div_cancel_left₀ _ nz,Tree.presample safe pk z]
  simpa only [sum_sub_distrib,sub_div] using! bound

end Adversary

end
end Frodo.Security.QuantumPuncture.Rewind.Online
