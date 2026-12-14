import SecurityProofs.Quantum.RewindPhysical
import SecurityProofs.Quantum.RewindHistory
import SecurityProofs.Quantum.RewindFresh

/-! A sufficient overlap criterion for a purified game interpretation. An adaptive round
is specified by incoming states indexed by retained histories. After the
request we split off the cell, sample the next pair, and compare the two
read maps. The same inactive component appears in both overlaps. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Physical
open QuantumChallengeCell Serial Public
open Frodo SHAKEMatrix
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300

variable {H V W Z J PK M S R C K : Type} [Fintype H] [Fintype V] [Fintype W]
  [Fintype J] [Fintype PK] [Fintype M] [Fintype S] [Fintype R] [Nonempty R]
  {qG : ℕ}

structure Request (H J PK M S : Type) where
  pk : H → J → PK
  revealed : H → Finset J
  pairs : H → J → M × S
  slot : H → J
  fresh : ∀ i, slot i ∉ revealed i

def Request.address (a : Request H J PK M S) (i : H) : (M × S) ↪ (PK × M × S) :=
  Fresh.embed (a.pk i (a.slot i))

def Request.issued (a : Request H J PK M S) (i : H) :=
  Fresh.revealed (a.pk i) (a.revealed i) (a.pairs i)

private theorem exposed_card {B : Type} (pk : J → PK) (D : Finset J) (t : J → B) :
    (Fresh.revealed pk D t).card ≤ D.card := Finset.card_image_le

theorem Request.prior (a : Request H J PK M S) (i : H) :
    (a.issued i).card < Fintype.card J := by
  apply lt_of_le_of_lt (exposed_card ..)
  rw [← Finset.card_univ]
  apply Finset.card_lt_card
  exact ⟨Finset.subset_univ _,fun h => a.fresh i (h (Finset.mem_univ _))⟩

def issuedOverlap {X A : Type} [Fintype X] [Fintype A] (z : R)
    (a : H → A ↪ X) (D : H → Finset X) (u v : H → State (W × DB X R)) :=
  ∑ k, ∑ r, overlap (CellRead.substitute r (Sparse.cells a D u k))
    (CellRead.honest z r (Sparse.cells a D v k))

attribute [local instance 2000] Classical.typeDecidableEq

/-- Only active components occur in u and v. qG limits the number
of occupied cells outside the already issued triples in each component. -/
structure Round (H W J PK M S R : Type) [Fintype H] [Fintype W] [Fintype J]
    [Fintype PK] [Fintype M] [Fintype S] [Fintype R] (qG : ℕ) where
  req : Request H J PK M S
  u : H → State (W × DB (PK × M × S) R)
  v : H → State (W × DB (PK × M × S) R)
  sparseU : ∀ i, Sparse.supported (req.issued i) qG (u i)
  sparseV : ∀ i, Sparse.supported (req.issued i) qG (v i)
  massU : ∑ i, ‖u i‖^2 ≤ 1
  massV : ∑ i, ‖v i‖^2 ≤ 1
  inactive : ℝ

def Round.before (s : Round H W J PK M S R qG) :=
  s.inactive + ∑ i, overlap (s.u i) (s.v i)

def Round.after (s : Round H W J PK M S R qG) (z : R) :=
  s.inactive + issuedOverlap z s.req.address s.req.issued s.u s.v

def density (J M S : Type) [Fintype J] [Fintype M] [Fintype S] (qG : ℕ) :=
  (qG : ℝ) / ((Fintype.card (M × S):ℝ) - Fintype.card J + 1)

theorem Round.loss (s : Round H W J PK M S R qG) (z : R)
    (fit : Fintype.card J ≤ Fintype.card (M × S)) (small : CellRead.weight R ≤ 1/2) :
    s.before - s.after z ≤ 5/2 * CellRead.weight R ^ 2 + 2*density J M S qG := by
  rw [before,after,add_sub_add_left_eq_sub]
  unfold density issuedOverlap
  exact Sparse.read_loss z s.req.address s.req.issued s.u s.v small s.req.prior fit
    s.sparseU s.sparseV s.massU s.massV

/-- Substituted and honest states at successive issuance cuts. Common
isometries may move the cut without changing its real overlap. -/
structure Evolution (V H W J PK M S R : Type) [Fintype V] [Fintype H] [Fintype W]
    [Fintype J] [Fintype PK] [Fintype M] [Fintype S] [Fintype R] [Nonempty R]
    (qG : ℕ) (z : R) where
  sub : ℕ → State V
  orig : ℕ → State V
  event : Finset V
  start : overlap (sub 0) (orig 0) = 1
  subUnit : ‖sub (Fintype.card J)‖ = 1
  origUnit : ‖orig (Fintype.card J)‖ = 1
  step : Fin (Fintype.card J) → Round H W J PK M S R qG
  input : ∀ i, overlap (sub i.val) (orig i.val) = (step i).before
  output : ∀ i, overlap (sub (i.val+1)) (orig (i.val+1)) = (step i).after z

variable {z : R}
theorem Evolution.cost (e : Evolution V H W J PK M S R qG z)
    (fit : Fintype.card J ≤ Fintype.card (M × S)) (small : CellRead.weight R ≤ 1/2) :
    |QROM.acceptMass e.event (e.orig (Fintype.card J)) -
      QROM.acceptMass e.event (e.sub (Fintype.card J))| ≤
      readCost (Fintype.card J) (CellRead.weight R) (density J M S qG) := by
  rw [abs_sub_comm]
  apply decision_from_losses e.sub e.orig e.event e.start e.subUnit e.origUnit
  intro i hi
  rw [e.input ⟨i,hi⟩,e.output ⟨i,hi⟩]
  exact (e.step ⟨i,hi⟩).loss z fit small

variable [Fintype Z] [Nonempty M] [Nonempty S] [Fintype C] [Fintype K] [Nonempty K]
  [LinearOrder (Frame.Address PK M S)] {enc : Encrypt PK M R C}

/-- A sufficient game interpretation, stated using exact cut and endpoint
identities. The rates and per-read error follow from these identities. -/
theorem from_replay (keys : PMF (J → PK)) (A : Strategy Z J K S enc) (q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).body.compile.length ≤ q)
    (honest : Fallback (Input J PK M R S C K))
    (fit : Fintype.card J ≤ Fintype.card (M × S)) (small : CellRead.weight R ≤ 1/2)
    (e : Bool → Evolution V H W J PK M S R qG z)
    (orig : ∀ b, QROM.acceptMass (e b).event ((e b).orig (Fintype.card J)) =
      goodPart keys honest.value b)
    (sub : ∀ b, QROM.acceptMass (e b).event ((e b).sub (Fintype.card J)) =
      goodPart keys (swapped A) b) :
    let ν := flat (Coins J PK M C S K)
    |avg (weight keys ν) (honest.value true) - avg (weight keys ν) (honest.value false)| / 2 ≤
      readCost (Fintype.card J) (CellRead.weight R) (density J M S qG) + (
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*q*advantage keys enc (adversary (simulation (compile A)) ν .once) +
            8*q*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary (simulation (compile A)) ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M)) := by
  intro ν
  refine bridge keys A q L hL size count honest (readCost (Fintype.card J) (CellRead.weight R) (density J M S qG)) ?_
  intro b
  rw [← orig b,← sub b]
  exact (e b).cost fit small

end
end Frodo.Security.QuantumPuncture.Rewind.Physical
