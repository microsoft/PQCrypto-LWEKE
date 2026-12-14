import SecurityProofs.Quantum.RewindGateDegree
import SecurityProofs.Quantum.LimitedGates

/-! A forward and reverse monitor uses at most two table-dependent
amplitudes per lane. Squaring each first-hit amplitude therefore needs
four table entries per lane, independent of the number of marked slots. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Degree
open QuantumLimitedTables
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
attribute [local instance 2000] Classical.typeDecidableEq

variable {X Y I : Type} [Fintype I] {n m : ℕ}

/-- A list of table-dependent layers with table-independent tests. -/
private inductive Path : ℕ → ((X → Y) → List (Layer I)) → Prop
  | nil : Path 0 (fun _ => [])
  | cons {a b n : ℕ} {L : (X → Y) → Layer I} {ls : (X → Y) → List (Layer I)}
      (prepare : Gate a (fun f => (L f).prepare))
      (reference : Gate b (fun f => (L f).reference))
      (E : Finset I) (marks : ∀ f, (L f).marked = E)
      (tail : Path n ls) : Path (a+b+n) (fun f => L f :: ls f)

variable {ls ts : (X → Y) → List (Layer I)}

private theorem Path.append (p : Path n ls) (q : Path m ts) :
    Path (n + m) (fun f => ls f ++ ts f) := by
  induction p with
  | nil => simpa only [List.nil_append, Nat.zero_add] using q
  | cons prep ref E marks tail ih =>
    simp only [List.cons_append, Nat.add_assoc (_ + _)]
    exact Path.cons prep ref E marks ih

private theorem Path.reverse (p : Path n ls) :
    Path n (fun f => backward (ls f)) := by
  induction p with
  | nil => exact Path.nil
  | @cons a b n L ls prep ref E marks tail ih =>
    have one : Path (b+a+0) (fun f => [inverseLayer (L f)]) :=
      Path.cons ref.symm prep.symm E marks Path.nil
    have rev := ih.append one
    rw [show n + (b+a+0) = a+b+n by rw [Nat.add_zero, Nat.add_comm b a, Nat.add_comm]] at rev
    simpa only [backward, List.reverse_cons, List.map_append, List.map_cons, List.map_nil]
      using rev

private theorem Path.monitor (p : Path n ls) (E : Finset I) :
    Path (2*n) (fun f => monitorLayers (ls f) E) := by
  have mid : Path (0+0+n) (fun f => turn E :: backward (ls f)) :=
    Path.cons (Gate.constant _) (Gate.constant _) ∅ (fun _ => rfl) p.reverse
  simpa only [Nat.zero_add, two_mul, monitorLayers] using p.append mid

private theorem Path.hit [Fintype Y] (p : Path n ls) (v : (X → Y) → State I) (k : ℕ)
    (loc : Degrees k v) :
    Local X Y (2*(n+k)) (fun f => (QuantumPuncture.find (ls f) (v f) : ℂ)) := by
  induction p generalizing v k with
  | nil =>
    simp only [QuantumPuncture.find, List.length_nil, Finset.univ_eq_empty, Finset.sum_empty,
      Complex.ofReal_zero]
    exact constant _ _
  | @cons a b n L ls prep ref E marks tail ih =>
    let u := fun f => (L f).prepare (v f)
    have du : Degrees (a+k) u := prep.apply v k loc
    have retained := keep_degree _ E u du
    have passed := ref.apply _ _ retained
    have later := ih _ _ passed
    rw [show n + (b + (a + k)) = a + b + n + k by ac_rfl] at later
    simp only [find_cons,Complex.ofReal_add,QuantumPuncture.next,marks]
    refine Local.add (widen (mass_degree _ E u du) ?_) later
    exact Nat.mul_le_mul_left _ (Nat.add_le_add_right
      ((Nat.le_add_right _ _).trans (Nat.le_add_right _ _)) _)

open Rewind.Frame (Address)
open Serial (Basis Op)
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

private theorem batches (pk : J → PK) (s : J → S)
    (gs : List (List (Op Z J PK M S R C K))) (m : J → M) :
    Path gs.flatten.length (fun f => (gs.map (Batch.probe pk s f)).map (Probe.layer m)) := by
  induction gs with
  | nil => exact Path.nil
  | cons g gs ih =>
    have h : Path (0 + g.length + gs.flatten.length)
        (fun f => (Batch.probe pk s f g).layer m ::
          (gs.map (Batch.probe pk s f)).map (Probe.layer m)) :=
      Path.cons (Gate.constant (Batch.prepare g)) (combine g)
        _ (fun f => Batch.marks_eq pk s m f g) ih
    simpa only [List.flatten_cons,List.length_append,List.map_cons,Nat.zero_add] using h

theorem find (pk : J → PK) (s : J → S) (gs : List (List (Op Z J PK M S R C K)))
    (m : J → M) (E : Finset (Basis Z PK M S R)) (v : State (Basis Z PK M S R)) :
    Local (Patch.Address PK M C S) K (4*gs.flatten.length)
      (fun f => (QuantumPuncture.find
        (monitorLayers ((gs.map (Batch.probe pk s f)).map (Probe.layer m)) E) v : ℂ)) := by
  have h := ((batches pk s gs m).monitor E).hit (fun _ => v) 0 (fun _ => constant _ _)
  rw [show 2 * (2 * gs.flatten.length + 0) = 4 * gs.flatten.length by ring] at h
  exact h

end
end Frodo.Security.QuantumPuncture.Rewind.Degree
