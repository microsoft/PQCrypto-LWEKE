import SecurityProofs.Quantum.Figure5.QuantumMonitor

/-! A parallel Figure 5 circuit can query the tagged G₁, G₂ and F on one
entangled state. Each active lane makes one physical oracle call. The monitor
tests whether any active lane addresses the challenge message in G₂ or the
hidden prekey in F. -/
namespace Frodo.Security.Figure5QuantumParallelMonitor
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open Figure5QuantumMonitor (Secrets marksAddress)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5000
set_option maxHeartbeats 800000

structure Circuit (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) where
  input : QuantumParallel.Space (Addr p) W lanes (width p)
  unit : ‖input‖ = 1
  steps : List (QuantumParallel.Step (Addr p) W lanes (width p))
  finalGate : Unitary (QuantumParallel.Basis (Addr p) W lanes (width p))
  accept : Finset (QuantumParallel.Basis (Addr p) W lanes (width p))

variable {p : Profile} {W : Type} [Fintype W] {lanes : ℕ}

def score (C : Circuit p W lanes) (H : Addr p → Word (width p)) : ℝ :=
  acceptMass C.accept (C.finalGate (QuantumParallel.execute H C.steps C.input))

def hit (C : Circuit p W lanes) (H : Addr p → Word (width p)) (m k : Field p) : ℝ :=
  find (QuantumParallel.referenceLayers (Figure5QuantumMonitor.marked p (m,k)) H C.steps) C.input

theorem hit_nonneg (C : Circuit p W lanes) (H : Addr p → Word (width p)) (m k : Field p) :
    0 ≤ hit C H m k := find_nonneg ..

theorem hit_le_one (C : Circuit p W lanes) (H : Addr p → Word (width p)) (m k : Field p) :
    hit C H m k ≤ 1 := by
  have law := mass_conservation (QuantumParallel.referenceLayers (Figure5QuantumMonitor.marked p (m,k)) H C.steps) C.input
  rw [C.unit,one_pow] at law
  exact (le_add_of_nonneg_right (sq_nonneg _)).trans law.le

/-- For fixed simultaneous basis addresses, at most one field-sized slice of
the secret-pair space is marked per active lane. -/
theorem lane_count (x : Fin lanes → Addr p) (mask : Finset (Fin lanes)) :
    (Finset.univ.filter (fun t : Secrets p => ∃ j ∈ mask, x j ∈ Figure5QuantumMonitor.marked p t)).card *
      Fintype.card (Field p) ≤ mask.card * 1 * Fintype.card (Secrets p) := by
  let slice (j : Fin lanes) := Finset.univ.filter (fun t : Secrets p => marksAddress (x j) t)
  have sub : Finset.univ.filter (fun t : Secrets p => ∃ j ∈ mask, x j ∈ Figure5QuantumMonitor.marked p t)
      ⊆ mask.biUnion slice := by
    intro t ht
    obtain ⟨j,hj,h⟩ := (Finset.mem_filter.mp ht).2
    exact Finset.mem_biUnion.mpr ⟨j,hj,Finset.mem_filter.mpr ⟨Finset.mem_univ _,(Finset.mem_filter.mp h).2⟩⟩
  have bound := (Finset.card_le_card sub).trans Finset.card_biUnion_le
  have slices := Finset.sum_le_sum (s:=mask) (fun j _ => Figure5QuantumMonitor.count (x j))
  have cards := bound.trans slices
  simpa [slice,Fintype.card_prod,Nat.mul_assoc] using Nat.mul_le_mul_right (Fintype.card (Field p)) cards

theorem blind (C : Circuit p W lanes) (H : Addr p → Word (width p)) :
    mean (flat (Field p)) (fun m => mean (flat (Field p)) (fun k => hit C H m k)) ≤
      4*(QuantumParallel.calls C.steps:ℝ)/(Fintype.card (Field p):ℝ) := by
  rw [Figure5QuantumMonitor.flat_pair_mean (fun t => hit C H t.1 t.2)]
  apply le_trans (b:=4 * ((QuantumParallel.calls C.steps * 1 : ℕ) : ℝ) / (Fintype.card (Field p):ℝ)) _ (le_of_eq (by rw [Nat.mul_one]))
  apply QuantumParallel.family_find
    (T:=Secrets p) (X:=Addr p) (W:=W) (lanes:=lanes) (w:=width p) (Figure5QuantumMonitor.marked p)
    1 (Fintype.card (Field p)) _ (Fintype.card_pos (α:=Field p)) H C.steps C.input C.unit
  intro x mask
  let n := (Finset.univ.filter (fun t : Secrets p => ∃ j ∈ mask, x j ∈ Figure5QuantumMonitor.marked p t)).card
  calc
    _ = n * Fintype.card (Field p) := by
      apply congrArg (· * Fintype.card (Field p))
      apply congrArg Finset.card
      ext t
      simp only [Finset.mem_filter,Finset.mem_univ,true_and]
    _ ≤ _ := lane_count x mask

private theorem same_find (S : Finset (Addr p)) (H H₁ H₂ : Addr p → Word (width p))
    (h₁ : ∀ x ∉ S, H₁ x = H x) (h₂ : ∀ x ∉ S, H₂ x = H x)
    (qs : List (QuantumParallel.Step (Addr p) W lanes (width p)))
    (ψ : QuantumParallel.Space (Addr p) W lanes (width p)) :
    find (qs.map (QuantumParallel.instrument S H₁ H₂ (fun x hx => (h₁ x hx).trans (h₂ x hx).symm))) ψ =
    find (QuantumParallel.referenceLayers S H qs) ψ := by
  induction qs generalizing ψ with
  | nil => rfl
  | cons q qs ih =>
    simp only [QuantumParallel.referenceLayers,List.map_cons,find_cons]
    change _ + find _ (QuantumParallel.query q.active H₁
      (keep (QuantumParallel.marked S q.active) (q.prepare ψ))) =
      _ + find _ (QuantumParallel.query q.active H
      (keep (QuantumParallel.marked S q.active) (q.prepare ψ)))
    rw [QuantumParallel.agree_on_miss S q.active H₁ H h₁]
    exact congrArg (_ + ·) (ih _)

theorem point (C : Circuit p W lanes) (g : G₁ p) (h : G₂ p) (f : F p) (pk : Pub p) (c : Body p)
    (s : Salt p) (m : Field p) (r : Seed p) (k z : Field p) :
    let H := fun b : Bool => oracle p g (Function.update h (g pk,m,s) (r,k))
      (if b then Function.update f (c,s,k) z else f)
    |score C (H true) - score C (H false)| ≤ 2*Real.sqrt ((C.steps.length:ℝ)*hit C (oracle p g h f) m k) := by
  intro H
  let S := Figure5QuantumMonitor.marked p (m,k)
  let base := oracle p g h f
  have agree (b : Bool) : ∀ x ∉ S, H b x = base x := by
    intro x miss
    apply Figure5QuantumMonitor.games_equal_off g h f pk c s m r k z b x
    exact fun marked => miss (Finset.mem_filter.mpr ⟨Finset.mem_univ _,marked⟩)
  let pair := fun x hx => (agree true x hx).trans (agree false x hx).symm
  have cmp := QuantumParallel.layer_bound S (H true) (H false) pair C.steps C.input C.unit C.finalGate C.accept
  rw [same_find S base _ _ (agree true) (agree false)] at cmp
  exact cmp

end
end Frodo.Security.Figure5QuantumParallelMonitor
