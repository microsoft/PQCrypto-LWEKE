import SecurityProofs.Quantum.Parallel
import SecurityProofs.Quantum.Union
import SecurityProofs.AppendixC.MultiUserReject

/-! Finding one of k independently uniform hidden addresses with a parallel
ordinary QROM circuit. Previous misses disturb the monitored state. The
quantum union bound permits the counting argument to use the independent,
unmeasured reference state at every layer. -/
namespace Frodo.Security.QuantumParallel
open QROM QuantumPuncture
open scoped Classical
noncomputable section
variable {X W : Type} [Fintype X] [Fintype W] {lanes w : ℕ}

def hidden {k : ℕ} (t : Fin k → X) : Finset X := Finset.univ.image t

private theorem count (k : ℕ) (x : Fin lanes → X) (mask : Finset (Fin lanes)) :
    (Finset.univ.filter (fun t : Fin k → X => ∃ j ∈ mask, x j ∈ hidden t)).card * Fintype.card X ≤
      mask.card * k * Fintype.card (Fin k → X) := by
  let entries := mask.product (Finset.univ : Finset (Fin k))
  let hit := fun ji : Fin lanes × Fin k => Finset.univ.filter (fun t : Fin k → X => t ji.2 = x ji.1)
  have inc : Finset.univ.filter (fun t : Fin k → X => ∃ j ∈ mask, x j ∈ hidden t) ⊆ entries.biUnion hit := by
    intro t ht
    obtain ⟨j,hj,hm⟩ := (Finset.mem_filter.mp ht).2
    obtain ⟨i,_,eq⟩ := Finset.mem_image.mp hm
    exact Finset.mem_biUnion.mpr ⟨(j,i),Finset.mem_product.mpr ⟨hj,Finset.mem_univ i⟩,
      Finset.mem_filter.mpr ⟨Finset.mem_univ t,eq⟩⟩
  calc
    _ ≤ (∑ z ∈ entries, (hit z).card) * Fintype.card X :=
      Nat.mul_le_mul_right _ ((Finset.card_le_card inc).trans Finset.card_biUnion_le)
    _ = ∑ _ ∈ entries, Fintype.card (Fin k → X) := by
      rw [Finset.sum_mul]
      exact Finset.sum_congr rfl fun z _ => MultiUserReject.fixed_count _ _ z.2 (x z.1)
    _ = _ := by simp [entries,Nat.mul_comm]

private theorem layer_sum {T : Type} [Fintype T] (family : T → Finset X) (k den : ℕ)
    (counts : ∀ (x : Fin lanes → X) (mask : Finset (Fin lanes)),
      (Finset.univ.filter (fun t => ∃ j ∈ mask, x j ∈ family t)).card * den ≤ mask.card*k*Fintype.card T) (mask : Finset (Fin lanes)) (ψ : Space X W lanes w) (unit : ‖ψ‖=1) :
    (∑ t : T, acceptMass (marked (family t) mask) ψ)*den ≤
      (mask.card*k : ℕ)*Fintype.card T := by
  let M := (mask.card*k : ℕ)*Fintype.card T
  have expand (t : T) : acceptMass (marked (family t) mask) ψ =
      ∑ b, if b ∈ marked (family t) mask then ‖ψ b‖^2 else 0 := by
    classical
    simp [acceptMass]
  simp_rw [expand]
  rw [Finset.sum_comm,Finset.sum_mul]
  have point (b : Basis X W lanes w) :
    (∑ t : T, if b ∈ marked (family t) mask then ‖ψ b‖^2 else 0)*(den : ℝ) ≤
      M*‖ψ b‖^2 := by
    have hn := counts b.1 mask
    simp only [marked,Finset.mem_filter,Finset.mem_univ,true_and,←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
    have hr := mul_le_mul_of_nonneg_right (Nat.cast_le.mpr hn : ((_ : ℕ):ℝ) ≤ M) (sq_nonneg ‖ψ b‖)
    push_cast at hr
    convert hr using 1; ring
  apply le_trans (Finset.sum_le_sum fun b _ => point b) (le_of_eq ?_)
  rw [←Finset.mul_sum,←PiLp.norm_sq_eq_of_L2 (fun _ : Basis X W lanes w => ℂ) ψ,unit,one_pow,mul_one]
  simp [M]

def calls : List (Step X W lanes w) → ℕ
  | [] => 0 | q::qs => q.active.card + calls qs

def referenceLayers (S : Finset X) (h : X → Word w) (qs : List (Step X W lanes w)) :=
  qs.map (instrument S h h (fun _ _ => rfl))

def hiddenLayers (h : X → Word w) {k : ℕ} (t : Fin k → X) (qs : List (Step X W lanes w)) :=
  referenceLayers (hidden t) h qs

private theorem reference_sum {T : Type} [Fintype T] (family : T → Finset X) (k den : ℕ)
    (counts : ∀ (x : Fin lanes → X) (mask : Finset (Fin lanes)),
      (Finset.univ.filter (fun t => ∃ j ∈ mask, x j ∈ family t)).card * den ≤ mask.card*k*Fintype.card T) (h : X → Word w) (qs : List (Step X W lanes w))
    (ψ : Space X W lanes w) (unit : ‖ψ‖=1) :
    (∑ t : T, ∑ j, referenceMass (referenceLayers (family t) h qs) ψ j)*(den : ℝ) ≤
      (calls qs*k : ℕ)*Fintype.card T := by
  induction qs generalizing ψ with
  | nil =>
    have empty (t : T) : (∑ j, referenceMass (referenceLayers (family t) h []) ψ j) = 0 := by
      change (∑ j : Fin 0, referenceMass [] ψ j) = 0
      exact Fin.sum_univ_zero _
    simp [empty, calls]
  | cons q qs ih =>
    have split (t : T) : (∑ j, referenceMass (referenceLayers (family t) h (q::qs)) ψ j) =
        acceptMass (marked (family t) q.active) (q.prepare ψ) +
          ∑ j, referenceMass (referenceLayers (family t) h qs) (query q.active h (q.prepare ψ)) j := by
      change (∑ j : Fin ((referenceLayers (family t) h qs).length + 1),
        Fin.cases (motive := fun _ => ℝ) (acceptMass (marked (family t) q.active) (q.prepare ψ))
          (referenceMass (referenceLayers (family t) h qs) (query q.active h (q.prepare ψ))) j) = _
      simp only [Fin.sum_univ_succ, Fin.cases_zero, Fin.cases_succ]
    simp_rw [split]
    rw [Finset.sum_add_distrib,add_mul]
    have now := layer_sum family k den counts q.active (q.prepare ψ) (by simpa using unit)
    have later := ih (query q.active h (q.prepare ψ)) (by simpa using unit)
    simpa only [calls,Nat.add_mul,Nat.cast_add,add_mul] using add_le_add now later

theorem family_find {T : Type} [Fintype T] (family : T → Finset X) (k den : ℕ)
    (counts : ∀ (x : Fin lanes → X) (mask : Finset (Fin lanes)),
      (Finset.univ.filter (fun t => ∃ j ∈ mask, x j ∈ family t)).card * den ≤ mask.card*k*Fintype.card T) [Nonempty T] (pos : 0 < den) (h : X → Word w) (qs : List (Step X W lanes w))
    (ψ : Space X W lanes w) (unit : ‖ψ‖=1) :
    (∑ t : T, find (referenceLayers (family t) h qs) ψ)/(Fintype.card T:ℝ) ≤
      4*(calls qs*k : ℕ)/(den:ℝ) := by
  have pX : (0:ℝ) < den := by exact_mod_cast pos
  have pT : (0:ℝ) < Fintype.card T := by exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ pT pX).mpr
  have bound := Finset.sum_le_sum (s:=Finset.univ) (fun (t : T) _ => union_bound (referenceLayers (family t) h qs) ψ)
  rw [←Finset.mul_sum] at bound
  have scaled := mul_le_mul_of_nonneg_right bound pX.le
  have used := reference_sum family k den counts h qs ψ unit
  linarith

/-- The ordinary-QROM search estimate for a punctured circuit, with the
actual number of active lanes counted across layers. Distinctness of the k
hidden addresses is unnecessary. -/
theorem independent_find [Nonempty X] (k : ℕ) (h : X → Word w) (qs : List (Step X W lanes w))
    (ψ : Space X W lanes w) (unit : ‖ψ‖=1) :
    (∑ t : Fin k → X, find (hiddenLayers h t qs) ψ)/(Fintype.card (Fin k → X):ℝ) ≤
      4*(calls qs*k : ℕ)/(Fintype.card X:ℝ) :=
  family_find (hidden (X:=X) (k:=k)) k (Fintype.card X) (count k) Fintype.card_pos h qs ψ unit

end
end Frodo.Security.QuantumParallel
