import SecurityProofs.Quantum.JointMeasuredMonitor
import SecurityProofs.AppendixC.SaltMultiplicity

/-! Salt blinding for a tagged QROM with a shared hidden message tape.
Both ports use the same message/salt pair; the right port's key and body do
not restrict the marks. The reference controller may know the whole salt tape. -/
namespace Frodo.Security.QuantumTagged

open QROM
open SHAKEMatrix (flat)
open Figure5MixtureSecurity (mean mean_mono mean_add const_mean)
open QuantumParallel.Controlled (Tree Fits hit family_blind hit_le_one)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1200000

open private Figure5MultiParallelCPA.card_fix_coord from SecurityProofs.Quantum.Figure5.MultiParallelCPA

abbrev Slot (u c : ℕ) := Fin u × Fin c
abbrev Addr (PK M Salt C : Type) := (M × Salt) ⊕ (PK × M × (C × Salt))

variable {PK M Salt C W : Type} {u cap lanes w : ℕ}

/-- Global cap across all users and challenge slots. -/
def saltBounded (t : ℕ) (salts : Slot u cap → Salt) : Prop :=
  ∀ s : Salt, (Finset.univ.filter fun i => salts i = s).card ≤ t

/-- The hidden-message and salt fields of either tagged address. -/
def addrPair : Addr PK M Salt C → M × Salt
  | .inl x => x
  | .inr x => (x.2.1, x.2.2.2)

variable [Fintype PK] [Fintype M] [Fintype Salt] [Fintype C] [Fintype W]

/-- Broad marks: a single slot must match both fields, independently of tag,
public key, and ciphertext body. -/
def marks (salts : Slot u cap → Salt) (m : Slot u cap → M) : Finset (Addr PK M Salt C) :=
  Finset.univ.filter fun a => ∃ i, salts i = (addrPair a).2 ∧ m i = (addrPair a).1

@[simp] theorem mem_marks (salts : Slot u cap → Salt) (m : Slot u cap → M)
    (a : Addr PK M Salt C) :
    a ∈ marks salts m ↔ ∃ i, salts i = (addrPair a).2 ∧ m i = (addrPair a).1 := by
  simp [marks]

private theorem mark_count (η : ℕ) (salts : Slot u cap → Salt) (ok : saltBounded η salts)
    (a : Addr PK M Salt C) :
    (Finset.univ.filter fun m : Slot u cap → M => a ∈ marks salts m).card * Fintype.card M ≤
      η * Fintype.card (Slot u cap → M) := by
  let bucket := Finset.univ.filter fun i : Slot u cap => salts i = (addrPair a).2
  let slice (i : Slot u cap) := Finset.univ.filter fun m : Slot u cap → M => m i = (addrPair a).1
  have hsub : (Finset.univ.filter fun m : Slot u cap → M => a ∈ marks salts m) ⊆
      bucket.biUnion slice := by
    intro m hm
    obtain ⟨i, hs, hi⟩ := (mem_marks salts m a).mp (Finset.mem_filter.mp hm).2
    exact Finset.mem_biUnion.mpr ⟨i, Finset.mem_filter.mpr ⟨Finset.mem_univ _, hs⟩,
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, hi⟩⟩
  calc
    _ ≤ (∑ i ∈ bucket, (slice i).card) * Fintype.card M :=
      Nat.mul_le_mul_right _ ((Finset.card_le_card hsub).trans Finset.card_biUnion_le)
    _ = ∑ i ∈ bucket, (slice i).card * Fintype.card M := Finset.sum_mul ..
    _ = ∑ _i ∈ bucket, Fintype.card (Slot u cap → M) := by
      refine Finset.sum_congr rfl (fun i _ => ?_)
      convert Figure5MultiParallelCPA.card_fix_coord i (addrPair a).1 using 2
      apply congrArg Finset.card
      ext m
      simp only [slice, Finset.mem_filter, Finset.mem_univ, true_and]
    _ = bucket.card * Fintype.card (Slot u cap → M) := by simp
    _ ≤ _ := Nat.mul_le_mul_right _ (ok (addrPair a).2)

private theorem mean_flat_eq {T : Type} [Fintype T] [Nonempty T] (f : T → ℝ) :
    mean (flat T) f = (∑ t, f t) / (Fintype.card T : ℝ) := by
  simp only [mean, flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
    ← Finset.mul_sum, div_eq_inv_mul]

/-- At fixed salts, a bounded salt bucket allows at most `η` candidate slots
for any one address, including when the controller uses classical feedback. -/
theorem blind_fixed_salt [Nonempty M]
    (salts : Slot u cap → Salt) (η : ℕ) (ok : saltBounded η salts)
    (t : Tree (Addr PK M Salt C) W lanes w)
    (v : QuantumParallel.Space (Addr PK M Salt C) W lanes w)
    (H : Addr PK M Salt C → Word w) (unit : ‖v‖ = 1) (D Q : ℕ) (fit : Fits t D Q) :
    mean (flat (Slot u cap → M)) (fun m => hit (marks salts m) H t v) ≤
      4 * ((Q * η : ℕ) : ℝ) / (Fintype.card M : ℝ) := by
  rw [mean_flat_eq]
  refine family_blind (X := Addr PK M Salt C) (T := Slot u cap → M)
    (marks (PK := PK) (C := C) salts) η (Fintype.card M) (Fintype.card_pos (α := M))
    ?_ H t v unit D Q fit
  intro a
  convert mark_count η salts ok a using 2
  apply congrArg Finset.card
  ext m
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]

/-- Reindex all slots as a single user's slots and use the existing occupancy
bound, without repeating the collision calculation. -/
theorem overloaded_salt_prob [Nonempty Salt] (η : ℕ) :
    mean (flat (Slot u cap → Salt)) (fun s => if saltBounded η s then (0 : ℝ) else 1) ≤
      ((u * cap).choose (η + 1) : ℝ) / (Fintype.card Salt : ℝ) ^ η := by
  let index : Slot u cap ≃ Fin (u * cap) := finProdFinEquiv
  let e : Slot u cap ≃ SaltCollision.Slot 1 (u * cap) :=
    index.trans
      { toFun := fun j => (0, j)
        invFun := Prod.snd
        left_inv := fun _ => rfl
        right_inv := fun ⟨i, j⟩ => by fin_cases i; rfl }
  let transport : (Slot u cap → Salt) ≃ SaltCollision.Tape 1 (u * cap) (Salt) :=
    Equiv.arrowCongr e (Equiv.refl Salt)
  have bucket_card (s : Slot u cap → Salt) (a : Salt) :
      (Finset.univ.filter fun i => s i = a).card =
        (Finset.univ.filter fun j : Fin (u * cap) => transport s (0, j) = a).card := by
    apply Finset.card_equiv index
    intro i
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    change s i = a ↔ s (e.symm (e i)) = a
    rw [e.symm_apply_apply]
  have bad_iff (s : Slot u cap → Salt) :
      ¬ saltBounded η s ↔ transport s ∈ SaltMultiplicity.badSalts 1 (u * cap) η Salt := by
    simp only [saltBounded, not_forall, not_le, SaltMultiplicity.badSalts, Finset.mem_filter,
      Finset.mem_univ, true_and, SaltMultiplicity.occurs]
    constructor
    · rintro ⟨a, ha⟩
      refine ⟨0, a, ?_⟩
      rw [← bucket_card s a]
      exact Nat.succ_le_of_lt ha
    · rintro ⟨i, a, ha⟩
      have hi : i = 0 := Subsingleton.elim _ _
      subst i
      refine ⟨a, Nat.lt_of_succ_le ?_⟩
      rw [bucket_card s a]
      exact ha
  have bad_card : (Finset.univ.filter fun s : Slot u cap → Salt => ¬ saltBounded η s).card =
      (SaltMultiplicity.badSalts 1 (u * cap) η Salt).card := by
    apply Finset.card_equiv transport
    intro s
    simpa only [Finset.mem_filter, Finset.mem_univ, true_and] using bad_iff s
  rw [mean_flat_eq, Finset.sum_ite, Finset.sum_const_zero, zero_add, Finset.sum_const,
    nsmul_eq_mul, mul_one, bad_card, Fintype.card_congr transport]
  have ht : (0 : ℝ) < Fintype.card (SaltCollision.Tape 1 (u * cap) Salt) := by
    exact_mod_cast Fintype.card_pos (α := SaltCollision.Tape 1 (u * cap) Salt)
  have hs : (0 : ℝ) < Fintype.card Salt := by exact_mod_cast Fintype.card_pos (α := Salt)
  apply (div_le_div_iff₀ ht (pow_pos hs η)).mpr
  exact_mod_cast (by simpa only [one_mul] using SaltMultiplicity.overloaded_count 1 (u * cap) η Salt :
    (SaltMultiplicity.badSalts 1 (u * cap) η Salt).card * (Fintype.card Salt)^η ≤
      (u * cap).choose (η + 1) * Fintype.card (SaltCollision.Tape 1 (u * cap) Salt))

/-- Uniform independent message and salt tapes. The reference controller,
initial state, and ROM can depend arbitrarily on the salt tape but not on the
message tape. The good-salt term has no user or challenge-count multiplier. -/
theorem blind_uniform_salt [Nonempty M] [Nonempty Salt]
    (t : (Slot u cap → Salt) → Tree (Addr PK M Salt C) W lanes w)
    (v : (Slot u cap → Salt) → QuantumParallel.Space (Addr PK M Salt C) W lanes w)
    (H : (Slot u cap → Salt) → Addr PK M Salt C → Word w)
    (unit : ∀ s, ‖v s‖ = 1) (D Q η : ℕ) (fit : ∀ s, Fits (t s) D Q) :
    mean (flat (Slot u cap → Salt)) (fun s =>
      mean (flat (Slot u cap → M)) (fun m => hit (marks s m) (H s) (t s) (v s))) ≤
      4 * ((Q * η : ℕ) : ℝ) / (Fintype.card M : ℝ) +
        ((u * cap).choose (η + 1) : ℝ) / (Fintype.card Salt : ℝ)^η := by
  let good := 4 * ((Q * η : ℕ) : ℝ) / (Fintype.card M : ℝ)
  have point (s : Slot u cap → Salt) :
      mean (flat (Slot u cap → M)) (fun m => hit (marks s m) (H s) (t s) (v s)) ≤
        good + (if saltBounded η s then 0 else 1) := by
    by_cases ok : saltBounded η s
    · simpa only [ite_eq_left ok, add_zero, good] using
        blind_fixed_salt s η ok (t s) (v s) (H s) (unit s) D Q (fit s)
    · rw [ite_eq_right ok]
      have h : mean (flat (Slot u cap → M)) (fun m => hit (marks s m) (H s) (t s) (v s)) ≤ 1 :=
        (mean_mono _ fun m _ => hit_le_one (marks s m) (H s) (t s) (v s) (unit s)).trans_eq
          (const_mean _ 1)
      exact h.trans (le_add_of_nonneg_left (by dsimp [good]; positivity))
  have h := mean_mono (flat (Slot u cap → Salt)) fun s _ => point s
  rw [mean_add, const_mean] at h
  exact h.trans (add_le_add_right (overloaded_salt_prob (u := u) (cap := cap) (Salt := Salt) η) good)

end
end Frodo.Security.QuantumTagged
