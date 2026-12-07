import SecurityProofs.Quantum.Figure5.QuantumParallelCPA
import SecurityProofs.AppendixC.SaltMultiplicity
import SecurityProofs.PKE.Theorem3MultiUser
import SecurityProofs.AppendixC.Lemma2PaperBound

/-! # Tight Multi-User, Multi-Challenge Depth-Sensitive Equation (4) (Theorem 2 CPA)

Proves the multi-user, multi-challenge parallel-query QROM IND-CPA reduction
(Glabush et al., Section 7.1.2, Equation (4)) with **zero `u · c` multiplier**,
exact query depth `d`, exact total physical queries `Q`, and exact salt
multiplicity tail `C(u * c, t + 1) / |Salt|^t` (at `t = 5` under `(u * c)^2 ≤ |Salt|`,
`≤ 1 / |Salt|^2 ≤ 2^{-512}` for all salted FrodoKEM parameter sets).

Also composes end-to-end with `Theorem3MultiUser` (and Theorem 4) to obtain:
- **Zero `u · c` loss** to multi-instance matrix decision-LWE (`multiMatrixColAdv + multiMatrixRowAdv`),
- **Sharp `8u + 8uc` single-secret uniform-secret LWE** (saving a full factor of
  `c` on public keys and a factor of `2` on single-branch recovery). -/

namespace Frodo.Security.Figure5MultiParallelCPA
open Frodo Ietf Figure5Profile Figure5QuantumCPA QROM QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open Figure5QuantumParallelMonitor (score)
open Frodo.Security.Theorem3MultiUser
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
set_option maxRecDepth 6000

abbrev ParCircuit (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) :=
  Figure5QuantumParallelMonitor.Circuit p W lanes

variable {p : Profile} {W : Type} [Fintype W] {lanes u c : ℕ}

/-- Slot index across `u` users and `c` challenges per user. -/
abbrev Slot (u c : ℕ) := Fin u × Fin c

/-- The `u * c` challenge plaintexts and `u * c` challenge prekeys. -/
abbrev MultiSecrets (p : Profile) (u c : ℕ) :=
  (Slot u c → Field p) × (Slot u c → Field p)

/-- Global salt multiplicity cap: every salt occurs in at most `t` slots across
all `u` users and `c` challenges per user. -/
def saltBounded (t : ℕ) (s : Slot u c → Salt p) : Prop :=
  ∀ s₀ : Salt p, (Finset.univ.filter fun i : Slot u c => s i = s₀).card ≤ t

/-- Multi-target marked address predicate: an address is marked if it queries
`G₂` on `(any digest, m i, s i)` or `F` on `(any ciphertext, s i, k i)` for
some slot `i : Fin u × Fin c`. -/
def multiMarks (s : Slot u c → Salt p) (a : Addr p) (mk : MultiSecrets p u c) : Prop :=
  match a with
  | .inl _ => False
  | .inr (.inl x) => ∃ i : Slot u c, s i = x.2.2 ∧ mk.1 i = x.2.1
  | .inr (.inr x) => ∃ i : Slot u c, s i = x.2.1 ∧ mk.2 i = x.2.2

/-- The finite set of marked addresses for a fixed salt tape `s` and secret pair `(m, k)`. -/
def multiMarked (p : Profile) (s : Slot u c → Salt p) (mk : MultiSecrets p u c) : Finset (Addr p) :=
  Finset.univ.filter (multiMarks s · mk)

/-- First-hit probability of a parallel circuit `C` against the joint multi-target
set `multiMarked p s (m, k)` on the unprogrammed base oracle `H`. -/
def multiHit (C : ParCircuit p W lanes) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) : ℝ :=
  QuantumPuncture.find (QuantumParallel.referenceLayers (multiMarked p s (m, k)) H C.steps) C.input

theorem multiHit_nonneg (C : ParCircuit p W lanes) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) :
    0 ≤ multiHit C H s m k := QuantumPuncture.find_nonneg ..

theorem multiHit_le_one (C : ParCircuit p W lanes) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) :
    multiHit C H s m k ≤ 1 := by
  have law := QuantumPuncture.mass_conservation
    (QuantumParallel.referenceLayers (multiMarked p s (m, k)) H C.steps) C.input
  rw [C.unit, one_pow] at law
  exact (le_add_of_nonneg_right (sq_nonneg _)).trans law.le

/-! ### Part 1: Multi-Target Parallel Blind Bound (`≤ 4 * t * Q / |M|`, Zero `u`/`c` Factor) -/

private theorem card_fix_coord {I X : Type} [Fintype I] [Fintype X]
    (i : I) (v : X) :
    (Finset.univ.filter fun f : I → X => f i = v).card * Fintype.card X = Fintype.card (I → X) := by
  let e : {f : I → X // f i = v} × X ≃ (I → X) :=
    { toFun := fun p => Function.update p.1.1 i p.2
      invFun := fun f => (⟨Function.update f i v, by simp⟩, f i)
      left_inv := fun ⟨⟨f, hf⟩, x⟩ => by
        apply Prod.ext
        · apply Subtype.ext; funext j
          by_cases hj : j = i
          · subst hj; simp [hf]
          · simp [Function.update_of_ne hj]
        · simp
      right_inv := fun f => by
        funext j
        by_cases hj : j = i
        · subst hj; simp
        · simp [Function.update_of_ne hj] }
  rw [← Fintype.card_subtype, ← Fintype.card_prod]
  exact Fintype.card_congr e

private theorem single_addr_count (t : ℕ) (s : Slot u c → Salt p) (hs : saltBounded t s) (a : Addr p) :
    (Finset.univ.filter fun mk : MultiSecrets p u c => multiMarks s a mk).card * Fintype.card (Field p) ≤
      t * Fintype.card (MultiSecrets p u c) := by
  rcases a with _ | (x | y)
  · simp only [multiMarks]
    erw [Finset.filter_false, Finset.card_empty, zero_mul]
    exact Nat.zero_le _
  · let slots := Finset.univ.filter fun i : Slot u c => s i = x.2.2
    have hsub : Finset.univ.filter (fun mk : MultiSecrets p u c => multiMarks s (.inr (.inl x)) mk) ⊆
        slots.biUnion (fun i => (Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product Finset.univ) := by
      intro mk hmk
      obtain ⟨i, hsi, hmi⟩ := (Finset.mem_filter.mp hmk).2
      exact Finset.mem_biUnion.mpr ⟨i, Finset.mem_filter.mpr ⟨Finset.mem_univ _, hsi⟩,
        Finset.mem_product.mpr ⟨Finset.mem_filter.mpr ⟨Finset.mem_univ _, hmi⟩, Finset.mem_univ _⟩⟩
    have hcard_piece (i : Slot u c) :
        ((Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product
          (Finset.univ : Finset (Slot u c → Field p))).card * Fintype.card (Field p) =
        Fintype.card (MultiSecrets p u c) := by
      have hp : ((Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product
          (Finset.univ : Finset (Slot u c → Field p))).card =
          (Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).card *
          Fintype.card (Slot u c → Field p) := by
        simp [Finset.card_product]
      rw [hp, Fintype.card_prod]
      have hc : (Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).card * Fintype.card (Field p) =
          Fintype.card (Slot u c → Field p) := by
        convert card_fix_coord i x.2.1
      calc
        _ = ((Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).card * Fintype.card (Field p)) *
              Fintype.card (Slot u c → Field p) := by ring
        _ = _ := by rw [hc]
    calc
      _ ≤ (slots.biUnion (fun i => (Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product Finset.univ)).card *
            Fintype.card (Field p) := Nat.mul_le_mul_right _ (Finset.card_le_card hsub)
      _ ≤ (∑ i ∈ slots, ((Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product Finset.univ).card) *
            Fintype.card (Field p) := Nat.mul_le_mul_right _ Finset.card_biUnion_le
      _ = ∑ i ∈ slots, ((Finset.univ.filter fun m : Slot u c → Field p => m i = x.2.1).product Finset.univ).card *
            Fintype.card (Field p) := Finset.sum_mul ..
      _ = ∑ _i ∈ slots, Fintype.card (MultiSecrets p u c) := Finset.sum_congr rfl (fun i _ => hcard_piece i)
      _ = slots.card * Fintype.card (MultiSecrets p u c) := by simp
      _ ≤ t * Fintype.card (MultiSecrets p u c) := Nat.mul_le_mul_right _ (hs x.2.2)
  · let slots := Finset.univ.filter fun i : Slot u c => s i = y.2.1
    have hsub : Finset.univ.filter (fun mk : MultiSecrets p u c => multiMarks s (.inr (.inr y)) mk) ⊆
        slots.biUnion (fun i => (Finset.univ : Finset (Slot u c → Field p)).product
          (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2)) := by
      intro mk hmk
      obtain ⟨i, hsi, hki⟩ := (Finset.mem_filter.mp hmk).2
      exact Finset.mem_biUnion.mpr ⟨i, Finset.mem_filter.mpr ⟨Finset.mem_univ _, hsi⟩,
        Finset.mem_product.mpr ⟨Finset.mem_univ _, Finset.mem_filter.mpr ⟨Finset.mem_univ _, hki⟩⟩⟩
    have hcard_piece (i : Slot u c) :
        ((Finset.univ : Finset (Slot u c → Field p)).product
          (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2)).card * Fintype.card (Field p) =
        Fintype.card (MultiSecrets p u c) := by
      have hp : ((Finset.univ : Finset (Slot u c → Field p)).product
          (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2)).card =
          Fintype.card (Slot u c → Field p) *
          (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2).card := by
        simp [Finset.card_product]
      rw [hp, Fintype.card_prod]
      have hc : (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2).card * Fintype.card (Field p) =
          Fintype.card (Slot u c → Field p) := by
        convert card_fix_coord i y.2.2
      calc
        _ = Fintype.card (Slot u c → Field p) *
              ((Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2).card * Fintype.card (Field p)) := by ring
        _ = _ := by rw [hc]
    calc
      _ ≤ (slots.biUnion (fun i => (Finset.univ : Finset (Slot u c → Field p)).product
            (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2))).card *
            Fintype.card (Field p) := Nat.mul_le_mul_right _ (Finset.card_le_card hsub)
      _ ≤ (∑ i ∈ slots, ((Finset.univ : Finset (Slot u c → Field p)).product
            (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2)).card) *
            Fintype.card (Field p) := Nat.mul_le_mul_right _ Finset.card_biUnion_le
      _ = ∑ i ∈ slots, ((Finset.univ : Finset (Slot u c → Field p)).product
            (Finset.univ.filter fun k : Slot u c → Field p => k i = y.2.2)).card *
            Fintype.card (Field p) := Finset.sum_mul ..
      _ = ∑ _i ∈ slots, Fintype.card (MultiSecrets p u c) := Finset.sum_congr rfl (fun i _ => hcard_piece i)
      _ = slots.card * Fintype.card (MultiSecrets p u c) := by simp
      _ ≤ t * Fintype.card (MultiSecrets p u c) := Nat.mul_le_mul_right _ (hs y.2.1)

private theorem multi_lane_count (t : ℕ) (s : Slot u c → Salt p) (hs : saltBounded t s)
    (x : Fin lanes → Addr p) (mask : Finset (Fin lanes)) :
    (Finset.univ.filter fun mk : MultiSecrets p u c => ∃ j ∈ mask, x j ∈ multiMarked p s mk).card *
      Fintype.card (Field p) ≤ mask.card * t * Fintype.card (MultiSecrets p u c) := by
  let slice (j : Fin lanes) := Finset.univ.filter fun mk : MultiSecrets p u c => multiMarks s (x j) mk
  have hsub : Finset.univ.filter (fun mk : MultiSecrets p u c => ∃ j ∈ mask, x j ∈ multiMarked p s mk) ⊆
      mask.biUnion slice := by
    intro mk hmk
    obtain ⟨j, hj, hmem⟩ := (Finset.mem_filter.mp hmk).2
    exact Finset.mem_biUnion.mpr ⟨j, hj, Finset.mem_filter.mpr ⟨Finset.mem_univ _, (Finset.mem_filter.mp hmem).2⟩⟩
  calc
    _ ≤ (mask.biUnion slice).card * Fintype.card (Field p) := Nat.mul_le_mul_right _ (Finset.card_le_card hsub)
    _ ≤ (∑ j ∈ mask, (slice j).card) * Fintype.card (Field p) := Nat.mul_le_mul_right _ Finset.card_biUnion_le
    _ = ∑ j ∈ mask, (slice j).card * Fintype.card (Field p) := Finset.sum_mul ..
    _ ≤ ∑ _j ∈ mask, t * Fintype.card (MultiSecrets p u c) :=
      Finset.sum_le_sum fun j _ => single_addr_count t s hs (x j)
    _ = mask.card * t * Fintype.card (MultiSecrets p u c) := by simp [mul_assoc]

/-- **Tight multi-target parallel blind bound (zero `u` or `c` factor):**
For any salt tape with multiplicity `≤ t`, averaging `multiHit` over independent
uniform `(m, k)` is at most `4 * t * Q / |Field p|`. -/
theorem multi_blind (t : ℕ) (s : Slot u c → Salt p) (hs : saltBounded t s)
    (C : ParCircuit p W lanes) (H : Addr p → Word (width p)) :
    mean (flat (Slot u c → Field p)) (fun m =>
      mean (flat (Slot u c → Field p)) (fun k => multiHit C H s m k)) ≤
      4 * ((QuantumParallel.calls C.steps * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) := by
  have hpair :
      mean (flat (Slot u c → Field p)) (fun m =>
        mean (flat (Slot u c → Field p)) (fun k => multiHit C H s m k)) =
      (∑ mk : MultiSecrets p u c,
        QuantumPuncture.find (QuantumParallel.referenceLayers (multiMarked p s mk) H C.steps) C.input) /
        (Fintype.card (MultiSecrets p u c) : ℝ) := by
    simp only [mean, flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
      Fintype.sum_prod_type, Fintype.card_prod, Nat.cast_mul, ← Finset.mul_sum, div_eq_mul_inv, mul_inv_rev,
      multiHit]
    ring
  rw [hpair]
  apply QuantumParallel.family_find
    (T := MultiSecrets p u c) (X := Addr p) (W := W) (lanes := lanes) (w := width p)
    (multiMarked p s) t (Fintype.card (Field p)) _
    (Fintype.card_pos (α := Field p)) H C.steps C.input C.unit
  intro x mask
  have heq : (Finset.univ.filter fun mk : MultiSecrets p u c => ∃ j ∈ mask, x j ∈ multiMarked p s mk).card =
      (Finset.univ.filter fun mk : MultiSecrets p u c => ∃ j ∈ mask, x j ∈ multiMarked p s mk).card := rfl
  refine (le_of_eq (congrArg (· * Fintype.card (Field p)) (congrArg Finset.card (by
    ext mk; simp only [Finset.mem_filter, Finset.mem_univ, true_and])))).trans (multi_lane_count t s hs x mask)

/-! ### Part 2: Global Salt Multiplicity Tail Bound (`≤ C(u * c, t + 1) / |Salt|^t`) -/

/-- Exact probability that a uniform salt tape `s : Fin u × Fin c → Salt p`
violates global multiplicity `≤ t`. -/
theorem overloaded_salt_prob (t : ℕ) :
    mean (flat (Slot u c → Salt p)) (fun s => if saltBounded t s then (0 : ℝ) else 1) ≤
      (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t := by
  let slotIndex : Slot u c ≃ Fin (u * c) := finProdFinEquiv
  let e : Slot u c ≃ SaltCollision.Slot 1 (u * c) :=
    slotIndex.trans
      { toFun := fun i => (0, i)
        invFun := fun p => p.2
        left_inv := fun _ => rfl
        right_inv := fun ⟨a, b⟩ => by fin_cases a; rfl }
  let transport : (Slot u c → Salt p) ≃ SaltCollision.Tape 1 (u * c) (Salt p) :=
    Equiv.arrowCongr e (Equiv.refl _)
  have hcard (s : Slot u c → Salt p) (s₀ : Salt p) :
      ∀ (d1 : DecidablePred fun j : Fin (u * c) => transport s (0, j) = s₀)
        (d2 : DecidablePred fun i : Slot u c => s i = s₀),
        (@Finset.filter _ _ d1 Finset.univ).card = (@Finset.filter _ _ d2 Finset.univ).card := by
    intro d1 d2
    symm
    apply Finset.card_equiv slotIndex
    intro i
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    have he : (0, slotIndex i) = e i := rfl
    change s i = s₀ ↔ s (e.symm (0, slotIndex i)) = s₀
    rw [he, e.symm_apply_apply]
  have hbad_iff (s : Slot u c → Salt p) :
      ¬ saltBounded t s ↔ transport s ∈ SaltMultiplicity.badSalts 1 (u * c) t (Salt p) := by
    simp only [saltBounded, not_forall, not_le, SaltMultiplicity.badSalts, Finset.mem_filter,
      Finset.mem_univ, true_and, SaltMultiplicity.occurs]
    constructor
    · rintro ⟨s₀, hs₀⟩
      refine ⟨0, s₀, ?_⟩
      rw [hcard s s₀ _ _]; omega
    · rintro ⟨a0, s₀, hs₀⟩
      fin_cases a0
      dsimp only at hs₀
      refine ⟨s₀, ?_⟩
      rw [← hcard s s₀ _ _]
      exact Nat.lt_of_succ_le hs₀
  have hcount := SaltMultiplicity.overloaded_count 1 (u * c) t (Salt p)
  rw [one_mul] at hcount
  have hcard_eq : (Finset.univ.filter fun s : Slot u c → Salt p => ¬ saltBounded t s).card =
      (SaltMultiplicity.badSalts 1 (u * c) t (Salt p)).card := by
    have hbij : (Finset.univ.filter fun s : Slot u c → Salt p => ¬ saltBounded t s).card =
        (Finset.univ.filter fun f : SaltCollision.Tape 1 (u * c) (Salt p) =>
          f ∈ SaltMultiplicity.badSalts 1 (u * c) t (Salt p)).card := by
      let eb : {s : Slot u c → Salt p // ¬ saltBounded t s} ≃
          {f : SaltCollision.Tape 1 (u * c) (Salt p) // f ∈ SaltMultiplicity.badSalts 1 (u * c) t (Salt p)} :=
        { toFun := fun x => ⟨transport x.1, (hbad_iff x.1).mp x.2⟩
          invFun := fun y => ⟨transport.symm y.1, (hbad_iff _).mpr (by simp [y.2])⟩
          left_inv := fun x => Subtype.ext (transport.symm_apply_apply _)
          right_inv := fun y => Subtype.ext (transport.apply_symm_apply _) }
      rw [← Fintype.card_subtype, ← Fintype.card_subtype]
      exact Fintype.card_congr eb
    rw [hbij]; congr 1; ext f; simp
  have htot_eq : Fintype.card (Slot u c → Salt p) = Fintype.card (SaltCollision.Tape 1 (u * c) (Salt p)) :=
    Fintype.card_congr transport
  have hmean : mean (flat (Slot u c → Salt p)) (fun s => if saltBounded t s then (0 : ℝ) else 1) =
      ((Finset.univ.filter fun s : Slot u c → Salt p => ¬ saltBounded t s).card : ℝ) /
        (Fintype.card (Slot u c → Salt p) : ℝ) := by
    simp only [mean, flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
      ← Finset.mul_sum, div_eq_inv_mul]
    congr 1
    rw [Finset.sum_ite, Finset.sum_const_zero, zero_add, Finset.sum_const, nsmul_eq_mul, mul_one]
  rw [hmean, hcard_eq, htot_eq]
  have hSpos : (0 : ℝ) < (Fintype.card (Salt p) : ℝ) ^ t := by positivity
  have hTpos : (0 : ℝ) < (Fintype.card (SaltCollision.Tape 1 (u * c) (Salt p)) : ℝ) := by
    exact_mod_cast Fintype.card_pos
  rw [div_le_div_iff₀ hTpos hSpos]
  exact_mod_cast hcount

/-- Under the paper's salted cap `(u * c)^2 ≤ |Salt p|` at multiplicity `t = 5`,
the salt tail is at most `1 / |Salt p|^2` (`≤ 2^{-512}` for all salted Frodo profiles). -/
theorem overloaded_salt_salted (hcap : (u * c) ^ 2 ≤ Fintype.card (Salt p)) :
    (((u * c).choose 6 : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ 5 ≤
      1 / (Fintype.card (Salt p) : ℝ) ^ 2 := by
  have hS : (0 : ℝ) < Fintype.card (Salt p) := by exact_mod_cast Fintype.card_pos (α := Salt p)
  have hN : ((u * c : ℕ) : ℝ) ^ 2 ≤ Fintype.card (Salt p) := by exact_mod_cast hcap
  have hch_nat : (u * c).choose 6 * Nat.factorial 6 ≤ (u * c) ^ 6 := by
    rw [mul_comm, ← Nat.descFactorial_eq_factorial_mul_choose]
    exact Nat.descFactorial_le_pow (u * c) 6
  have hch : (((u * c).choose 6 : ℕ) : ℝ) ≤ ((u * c : ℕ) : ℝ) ^ 6 / 720 := by
    have hfac : (Nat.factorial 6 : ℝ) = 720 := by norm_num [Nat.factorial]
    have hr : (((u * c).choose 6 : ℕ) : ℝ) * 720 ≤ ((u * c : ℕ) : ℝ) ^ 6 := by
      have h1 : (((u * c).choose 6 * Nat.factorial 6 : ℕ) : ℝ) ≤ (((u * c) ^ 6 : ℕ) : ℝ) :=
        Nat.cast_le.mpr hch_nat
      rw [Nat.cast_mul ((u * c).choose 6), Nat.cast_pow (u * c), hfac] at h1
      exact h1
    exact (le_div_iff₀ (by norm_num : (0 : ℝ) < 720)).mpr hr
  have hpow : ((u * c : ℕ) : ℝ) ^ 6 ≤ (Fintype.card (Salt p) : ℝ) ^ 3 := by
    calc ((u * c : ℕ) : ℝ) ^ 6 = (((u * c : ℕ) : ℝ) ^ 2) ^ 3 := by ring
      _ ≤ (Fintype.card (Salt p) : ℝ) ^ 3 := pow_le_pow_left₀ (by positivity) hN 3
  have hle : (((u * c).choose 6 : ℕ) : ℝ) ≤ (Fintype.card (Salt p) : ℝ) ^ 3 :=
    hch.trans ((div_le_self (by positivity) (by norm_num : (1 : ℝ) ≤ 720)).trans hpow)
  rw [div_le_div_iff₀ (pow_pos hS 5) (pow_pos hS 2)]
  calc (((u * c).choose 6 : ℕ) : ℝ) * (Fintype.card (Salt p) : ℝ) ^ 2
      ≤ (Fintype.card (Salt p) : ℝ) ^ 3 * (Fintype.card (Salt p) : ℝ) ^ 2 :=
        mul_le_mul_of_nonneg_right hle (by positivity)
    _ = 1 * (Fintype.card (Salt p) : ℝ) ^ 5 := by ring

/-! ### Part 3: Simultaneous Multi-Target Oracle Programming & Pointwise Depth Bound -/

/-- Simultaneously program a list of `(key, val)` updates into a table. -/
def patchList {α β : Type} [DecidableEq α] (f : α → β) : List (α × β) → α → β
  | [] => f
  | (a, b) :: xs => Function.update (patchList f xs) a b

theorem patchList_off {α β : Type} [DecidableEq α] (f : α → β) (xs : List (α × β)) (x : α)
    (hmiss : ∀ p ∈ xs, p.1 ≠ x) : patchList f xs x = f x := by
  induction xs with
  | nil => rfl
  | cons p ps ih =>
    simp only [patchList]
    have hne : x ≠ p.1 := (hmiss p List.mem_cons_self).symm
    rw [Function.update_of_ne hne]
    exact ih fun q hq => hmiss q (List.mem_cons_of_mem _ hq)

/-- Fixed enumeration of all `u * c` slots. -/
def allSlots (u c : ℕ) : List (Slot u c) :=
  (Finset.univ : Finset (Slot u c)).toList

/-- Simultaneously programmed multi-user `G₂` oracle at all `u * c` challenge slots. -/
def progG₂ (g : G₁ p) (h : G₂ p) (pk : Fin u → Pub p)
    (m : Slot u c → Field p) (s : Slot u c → Salt p)
    (r : Slot u c → Seed p) (k : Slot u c → Field p) : G₂ p :=
  patchList h ((allSlots u c).map fun i => ((g (pk i.1), m i, s i), (r i, k i)))

/-- Simultaneously programmed multi-user `F` oracle at all `u * c` challenge slots. -/
def progF (f : F p) (ct : Slot u c → Body p) (s : Slot u c → Salt p)
    (k z : Slot u c → Field p) : F p :=
  patchList f ((allSlots u c).map fun i => ((ct i, s i, k i), z i))

/-- Both real (`b = true`) and random (`b = false`) programmed multi-user oracles
agree identically with the unprogrammed base oracle `oracle p g h f` off
`multiMarked p s (m, k)`. -/
theorem multi_oracles_agree_off (g : G₁ p) (h : G₂ p) (f : F p)
    (pk : Fin u → Pub p) (ct : Slot u c → Body p) (s : Slot u c → Salt p)
    (m : Slot u c → Field p) (r : Slot u c → Seed p) (k z : Slot u c → Field p)
    (b : Bool) (x : Addr p) (hmiss : x ∉ multiMarked p s (m, k)) :
    Figure5QuantumCPA.oracle p g (progG₂ g h pk m s r k) (if b then progF f ct s k z else f) x =
    Figure5QuantumCPA.oracle p g h f x := by
  have hnm : ¬ multiMarks s x (m, k) := fun hm => hmiss (Finset.mem_filter.mpr ⟨Finset.mem_univ _, hm⟩)
  rcases x with a | (v | w)
  · rfl
  · simp only [Figure5QuantumCPA.oracle]
    have hpatch : progG₂ g h pk m s r k v = h v := by
      apply patchList_off
      intro entry hentry heq
      obtain ⟨i, _, rfl⟩ := List.mem_map.mp hentry
      apply hnm
      exact ⟨i, congrArg (fun d : Derive p => d.2.2) heq, congrArg (fun d : Derive p => d.2.1) heq⟩
    rw [hpatch]
  · simp only [Figure5QuantumCPA.oracle]
    cases b with
    | false => rfl
    | true =>
      simp only [↓reduceIte]
      have hpatch : progF f ct s k z w = f w := by
        apply patchList_off
        intro entry hentry heq
        obtain ⟨i, _, rfl⟩ := List.mem_map.mp hentry
        apply hnm
        exact ⟨i, congrArg (fun d : Final p => d.2.1) heq, congrArg (fun d : Final p => d.2.2) heq⟩
      rw [hpatch]

private theorem same_find_multi (S : Finset (Addr p)) (H H₁ H₂ : Addr p → Word (width p))
    (h₁ : ∀ x ∉ S, H₁ x = H x) (h₂ : ∀ x ∉ S, H₂ x = H x)
    (qs : List (QuantumParallel.Step (Addr p) W lanes (width p)))
    (ψ : QuantumParallel.Space (Addr p) W lanes (width p)) :
    QuantumPuncture.find (qs.map (QuantumParallel.instrument S H₁ H₂ (fun x hx => (h₁ x hx).trans (h₂ x hx).symm))) ψ =
    QuantumPuncture.find (QuantumParallel.referenceLayers S H qs) ψ := by
  induction qs generalizing ψ with
  | nil => rfl
  | cons q qs ih =>
    simp only [QuantumParallel.referenceLayers, List.map_cons, QuantumPuncture.find_cons]
    change _ + QuantumPuncture.find _ (QuantumParallel.query q.active H₁
      (keep (QuantumParallel.marked S q.active) (q.prepare ψ))) =
      _ + QuantumPuncture.find _ (QuantumParallel.query q.active H
      (keep (QuantumParallel.marked S q.active) (q.prepare ψ)))
    rw [QuantumParallel.agree_on_miss S q.active H₁ H h₁]
    exact congrArg (_ + ·) (ih _)

/-- **Pointwise simultaneous multi-target depth-sensitive O2H bound (ZERO `u · c` factor):**
Reprogramming ALL `u * c` challenge keys at once shifts acceptance probability by at
most `2 * √(depth * multiHit)`. -/
theorem multi_point (C : ParCircuit p W lanes) (g : G₁ p) (h : G₂ p) (f : F p)
    (pk : Fin u → Pub p) (ct : Slot u c → Body p) (s : Slot u c → Salt p)
    (m : Slot u c → Field p) (r : Slot u c → Seed p) (k z : Slot u c → Field p) :
    let H := fun b : Bool =>
      Figure5QuantumCPA.oracle p g (progG₂ g h pk m s r k) (if b then progF f ct s k z else f)
    |score C (H true) - score C (H false)| ≤
      2 * Real.sqrt ((C.steps.length : ℝ) * multiHit C (Figure5QuantumCPA.oracle p g h f) s m k) := by
  intro H
  let S := multiMarked p s (m, k)
  let base := Figure5QuantumCPA.oracle p g h f
  have agree (b : Bool) : ∀ x ∉ S, H b x = base x :=
    multi_oracles_agree_off g h f pk ct s m r k z b
  let pair := fun x hx => (agree true x hx).trans (agree false x hx).symm
  have cmp := QuantumParallel.layer_bound S (H true) (H false) pair C.steps C.input C.unit C.finalGate C.accept
  rw [same_find_multi S base _ _ (agree true) (agree false)] at cmp
  exact cmp

/-! ### Part 4: Multi-User Parallel QROM CPA Game & Tight Eq. (4) Bound -/

/-- A multi-user, multi-challenge parallel QROM CPA adversary receiving all `u`
public keys and all `u * c` challenge ciphertexts, salts, and candidate keys. -/
abbrev MultiAttack (p : Profile) (W : Type) [Fintype W] (lanes u c : ℕ) :=
  (Fin u → Pub p) → (Slot u c → Body p) → (Slot u c → Salt p) → (Slot u c → Field p) →
    ParCircuit p W lanes

/-- Abstract multi-user PKE distribution: samples `u` public keys and, given
messages `m : Slot u c → Field p`, encrypts all `u * c` messages (with
arbitrary underlying key/ciphertext randomness, e.g. seeded or fresh LWE). -/
structure MultiPKEModel (p : Profile) (u c : ℕ) where
  keygen : PMF (Fin u → Pub p)
  encrypt : (Fin u → Pub p) → (Slot u c → Field p) → PMF (Slot u c → Body p)

/-- Seeded Figure 5 multi-user PKE model (each user draws `pk_j` from `keys`,
each challenge draws fresh `r_{j,l} ← flat (Seed p)`). -/
def seededMultiPKE (base : Ietf.Primitives) (keys : PMF (Pub p)) (u c : ℕ) : MultiPKEModel p u c where
  keygen := Hybrid.inds u (fun _ => keys)
  encrypt pk m := (Hybrid.inds (u * c) (fun _ => flat (Seed p))).map fun rs i =>
    (pke p base).encrypt (pk i.1) (m i) (rs (finProdFinEquiv i))

/-- Acceptance probability of the multi-user parallel QROM CPA game on branch
`b` (`true` = real KEM keys programmed into `F`, `false` = independent uniform `z`),
with all `u * c` challenge `(r, k)` programmed into `G₂`. -/
def multiGameProb (base : Ietf.Primitives) (keys : PMF (Pub p))
    (A : MultiAttack p W lanes u c) (b : Bool) : ℝ :=
  mean (Hybrid.inds u (fun _ => keys)) fun pk =>
    mean (flat (Slot u c → Field p)) fun m =>
      mean (flat (Slot u c → Seed p)) fun r =>
        mean (flat (Slot u c → Salt p)) fun s =>
          mean (flat (G₁ p)) fun g =>
            mean (flat (G₂ p)) fun h =>
              mean (flat (F p)) fun f =>
                mean (flat (Slot u c → Field p)) fun k =>
                  mean (flat (Slot u c → Field p)) fun z =>
                    let ct : Slot u c → Body p := fun i => (pke p base).encrypt (pk i.1) (m i) (r i)
                    let H := Figure5QuantumCPA.oracle p g (progG₂ g h pk m s r k) (if b then progF f ct s k z else f)
                    score (A pk ct s z) H

/-- Multi-user PKE distinguisher wrapping the parallel monitor: given `pk` and
ciphertexts `ct` (from either real `m` or dummy `m₀ = 0`), evaluates the
expected `multiHit` against `m` and fresh `(s, z, g, h, f, k)`. -/
def multiMonitorVal (A : MultiAttack p W lanes u c)
    (pk : Fin u → Pub p) (m : Slot u c → Field p) (ct : Slot u c → Body p) : ℝ :=
  mean (flat (Slot u c → Salt p)) fun s =>
    mean (flat (G₁ p)) fun g =>
      mean (flat (G₂ p)) fun h =>
        mean (flat (F p)) fun f =>
          mean (flat (Slot u c → Field p)) fun k =>
            mean (flat (Slot u c → Field p)) fun z =>
              multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k

/-- Exact `[0, 1]`-boundedness of `multiMonitorVal`. -/
theorem multiMonitorVal_mem (A : MultiAttack p W lanes u c)
    (pk : Fin u → Pub p) (m : Slot u c → Field p) (ct : Slot u c → Body p) :
    0 ≤ multiMonitorVal A pk m ct ∧ multiMonitorVal A pk m ct ≤ 1 := by
  have hnn {α : Type} [Fintype α] (μ : PMF α) (f : α → ℝ) (h : ∀ x, 0 ≤ f x) : 0 ≤ mean μ f :=
    (const_mean μ 0).symm.trans_le (mean_mono μ fun x _ => h x)
  have hle {α : Type} [Fintype α] (μ : PMF α) (f : α → ℝ) (h : ∀ x, f x ≤ 1) : mean μ f ≤ 1 :=
    (mean_mono μ fun x _ => h x).trans_eq (const_mean μ 1)
  constructor
  · exact hnn _ _ fun _ => hnn _ _ fun _ => hnn _ _ fun _ => hnn _ _ fun _ =>
      hnn _ _ fun _ => hnn _ _ fun _ => multiHit_nonneg ..
  · exact hle _ _ fun _ => hle _ _ fun _ => hle _ _ fun _ => hle _ _ fun _ =>
      hle _ _ fun _ => hle _ _ fun _ => multiHit_le_one ..

/-- Real vs dummy (`m₀ = 0`) multi-user `IND_{c, u}-CPA` distinguishing advantage
of the single multi-user monitor tester on `M : MultiPKEModel p u c`. -/
def multiPkeBranch (M : MultiPKEModel p u c) (A : MultiAttack p W lanes u c) (b : Bool) : ℝ :=
  mean M.keygen fun pk =>
    mean (flat (Slot u c → Field p)) fun m =>
      mean (M.encrypt pk (if b then m else fun _ => Vector.replicate p.secBytes 0)) fun ct =>
        multiMonitorVal A pk m ct

def multiPkeAdv (M : MultiPKEModel p u c) (A : MultiAttack p W lanes u c) : ℝ :=
  |multiPkeBranch M A true - multiPkeBranch M A false|

private theorem mean_comm {α β : Type} [Fintype α] [Fintype β] (μ : PMF α) (ν : PMF β)
    (f : α → β → ℝ) :
    mean μ (fun a => mean ν (fun b => f a b)) = mean ν (fun b => mean μ (fun a => f a b)) := by
  simp only [mean, Finset.mul_sum]
  rw [Finset.sum_comm]
  exact Finset.sum_congr rfl fun _ _ => Finset.sum_congr rfl fun _ _ => mul_left_comm ..

private theorem abs_mean_le {α : Type} [Fintype α] (μ : PMF α) (f g : α → ℝ) :
    |mean μ f - mean μ g| ≤ mean μ (fun x => |f x - g x|) := by
  unfold mean
  rw [← Finset.sum_sub_distrib]
  refine (Finset.abs_sum_le_sum_abs ..).trans (Finset.sum_le_sum fun x _ => ?_)
  rw [← mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]

private theorem mean_sqrt_le {α : Type} [Fintype α] (μ : PMF α) (f : α → ℝ) (hf : ∀ x, 0 ≤ f x) :
    mean μ (fun x => Real.sqrt (f x)) ≤ Real.sqrt (mean μ f) := by
  have hsq : (mean μ (fun x => Real.sqrt (f x))) ^ 2 ≤ mean μ f := by
    have hsum1 : ∑ x : α, (μ x).toReal = 1 := by
      have h := (AdaptiveNoise.mass_sum μ).tsum_eq
      rw [tsum_fintype] at h; exact h
    have hcs := Finset.sum_mul_sq_le_sq_mul_sq (Finset.univ : Finset α)
      (fun x => Real.sqrt (μ x).toReal) (fun x => Real.sqrt (μ x).toReal * Real.sqrt (f x))
    have hlhs : ∑ x : α, Real.sqrt (μ x).toReal * (Real.sqrt (μ x).toReal * Real.sqrt (f x)) =
        mean μ (fun x => Real.sqrt (f x)) := by
      unfold mean; apply Finset.sum_congr rfl; intro x _
      rw [← mul_assoc, Real.mul_self_sqrt ENNReal.toReal_nonneg]
    have hrhs1 : ∑ x : α, (Real.sqrt (μ x).toReal) ^ 2 = 1 := by
      simp_rw [Real.sq_sqrt ENNReal.toReal_nonneg]; exact hsum1
    have hrhs2 : ∑ x : α, (Real.sqrt (μ x).toReal * Real.sqrt (f x)) ^ 2 = mean μ f := by
      unfold mean; apply Finset.sum_congr rfl; intro x _
      rw [mul_pow, Real.sq_sqrt ENNReal.toReal_nonneg, Real.sq_sqrt (hf x)]
    rw [hlhs, hrhs1, hrhs2, one_mul] at hcs
    exact hcs
  have hnn : 0 ≤ mean μ (fun x => Real.sqrt (f x)) :=
    (const_mean μ 0).symm.trans_le (mean_mono μ fun x _ => Real.sqrt_nonneg _)
  exact Real.le_sqrt_of_sq_le hsq

private theorem mean_mul_const {α : Type} [Fintype α] (μ : PMF α) (c : ℝ) (f : α → ℝ) :
    mean μ (fun x => c * f x) = c * mean μ f := by
  unfold mean; rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro x _; ring

/-- Dummy-branch bound for `multiPkeBranch M A false` (ZERO `u` or `c` factor!):
when the ciphertext encrypts `0` independently of `m`, the expected monitor hit
is at most `4 * t * Q / |Field p| + C(u * c, t + 1) / |Salt p|^t`. -/
theorem multi_dummy_branch (M : MultiPKEModel p u c) (A : MultiAttack p W lanes u c)
    (t Q : ℕ) (queries : ∀ pk ct s z, QuantumParallel.calls (A pk ct s z).steps ≤ Q) :
    multiPkeBranch M A false ≤
      4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
      (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t := by
  unfold multiPkeBranch
  simp only [Bool.false_eq_true, ↓reduceIte]
  refine (mean_mono M.keygen fun pk _ => ?_).trans_eq (const_mean M.keygen _)
  rw [mean_comm]
  refine (mean_mono (M.encrypt pk _) fun ct _ => ?_).trans_eq (const_mean _ _)
  unfold multiMonitorVal
  rw [mean_comm (flat (Slot u c → Field p)) (flat (Slot u c → Salt p))]
  have hsalt (s : Slot u c → Salt p) :
      mean (flat (Slot u c → Field p)) (fun m =>
        mean (flat (G₁ p)) fun g =>
          mean (flat (G₂ p)) fun h =>
            mean (flat (F p)) fun f =>
              mean (flat (Slot u c → Field p)) fun k =>
                mean (flat (Slot u c → Field p)) fun z =>
                  multiHit (A pk ct s z) (oracle p g h f) s m k) ≤
      4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
        (if saltBounded t s then (0 : ℝ) else 1) := by
    by_cases hs : saltBounded t s
    · simp only [if_pos hs, add_zero]
      rw [mean_comm (flat (Slot u c → Field p)) (flat (G₁ p))]
      refine (mean_mono _ fun g _ => ?_).trans_eq (const_mean _ _)
      rw [mean_comm (flat (Slot u c → Field p)) (flat (G₂ p))]
      refine (mean_mono _ fun h _ => ?_).trans_eq (const_mean _ _)
      rw [mean_comm (flat (Slot u c → Field p)) (flat (F p))]
      refine (mean_mono _ fun f _ => ?_).trans_eq (const_mean _ _)
      have hswap :
          mean (flat (Slot u c → Field p)) (fun m =>
            mean (flat (Slot u c → Field p)) fun k =>
              mean (flat (Slot u c → Field p)) fun z =>
                multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k) =
          mean (flat (Slot u c → Field p)) (fun z =>
            mean (flat (Slot u c → Field p)) fun m =>
              mean (flat (Slot u c → Field p)) fun k =>
                multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k) := by
        rw [mean_comm (flat (Slot u c → Field p)) (flat (Slot u c → Field p))]
        conv_lhs =>
          arg 2; ext k
          rw [mean_comm (flat (Slot u c → Field p)) (flat (Slot u c → Field p))]
        rw [mean_comm (flat (Slot u c → Field p)) (flat (Slot u c → Field p))]
        apply congrArg (mean (flat (Slot u c → Field p))); funext z
        exact mean_comm _ _ _
      rw [hswap]
      refine (mean_mono (flat (Slot u c → Field p)) fun z _ => ?_).trans_eq (const_mean _ _)
      apply (multi_blind t s hs (A pk ct s z) (Figure5QuantumCPA.oracle p g h f)).trans
      gcongr
      exact queries pk ct s z
    · simp only [if_neg hs]
      have h1 : mean (flat (Slot u c → Field p)) (fun m =>
          mean (flat (G₁ p)) fun g =>
            mean (flat (G₂ p)) fun h =>
              mean (flat (F p)) fun f =>
                mean (flat (Slot u c → Field p)) fun k =>
                  mean (flat (Slot u c → Field p)) fun z =>
                    multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k) ≤ 1 :=
        (mean_mono (flat _) fun _ _ => (mean_mono (flat _) fun _ _ => (mean_mono (flat _) fun _ _ =>
          (mean_mono (flat _) fun _ _ => (mean_mono (flat _) fun _ _ => (mean_mono (flat _) fun _ _ =>
            multiHit_le_one ..).trans_eq (const_mean _ 1)).trans_eq (const_mean _ 1)).trans_eq
          (const_mean _ 1)).trans_eq (const_mean _ 1)).trans_eq (const_mean _ 1)).trans_eq (const_mean _ 1)
      have hnn : 0 ≤ 4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) := by positivity
      linarith
  have havg := mean_mono (flat (Slot u c → Salt p)) fun s _ => hsalt s
  rw [mean_add, const_mean] at havg
  exact havg.trans (add_le_add_right (overloaded_salt_prob t) _)

/-- **Tight Multi-User, Multi-Challenge Depth-Sensitive Equation (4) (Theorem 2 CPA):**
Zero `u · c` multiplier! Exact depth `d`, exact total queries `Q`, and exact
salt-multiplicity tail `C(u * c, t + 1) / |Salt|^t` reducing directly to the
single multi-user `IND_{c, u}-CPA` tester `multiPkeAdv (seededMultiPKE base keys u c) A`. -/
theorem multi_parallel_cpa_bound (base : Ietf.Primitives) (keys : PMF (Pub p))
    (A : MultiAttack p W lanes u c) (d Q t : ℕ)
    (depth : ∀ pk ct s z, (A pk ct s z).steps.length ≤ d)
    (queries : ∀ pk ct s z, QuantumParallel.calls (A pk ct s z).steps ≤ Q) :
    |multiGameProb base keys A true - multiGameProb base keys A false| ≤
      2 * Real.sqrt ((d : ℝ) *
        (multiPkeAdv (seededMultiPKE base keys u c) A +
         4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
         (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t)) := by
  let S_true := fun (pk : Fin u → Pub p) (m : Slot u c → Field p) (r : Slot u c → Seed p)
      (s : Slot u c → Salt p) (g : G₁ p) (h : G₂ p) (f : F p)
      (k z : Slot u c → Field p) =>
    let ct : Slot u c → Body p := fun i => (pke p base).encrypt (pk i.1) (m i) (r i)
    score (A pk ct s z) (Figure5QuantumCPA.oracle p g (progG₂ g h pk m s r k) (progF f ct s k z))
  let S_false := fun (pk : Fin u → Pub p) (m : Slot u c → Field p) (r : Slot u c → Seed p)
      (s : Slot u c → Salt p) (g : G₁ p) (h : G₂ p) (f : F p)
      (k z : Slot u c → Field p) =>
    let ct : Slot u c → Body p := fun i => (pke p base).encrypt (pk i.1) (m i) (r i)
    score (A pk ct s z) (Figure5QuantumCPA.oracle p g (progG₂ g h pk m s r k) f)
  let H_val := fun (pk : Fin u → Pub p) (m : Slot u c → Field p) (r : Slot u c → Seed p)
      (s : Slot u c → Salt p) (g : G₁ p) (h : G₂ p) (f : F p)
      (k z : Slot u c → Field p) =>
    let ct : Slot u c → Body p := fun i => (pke p base).encrypt (pk i.1) (m i) (r i)
    multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k
  have hpt (pk m r s g h f k z) :
      |S_true pk m r s g h f k z - S_false pk m r s g h f k z| ≤
      2 * Real.sqrt ((d : ℝ) * H_val pk m r s g h f k z) := by
    let ct : Slot u c → Body p := fun i => (pke p base).encrypt (pk i.1) (m i) (r i)
    have hp := multi_point (A pk ct s z) g h f pk ct s m r k z
    dsimp only [S_true, S_false, H_val]
    exact hp.trans (mul_le_mul_of_nonneg_left
      (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (depth pk ct s z))
        (multiHit_nonneg ..))) (by norm_num))
  have hstep1 : |multiGameProb base keys A true - multiGameProb base keys A false| ≤
      mean (Hybrid.inds u (fun _ => keys)) fun pk =>
        mean (flat (Slot u c → Field p)) fun m =>
          mean (flat (Slot u c → Seed p)) fun r =>
            mean (flat (Slot u c → Salt p)) fun s =>
              mean (flat (G₁ p)) fun g =>
                mean (flat (G₂ p)) fun h =>
                  mean (flat (F p)) fun f =>
                    mean (flat (Slot u c → Field p)) fun k =>
                      mean (flat (Slot u c → Field p)) fun z =>
                        2 * Real.sqrt ((d : ℝ) * H_val pk m r s g h f k z) := by
    unfold multiGameProb
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun pk _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun m _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun r _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun s _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun g _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun h _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun f _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun k _ => ?_)
    refine (abs_mean_le _ _ _).trans (mean_mono _ fun z _ => ?_)
    exact hpt pk m r s g h f k z
  simp_rw [mean_mul_const] at hstep1
  have hnn {α : Type} [Fintype α] (μ : PMF α) (fn : α → ℝ) (h : ∀ x, 0 ≤ fn x) : 0 ≤ mean μ fn :=
    (const_mean μ 0).symm.trans_le (mean_mono μ fun x _ => h x)
  have hjen :
      mean (Hybrid.inds u (fun _ => keys)) (fun pk =>
        mean (flat (Slot u c → Field p)) fun m =>
          mean (flat (Slot u c → Seed p)) fun r =>
            mean (flat (Slot u c → Salt p)) fun s =>
              mean (flat (G₁ p)) fun g =>
                mean (flat (G₂ p)) fun h =>
                  mean (flat (F p)) fun f =>
                    mean (flat (Slot u c → Field p)) fun k =>
                      mean (flat (Slot u c → Field p)) fun z =>
                        Real.sqrt ((d : ℝ) * H_val pk m r s g h f k z)) ≤
      Real.sqrt ((d : ℝ) * multiPkeBranch (seededMultiPKE base keys u c) A true) := by
    have j1 := mean_mono (Hybrid.inds u (fun _ => keys)) fun pk _ =>
      mean_mono (flat (Slot u c → Field p)) fun m _ =>
        mean_mono (flat (Slot u c → Seed p)) fun r _ =>
          mean_mono (flat (Slot u c → Salt p)) fun s _ =>
            mean_mono (flat (G₁ p)) fun g _ =>
              mean_mono (flat (G₂ p)) fun h _ =>
                mean_mono (flat (F p)) fun f _ =>
                  mean_mono (flat (Slot u c → Field p)) fun k _ =>
                    mean_sqrt_le (flat (Slot u c → Field p)) (fun z => (d : ℝ) * H_val pk m r s g h f k z)
                      (fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j2 := j1.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ => mean_mono _ fun r _ =>
      mean_mono _ fun s _ => mean_mono _ fun g _ => mean_mono _ fun h _ => mean_mono _ fun f _ =>
        mean_sqrt_le _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j3 := j2.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ => mean_mono _ fun r _ =>
      mean_mono _ fun s _ => mean_mono _ fun g _ => mean_mono _ fun h _ =>
        mean_sqrt_le _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j4 := j3.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ => mean_mono _ fun r _ =>
      mean_mono _ fun s _ => mean_mono _ fun g _ =>
        mean_sqrt_le _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j5 := j4.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ => mean_mono _ fun r _ =>
      mean_mono _ fun s _ =>
        mean_sqrt_le _ _ fun g => hnn _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j6 := j5.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ => mean_mono _ fun r _ =>
      mean_sqrt_le _ _ fun s => hnn _ _ fun g => hnn _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j7 := j6.trans (mean_mono _ fun pk _ => mean_mono _ fun m _ =>
      mean_sqrt_le _ _ fun r => hnn _ _ fun s => hnn _ _ fun g => hnn _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j8 := j7.trans (mean_mono _ fun pk _ =>
      mean_sqrt_le _ _ fun m => hnn _ _ fun r => hnn _ _ fun s => hnn _ _ fun g => hnn _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    have j9 := j8.trans (mean_sqrt_le _ _ fun pk => hnn _ _ fun m => hnn _ _ fun r => hnn _ _ fun s => hnn _ _ fun g => hnn _ _ fun h => hnn _ _ fun f => hnn _ _ fun k => hnn _ _ fun z => mul_nonneg (Nat.cast_nonneg _) (multiHit_nonneg ..))
    simp_rw [mean_mul_const] at j9
    refine j9.trans_eq (congrArg (fun x => Real.sqrt ((d : ℝ) * x)) ?_)
    unfold multiPkeBranch seededMultiPKE multiMonitorVal
    simp only [↓reduceIte]
    apply congrArg (mean _); funext pk
    apply congrArg (mean _); funext m
    have hmap_r :
        mean ((Hybrid.inds (u * c) (fun _ => flat (Seed p))).map fun rs i =>
          (pke p base).encrypt (pk i.1) (m i) (rs (finProdFinEquiv i)))
          (fun ct => mean (flat (Slot u c → Salt p)) fun s =>
            mean (flat (G₁ p)) fun g => mean (flat (G₂ p)) fun h =>
              mean (flat (F p)) fun f => mean (flat (Slot u c → Field p)) fun k =>
                mean (flat (Slot u c → Field p)) fun z =>
                  multiHit (A pk ct s z) (Figure5QuantumCPA.oracle p g h f) s m k) =
        mean (flat (Slot u c → Seed p)) (fun r =>
          mean (flat (Slot u c → Salt p)) fun s =>
            mean (flat (G₁ p)) fun g => mean (flat (G₂ p)) fun h =>
              mean (flat (F p)) fun f => mean (flat (Slot u c → Field p)) fun k =>
                mean (flat (Slot u c → Field p)) fun z => H_val pk m r s g h f k z) := by
      let er : (Fin (u * c) → Seed p) ≃ (Slot u c → Seed p) :=
        Equiv.arrowCongr (finProdFinEquiv (m := u) (n := c)).symm (Equiv.refl _)
      have hinds : Hybrid.inds (u * c) (fun _ => flat (Seed p)) = flat (Fin (u * c) → Seed p) :=
        Hybrid.inds_uniform (u * c)
      rw [hinds]
      have hmap_mean {α β : Type} [Fintype α] [Fintype β] (μ : PMF α) (e : α → β) (fn : β → ℝ) :
          mean (μ.map e) fn = mean μ (fun a => fn (e a)) := by
        unfold mean
        have h1 (b : β) : ((μ.map e) b).toReal * fn b =
            ∑ a : α, if b = e a then (μ a).toReal * fn b else 0 := by
          rw [PMF.map_apply, tsum_fintype, ENNReal.toReal_sum (fun a _ => by split_ifs <;> simp [PMF.apply_ne_top]),
            Finset.sum_mul]
          apply Finset.sum_congr rfl; intro a _; split_ifs <;> simp
        simp_rw [h1]
        rw [Finset.sum_comm]
        apply Finset.sum_congr rfl; intro a _
        rw [Finset.sum_ite_eq' Finset.univ (e a)]
        simp
      rw [hmap_mean]
      have heq_flat : (flat (Fin (u * c) → Seed p)).map er = flat (Slot u c → Seed p) := by
        ext r
        rw [PMF.map_apply, tsum_eq_single (er.symm r)]
        · simp [flat, PMF.uniformOfFintype_apply, Fintype.card_congr er]
        · intro x hx; exact if_neg (fun he => hx (er.injective (he.symm.trans (er.apply_symm_apply r).symm)))
      rw [← heq_flat, hmap_mean]
      apply congrArg (mean _); funext rs
      rfl
    exact hmap_r.symm
  have htrue_le :
      multiPkeBranch (seededMultiPKE base keys u c) A true ≤
      multiPkeAdv (seededMultiPKE base keys u c) A +
        4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
        (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t := by
    have hgap : multiPkeBranch (seededMultiPKE base keys u c) A true -
        multiPkeBranch (seededMultiPKE base keys u c) A false ≤
        multiPkeAdv (seededMultiPKE base keys u c) A := le_abs_self _
    have hdum := multi_dummy_branch (seededMultiPKE base keys u c) A t Q queries
    linarith
  calc
    |multiGameProb base keys A true - multiGameProb base keys A false|
        ≤ 2 * Real.sqrt ((d : ℝ) * multiPkeBranch (seededMultiPKE base keys u c) A true) :=
          hstep1.trans (mul_le_mul_of_nonneg_left hjen (by norm_num))
    _ ≤ 2 * Real.sqrt ((d : ℝ) *
          (multiPkeAdv (seededMultiPKE base keys u c) A +
           4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
           (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t)) :=
          mul_le_mul_of_nonneg_left
            (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left htrue_le (Nat.cast_nonneg _))) (by norm_num)

/-- **Salted Multi-User Depth-Sensitive Equation (4) (`t = 5`, `(u * c)^2 ≤ |Salt p|`):**
Directly matches Glabush et al. Equation (4) (`2√(d · (Adv_{IND_{c,u}-CPA} + 20 Q / |M| + 1 / |Salt|^2))`,
zero `u · c` loss, and `1 / |Salt|^2 ≤ 2^{-512}` for all salted FrodoKEM profiles). -/
theorem multi_parallel_cpa_salted_eq4 (base : Ietf.Primitives) (keys : PMF (Pub p))
    (A : MultiAttack p W lanes u c) (d Q : ℕ)
    (depth : ∀ pk ct s z, (A pk ct s z).steps.length ≤ d)
    (queries : ∀ pk ct s z, QuantumParallel.calls (A pk ct s z).steps ≤ Q)
    (hcap : (u * c) ^ 2 ≤ Fintype.card (Salt p)) :
    |multiGameProb base keys A true - multiGameProb base keys A false| ≤
      2 * Real.sqrt ((d : ℝ) *
        (multiPkeAdv (seededMultiPKE base keys u c) A +
         20 * (Q : ℝ) / (Fintype.card (Field p) : ℝ) +
         1 / (Fintype.card (Salt p) : ℝ) ^ 2)) := by
  have h := multi_parallel_cpa_bound base keys A d Q 5 depth queries
  have htail := overloaded_salt_salted (p := p) (u := u) (c := c) hcap
  have h20 : 4 * ((Q * 5 : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) =
      20 * (Q : ℝ) / (Fintype.card (Field p) : ℝ) := by push_cast; ring
  rw [h20] at h
  exact h.trans (mul_le_mul_of_nonneg_left
    (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left (add_le_add_right htail _) (Nat.cast_nonneg _)))
    (by norm_num))

/-! ### Part 5: End-to-End Composition with Multi-User Theorem 3 + Theorem 4 (LWE) -/

/-- Convert a `ZMod (2^d)` FrodoPKE public key `(A, B)` and ciphertext `(B', C)`
into the algebraic `Pub p` (with fixed dummy `seedA`) and `Body p` for the
uniform-`A` multi-user LWE game. -/
def designToPub (p : Profile) (seed : Bytes 16) (X : PKE.Rectangular.Design (2 ^ p.d) p.n 8) : Pub p :=
  ⟨seed, fun i j => LWEBridge.residue p.d (PKE.Rectangular.columns X.2 i j)⟩

def bodyToAlg (p : Profile) (ct : PKE.Rectangular.Body (2 ^ p.d) p.n 8 8) : Body p :=
  ⟨fun i j => LWEBridge.residue p.d (ct.1 i j),
   fun i j => LWEBridge.residue p.d (ct.2 i j)⟩

/-- Encode `Field p` into `Mat (2^p.d) 8 8` via `LWEBridge.residue.symm`. -/
def encodeZ (p : Profile) (base : Ietf.Primitives) (m : Field p) : PKE.Rectangular.Mat (2 ^ p.d) 8 8 :=
  fun i j => (LWEBridge.residue p.d).symm ((AlgebraicIetf.ops p base).encode m i j)

/-- Multi-user parallel monitor wrapped as a `Theorem3MultiUser` kernel on
uniform matrices `A_j` and independent noise `ψ : PMF (ZMod (2^p.d))`. -/
def lweMonitorKernel (p : Profile) (base : Ietf.Primitives) (seed : Bytes 16)
    (A : MultiAttack p W lanes u c) (b : Bool)
    (X : Fin u → PKE.Rectangular.Design (2 ^ p.d) p.n 8)
    (rs : Fin u → UserRows (2 ^ p.d) p.n 8 8 c) : PMF Bool :=
  (flat (Slot u c → Field p)).bind fun m =>
    let pks : Fin u → Pub p := fun j => designToPub p seed (X j)
    let cts : Slot u c → Body p := fun i =>
      bodyToAlg p (PKE.Rectangular.body (rs i.1 i.2) (encodeZ p base (if b then m i else Vector.replicate p.secBytes 0)))
    let v := multiMonitorVal A pks m cts
    PMF.bernoulliENNReal (ENNReal.ofReal v) (by
      rw [← ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (multiMonitorVal_mem A pks m cts).2)

private theorem lweMonitor_ideal_eq (p : Profile) (base : Ietf.Primitives) (seed : Bytes 16)
    (A : MultiAttack p W lanes u c) :
    haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
    Hybrid.win (idealMulti (q := 2 ^ p.d) (lweMonitorKernel p base seed A true)) =
    Hybrid.win (idealMulti (q := 2 ^ p.d) (lweMonitorKernel p base seed A false)) := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  apply congrArg Hybrid.win
  unfold idealMulti lweMonitorKernel
  apply congrArg (Hybrid.inds u _).bind; funext X
  rw [PMF.bind_comm _ (flat (Slot u c → Field p)), PMF.bind_comm _ (flat (Slot u c → Field p))]
  apply congrArg (flat (Slot u c → Field p)).bind; funext m
  let pks : Fin u → Pub p := fun j => designToPub p seed (X j)
  let g_fn : (Fin u → Fin c → PKE.Rectangular.Body (2 ^ p.d) p.n 8 8) → PMF Bool := fun cts =>
    let v := multiMonitorVal A pks m (fun i => bodyToAlg p (cts i.1 i.2))
    PMF.bernoulliENNReal (ENNReal.ofReal v) (by
      rw [← ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (multiMonitorVal_mem A pks m _).2)
  have hblind (M : Fin u → Fin c → PKE.Rectangular.Mat (2 ^ p.d) 8 8) :
      (Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X j))).bind
        (fun rs => g_fn (fun j k => PKE.Rectangular.body (rs j k) (M j k))) =
      (Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X j))).bind
        (fun rs => g_fn (fun j k => (fun i j' => (rs j k i).1 j', fun i j' => (rs j k i).2 j'))) := by
    let shiftRow' (v : PKE.Rectangular.Vec (2 ^ p.d) 8) :
        PKE.Rectangular.Row (2 ^ p.d) p.n 8 ≃ PKE.Rectangular.Row (2 ^ p.d) p.n 8 :=
      { toFun := fun x => (x.1, fun i => x.2 i + v i)
        invFun := fun x => (x.1, fun i => x.2 i - v i)
        left_inv := fun x => by ext1 <;> simp [add_sub_cancel_right]
        right_inv := fun x => by ext1 <;> simp [sub_add_cancel] }
    have hs : (Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X j))).map
        (fun rs j k i => shiftRow' (M j k i) (rs j k i)) =
        Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X j)) := by
      refine (Hybrid.inds_map u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X j))
        (fun j (ur : UserRows (2 ^ p.d) p.n 8 8 c) k i => shiftRow' (M j k i) (ur k i))).trans ?_
      congr 1; funext j; unfold flatUserRows
      refine (Hybrid.inds_map c (fun _ => Hybrid.inds 8 (fun _ => PKE.Rectangular.flatRow (2 ^ p.d) p.n 8 (X j)))
        (fun k (mr : Fin 8 → PKE.Rectangular.Row (2 ^ p.d) p.n 8) i => shiftRow' (M j k i) (mr i))).trans ?_
      congr 1; funext k
      refine (Hybrid.inds_map 8 (fun _ => PKE.Rectangular.flatRow (2 ^ p.d) p.n 8 (X j))
        (fun i r => shiftRow' (M j k i) r)).trans ?_
      congr 1; funext i
      ext y
      rw [PMF.map_apply, tsum_eq_single ((shiftRow' (M j k i)).symm y)]
      · simp [PKE.Rectangular.flatRow, PMF.uniformOfFintype_apply]
      · intro z hz; exact if_neg (fun he => hz ((shiftRow' (M j k i)).injective
          (he.symm.trans ((shiftRow' (M j k i)).apply_symm_apply y).symm)))
    conv_rhs => rw [← hs, PMF.bind_map]
    rfl
  exact (hblind (fun j k => encodeZ p base (m (j, k)))).trans
    (hblind (fun _ _ => encodeZ p base (Vector.replicate p.secBytes 0))).symm

/-- **End-to-End Tight Multi-User Quantum CPA → Multi-Instance Matrix Decision-LWE
(ZERO `u · c` LOSS!):**
On uniform matrices `A_j` and noise `ψ : PMF (ZMod (2^p.d))`, the real vs ideal
multi-user parallel monitor gap is bounded directly by `multiMatrixColAdv + multiMatrixRowAdv`
with **factor 1** (zero `u`, zero `c`, zero `8` multiplier!). -/
theorem multi_parallel_monitor_to_matrix_lwe (p : Profile) (base : Ietf.Primitives)
    (seed : Bytes 16) (ψ : PMF (LWEBridge.Z p.d)) (A : MultiAttack p W lanes u c) :
    haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
    |Hybrid.win (realMulti (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A true)) -
     Hybrid.win (realMulti (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A false))| ≤
      multiMatrixColAdv u 8 ψ (matrixColTest ψ (lweMonitorKernel p base seed A true)) +
      multiMatrixRowAdv u c 8 ψ (lweMonitorKernel p base seed A true) +
      multiMatrixColAdv u 8 ψ (matrixColTest ψ (lweMonitorKernel p base seed A false)) +
      multiMatrixRowAdv u c 8 ψ (lweMonitorKernel p base seed A false) := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  have ht := event_gap_matrix (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A true)
  have hf := event_gap_matrix (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A false)
  have heq := lweMonitor_ideal_eq p base seed A
  have htri := abs_sub_le
    (Hybrid.win (realMulti (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A true)))
    (Hybrid.win (idealMulti (q := 2 ^ p.d) (lweMonitorKernel p base seed A true)))
    (Hybrid.win (realMulti (q := 2 ^ p.d) ψ (lweMonitorKernel p base seed A false)))
  rw [heq] at ht htri
  rw [abs_sub_comm (Hybrid.win (idealMulti (q := 2 ^ p.d) (lweMonitorKernel p base seed A false)))] at htri
  linarith

/-- **End-to-End Sharp Multi-User Quantum CPA → Uniform-Secret Decision-LWE
(Theorems 3 + 4, saving a factor of `c` on public keys and factor 2 on single-branch):**
For any `u, c ≥ 1`, any depth `d`, total queries `Q`, salt multiplicity `t`,
and uniform-secret pivot margin `r`:
`win (realMulti true) ≤ 8u · ε_col^unif + 8uc · ε_row^unif + (8u + 8uc) / 2^r + 4 t Q / |M| + C(uc, t+1) / |Salt|^t`
(so taking `2√(d · ·)` gives the full end-to-end depth-sensitive uniform-secret LWE bound!). -/
theorem multi_parallel_monitor_to_uniform_secret_lwe [NeZero u] [NeZero c]
    (p : Profile) (base : Ietf.Primitives) (seed : Bytes 16) (r t Q : ℕ)
    (ψ : PMF (LWEBridge.Z p.d)) (A : MultiAttack p W lanes u c)
    (queries : ∀ pk ct s z, QuantumParallel.calls (A pk ct s z).steps ≤ Q) :
    haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
    let sel := Figure5IdealGenUniformSecret.selector p r
    let F := lweMonitorKernel p base seed A true
    let C := LWEBridge.columnTest p.d p.n (frodoColTest p (multiColDistinguisher ψ F))
    let R := LWEBridge.rowTest p.d p.n (frodoRowTest p (multiRowDistinguisher ψ F))
    Hybrid.win (realMulti (q := 2 ^ p.d) ψ F) ≤
      ((8 * u : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel C +
      ((8 * u * c : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel R +
      ((8 * u + 8 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ r +
      4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
      (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  let F := lweMonitorKernel p base seed A true
  have hgap := frodo_multiuser_uniform_secret_event (u := u) (c := c) p r ψ F
  have hideal : Hybrid.win (idealMulti (q := 2 ^ p.d) F) ≤
      4 * ((Q * t : ℕ) : ℝ) / (Fintype.card (Field p) : ℝ) +
      (((u * c).choose (t + 1) : ℕ) : ℝ) / (Fintype.card (Salt p) : ℝ) ^ t := by
    rw [lweMonitor_ideal_eq p base seed A]
    let M_ideal : MultiPKEModel p u c :=
      { keygen := (Hybrid.inds u (fun _ => PKE.Rectangular.drawDesign (2 ^ p.d) p.n 8)).map (fun X j => designToPub p seed (X j))
        encrypt := fun _ _ => (Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c
          (fun _ _ => 0, fun _ _ => 0))).map fun rs i =>
            bodyToAlg p (PKE.Rectangular.body (rs i.1 i.2) (encodeZ p base (Vector.replicate p.secBytes 0))) }
    have hwin_eq : Hybrid.win (idealMulti (q := 2 ^ p.d) (lweMonitorKernel p base seed A false)) =
        multiPkeBranch M_ideal A false := by
      unfold idealMulti lweMonitorKernel multiPkeBranch M_ideal
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hwin_bind {α : Type} [Fintype α] (μ : PMF α) (fn : α → PMF Bool) :
          Hybrid.win (μ.bind fn) = mean μ (fun x => Hybrid.win (fn x)) := by
        rw [Hybrid.win, PMF.bind_apply, tsum_fintype,
          ENNReal.toReal_sum (fun x _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _))]
        unfold mean
        apply Finset.sum_congr rfl; intro x _; rw [ENNReal.toReal_mul]; rfl
      have hmap_mean {α β : Type} [Fintype α] [Fintype β] (μ : PMF α) (e : α → β) (fn : β → ℝ) :
          mean (μ.map e) fn = mean μ (fun a => fn (e a)) := by
        unfold mean
        have h1 (b : β) : ((μ.map e) b).toReal * fn b =
            ∑ a : α, if b = e a then (μ a).toReal * fn b else 0 := by
          rw [PMF.map_apply, tsum_fintype,
            ENNReal.toReal_sum (fun a _ => by split_ifs <;> simp [PMF.apply_ne_top]), Finset.sum_mul]
          apply Finset.sum_congr rfl; intro a _; split_ifs <;> simp
        simp_rw [h1]; rw [Finset.sum_comm]
        apply Finset.sum_congr rfl; intro a _
        rw [Finset.sum_ite_eq' Finset.univ (e a)]; simp
      rw [hwin_bind, hmap_mean]
      apply congrArg (mean _); funext X
      rw [hwin_bind]
      simp_rw [hwin_bind]
      rw [mean_comm]
      apply congrArg (mean _); funext m
      rw [hmap_mean]
      have hflat_indep : ∀ X' : Fin u → PKE.Rectangular.Design (2 ^ p.d) p.n 8,
          Hybrid.inds u (fun j => flatUserRows (2 ^ p.d) p.n 8 8 c (X' j)) =
          Hybrid.inds u (fun _ => flatUserRows (2 ^ p.d) p.n 8 8 c (fun _ _ => 0, fun _ _ => 0)) := fun _ => rfl
      rw [hflat_indep X]
      apply congrArg (mean _); funext rs
      have hbern (v : ℝ) (hv : 0 ≤ v ∧ v ≤ 1) :
          Hybrid.win (PMF.bernoulliENNReal (ENNReal.ofReal v) (by rw [← ENNReal.ofReal_one]; exact ENNReal.ofReal_le_ofReal hv.2)) = v :=
        ENNReal.toReal_ofReal hv.1
      exact hbern _ (multiMonitorVal_mem A _ _ _)
    rw [hwin_eq]
    exact multi_dummy_branch M_ideal A t Q queries
  have h1 := (le_abs_self _).trans hgap
  linarith

end
end Frodo.Security.Figure5MultiParallelCPA
