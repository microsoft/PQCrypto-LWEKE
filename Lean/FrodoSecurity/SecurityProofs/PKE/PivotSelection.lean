import SecurityProofs.PKE.NormalForm
import Mathlib.LinearAlgebra.Matrix.Rank
import Mathlib.Algebra.Field.ZMod
import Mathlib.LinearAlgebra.Matrix.NonsingularInverse

/-! Lifting a set of independent binary sample rows to an invertible pivot over
the actual power-of-two modulus. -/
namespace Frodo.Security.NormalForm
open Matrix

theorem good_injective (A : Design n t) (h : A ∉ badDesigns n t) :
    Function.Injective A.mulVec := by
  classical
  change Function.Injective A.mulVecLin
  apply LinearMap.ker_eq_bot.mp
  apply Matrix.ker_mulVecLin_eq_bot_iff.mpr
  intro w hz
  by_contra hn
  exact h (Finset.mem_biUnion.mpr ⟨w, by simp [hn], by simpa [annihilators] using hz⟩)

/-- An injective binary sample matrix contains a nonsingular square row minor. -/
theorem binary_pivot (A : Design n t) (h : Function.Injective A.mulVec) :
    ∃ pick : Fin n ↪ Fin t, IsUnit (A.submatrix pick id) := by
  classical
  obtain ⟨κ, rows, inj, spanEq, li⟩ := exists_linearIndependent' (ZMod 2) A.row
  letI : Fintype κ := Fintype.ofInjective rows inj
  have cardEq : Fintype.card κ = Fintype.card (Fin n) := by
    calc
      _ = Module.finrank (ZMod 2) (Submodule.span (ZMod 2) (Set.range (A.row ∘ rows))) :=
        linearIndependent_iff_card_eq_finrank_span.mp li
      _ = _ := by
        rw [spanEq, ← A.rank_eq_finrank_span_row, A.rank_eq_finrank_span_cols]
        exact (linearIndependent_iff_card_eq_finrank_span.mp (Matrix.mulVec_injective_iff.mp h)).symm
  let e := Fintype.equivOfCardEq cardEq.symm
  let pick : Fin n ↪ Fin t := ⟨rows ∘ e, inj.comp e.injective⟩
  exact ⟨pick, Matrix.linearIndependent_rows_iff_isUnit.mp (li.comp e e.injective)⟩

abbrev RingQ (d : ℕ) := ZMod (2^(d+1))

/-- Reduction modulo 2 from the power-of-two modulus. -/
def parity (d : ℕ) : RingQ d →+* ZMod 2 :=
  ZMod.castHom (show 2 ∣ 2^(d+1) by simp [pow_succ]) (ZMod 2)

theorem parity_surj (d : ℕ) : Function.Surjective (parity d) := by
  intro v
  exact ⟨(v.val : RingQ d), by simp⟩

theorem unit_of_parity_ne_zero (z : RingQ d) (h : parity d z ≠ 0) : IsUnit z := by
  have hcast : ((z.val : ℕ) : ZMod 2) ≠ 0 := by
    rwa [← map_natCast (parity d), ZMod.natCast_zmod_val]
  have hodd : ¬ 2 ∣ z.val := fun hv => hcast ((ZMod.natCast_eq_zero_iff _ _).mpr hv)
  rw [← ZMod.natCast_zmod_val z, ZMod.isUnit_iff_coprime]
  exact ((Nat.Prime.coprime_iff_not_dvd Nat.prime_two).mpr hodd).symm.pow_right _

/-- Every prefix that passes the binary rank check supplies an invertible
minor over the original residue ring. The choice depends only on the design. -/
theorem exists_pivot_of_good (A : Matrix (Fin t) (Fin n) (RingQ d))
    (h : A.map (parity d) ∉ badDesigns n t) :
    ∃ pick : Fin n ↪ Fin t, IsUnit (A.submatrix pick id) := by
  classical
  obtain ⟨pick, hp⟩ := binary_pivot _ (good_injective _ h)
  refine ⟨pick, (Matrix.isUnit_iff_isUnit_det _).mpr (unit_of_parity_ne_zero _ ?_)⟩
  rw [RingHom.map_det]
  exact ((Matrix.isUnit_iff_isUnit_det _).mp hp).ne_zero

/-- An additive map with equal-size fibers preserves the relative size of
every subset under pullback. Cardinalities avoid any measure convention. -/
theorem pullback_card {X Y : Type} [AddCommGroup X] [AddCommGroup Y]
    [Fintype X] [Fintype Y] [DecidableEq Y]
    (f : X →+ Y) (hf : Function.Surjective f) (B : Finset Y) :
    (Finset.univ.filter (fun x => f x ∈ B)).card * Fintype.card Y =
      B.card * Fintype.card X := by
  classical
  let K := {x : X // f x = 0}
  let e (b : Finset Y) : {x : X // f x ∈ b} ≃ K × {y : Y // y ∈ b} :=
    { toFun := fun x => (⟨x.1 - (hf (f x.1)).choose, by simp [(hf _).choose_spec]⟩, ⟨f x.1,x.2⟩)
      invFun := fun y => ⟨y.1.val + (hf y.2.val).choose, by simp [y.1.property, (hf _).choose_spec, y.2.property]⟩
      left_inv := by intro x; apply Subtype.ext; simp
      right_inv := by rintro ⟨⟨x,hx⟩,⟨y, hy⟩⟩; simp [hx, (hf _).choose_spec] }
  have calcCard (b : Finset Y) : (Finset.univ.filter (fun x => f x ∈ b)).card = Fintype.card K * b.card := by
    have h := Fintype.card_congr (e b)
    rw [Fintype.card_prod, Fintype.card_coe] at h
    calc
      _ = Fintype.card {x : X // f x ∈ b} :=
        (Fintype.card_ofFinset (Finset.univ.filter (fun x => f x ∈ b))
          (p := {x : X | f x ∈ b}) (by intro x; simp)).symm
      _ = _ := h
  have hall := calcCard Finset.univ
  simp at hall
  rw [calcCard, hall]
  ac_rfl

/-- Failure means that reduction of the (n+k)-row prefix modulo 2 has a
nonzero null vector. -/
noncomputable def badPrefix (d n k : ℕ) : Finset (Matrix (Fin (n+k)) (Fin n) (RingQ d)) := by
  classical
  exact Finset.univ.filter (fun A => A.map (parity d) ∈ badDesigns n (n+k))

theorem prefix_failure_count (d n k : ℕ) :
    (badPrefix d n k).card * 2^k ≤ Fintype.card (Matrix (Fin (n+k)) (Fin n) (RingQ d)) := by
  classical
  let X := Matrix (Fin (n+k)) (Fin n) (RingQ d)
  let Y := Design n (n+k)
  let f : X →+ Y :=
    { toFun := fun A => A.map (parity d)
      map_zero' := by ext i j; exact (parity d).map_zero
      map_add' := by intro A B; ext i j; exact (parity d).map_add (A i j) (B i j) }
  have hf : Function.Surjective f := by
    intro A
    refine ⟨Matrix.of (fun i j => ((A i j).val : RingQ d)), ?_⟩
    ext i j
    change parity d ((A i j).val : RingQ d) = _
    simp
  have hp : (badPrefix d n k).card * Fintype.card Y =
        (badDesigns n (n+k)).card * Fintype.card X :=
    pullback_card f hf _
  suffices H : Fintype.card Y * ((badPrefix d n k).card * 2^k) ≤ Fintype.card Y * Fintype.card X from
    Nat.le_of_mul_le_mul_left H Fintype.card_pos
  calc
    Fintype.card Y * ((badPrefix d n k).card * 2^k)
        = ((badPrefix d n k).card * Fintype.card Y) * 2^k := by ac_rfl
    _ = ((badDesigns n (n+k)).card * 2^k) * Fintype.card X := by rw [hp]; ac_rfl
    _ ≤ Fintype.card Y * Fintype.card X := Nat.mul_le_mul_right _ (rank_failure_count n k)

end Frodo.Security.NormalForm
