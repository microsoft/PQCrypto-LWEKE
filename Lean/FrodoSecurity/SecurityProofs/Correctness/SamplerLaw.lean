import IetfFrodoKEM
import SecurityProofs.Correctness.Spreadness
import Mathlib.Data.Fintype.EquivFin
import Mathlib.Data.Fintype.Sigma

/-! # The IETF sampler on one uniform word

Each word carries a magnitude selector in its upper fifteen bits and a sign
in the low bit. The two signs coincide at zero. The proof constructs a
bijection between the 65,536 words and a disjoint union of fibers, one
fiber for each signed entry in the paper's Table 3.
-/
namespace Frodo.Security.SamplerLaw
open Spreadness
open Frodo.KEM (Profile)
open scoped ENNReal BigOperators
noncomputable section

def level (p : Profile) : Level :=
  match p.level with
  | .l640 => .l640 | .l976 => .l976 | .l1344 => .l1344

abbrev Index (p : Profile) := Fin (weights (level p)).length

def signed (l : Level) (i : Fin (weights l).length) : ℤ :=
  (i.val : ℤ) - (((halfWeights l).length - 1 : ℕ) : ℤ)

private def weight (p : Profile) (i : Index p) := (weights (level p)).get i

private def base (p : Profile) (m : ℕ) :=
  if m = 0 then 0 else (p.thresholds[m-1]?.getD 32767) + 1

private def raw (p : Profile) (i : Index p) (k : ℕ) : ℕ :=
  let z := signed (level p) i
  if z = 0 then k
  else 2 * (base p z.natAbs + k) + (if z < 0 then 1 else 0)

private def count (p : Profile) (x : ℕ) :=
  p.thresholds.countP (fun t => decide (t < x/2))

/-- Check the two endpoints of every signed bin using only the short
threshold and probability tables. No exhaustive traversal of words is needed. -/
private theorem endpoints (p : Profile) : ∀ i : Index p,
    let last := raw p i (weight p i - 1)
    last < 65536 ∧ count p (raw p i 0) = (signed (level p) i).natAbs ∧
      count p last = (signed (level p) i).natAbs := by
  rcases p with ⟨l, v, g⟩
  cases l <;> cases v <;> cases g <;> decide

private theorem raw_mono (p : Profile) (i : Index p) : StrictMono (raw p i) := by
  intro a b h
  dsimp [raw]
  split <;> omega

private theorem count_mono (p : Profile) : Monotone (count p) := by
  intro a b h
  apply List.countP_mono_left
  intro t _ h'
  simp only [decide_eq_true_eq] at h' ⊢
  omega

private def word (p : Profile) (i : Index p) (k : Fin (weight p i)) : Fin 65536 :=
  ⟨raw p i k, (lt_of_le_of_lt ((raw_mono p i).monotone (by omega)) (endpoints p i).1)⟩

private theorem word_sample (p : Profile) (i : Index p) (k : Fin (weight p i)) :
    Ietf.Sample p (BitVec.ofFin (word p i k)) = signed (level p) i := by
  have low := count_mono p ((raw_mono p i).monotone (Nat.zero_le k.val))
  have high := count_mono p ((raw_mono p i).monotone
    (show k.val ≤ weight p i - 1 by omega))
  rw [(endpoints p i).2.1] at low
  rw [(endpoints p i).2.2] at high
  change (if raw p i k % 2 = 0 then (count p (raw p i k) : ℤ) else -(count p (raw p i k) : ℤ)) = _
  rw [le_antisymm high low]
  dsimp only [raw]
  by_cases hz : signed (level p) i = 0
  · simp [hz]
  by_cases hs : signed (level p) i < 0
  · simp [hz, hs, abs_of_neg hs, Nat.mul_add_mod]
  · simp [hz, hs, abs_of_nonneg (le_of_not_gt hs)]

abbrev Fibers (p : Profile) := (i : Index p) × Fin ((weights (level p)).get i)

private def words (p : Profile) : Fibers p ≃ Fin 65536 :=
  Equiv.ofBijective (fun x => word p x.1 x.2) ((Fintype.bijective_iff_injective_and_card _).mpr (by
    constructor
    · rintro ⟨i,k⟩ ⟨j,t⟩ he
      have he' : word p i k = word p j t := he
      have hs := congrArg (fun b => Ietf.Sample p (BitVec.ofFin b)) he'
      have hws1 : Ietf.Sample p (BitVec.ofFin (word p i k)) = signed (level p) i := word_sample p i k
      have hws2 : Ietf.Sample p (BitVec.ofFin (word p j t)) = signed (level p) j := word_sample p j t
      rw [hws1, hws2] at hs
      have hi : i = j := Fin.ext (by dsimp [signed] at hs; omega)
      subst j
      have ht : k = t := Fin.ext ((raw_mono p i).injective (congrArg Fin.val he'))
      subst t
      rfl
    · simpa [Fibers, Fintype.card_sigma] using table_normalized (level p)))

private theorem words_apply (p : Profile) (x : Fibers p) : words p x = word p x.1 x.2 := rfl

/-- A uniform 16-bit word represented without choosing a Fintype enumeration of BitVec. -/
def uniformWord : PMF (BitVec 16) :=
  (PMF.uniformOfFintype (Fin 65536)).map BitVec.ofFin

/-- For every IETF profile the signed integer returned by Sample has exactly
the paper's Table 3 distribution when the input is one uniform 16-bit word. -/
theorem sample_law (p : Profile) :
    uniformWord.map (Ietf.Sample p) = (tableLaw (level p)).map (signed (level p)) := by
  classical
  ext z
  rw [uniformWord, PMF.map_comp, PMF.map_apply, PMF.map_apply, tsum_fintype, tsum_fintype]
  rw [← (words p).sum_comp]
  have hws : ∀ (i : Index p) (k : Fin ((weights (level p)).get i)),
      Ietf.Sample p (BitVec.ofFin (word p i k)) = signed (level p) i := word_sample p
  simp only [Function.comp_apply, words_apply, hws, Fintype.sum_sigma,
    PMF.uniformOfFintype_apply, Fintype.card_fin]
  apply Finset.sum_congr rfl
  intro i _
  by_cases h : z = signed (level p) i
  · simp [h, tableLaw, div_eq_mul_inv, nsmul_eq_mul, Finset.sum_const, Fintype.card_fin]
  · simp [h]

theorem width_eq (p : Profile) : width (level p) = p.d := by
  rcases p with ⟨l, v, g⟩
  cases l <;> rfl

private theorem sampled_residue (l : Level) : ∀ i : Fin (weights l).length,
    (BitVec.ofInt (width l) (signed l i)).toFin = residue l i := by
  cases l <;> decide

/-- Applying the coefficient reduction used by SampleMatrix yields exactly
the residue distribution used by the spreadness and failure proofs. -/
theorem sample_error_law (p : Profile) :
    uniformWord.map (fun w => (BitVec.ofInt (width (level p)) (Ietf.Sample p w)).toFin) =
      errorLaw (level p) := by
  let reduce := fun z : ℤ => (BitVec.ofInt (width (level p)) z).toFin
  change uniformWord.map (reduce ∘ Ietf.Sample p) = _
  rw [← PMF.map_comp, sample_law, PMF.map_comp]
  exact congrArg (tableLaw (level p)).map (funext (sampled_residue (level p)))


end
end Frodo.Security.SamplerLaw
