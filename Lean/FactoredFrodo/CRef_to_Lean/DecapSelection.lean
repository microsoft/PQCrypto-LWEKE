import CRef_to_Lean.KEM
import CRef_to_Lean.Selection

namespace Frodo.KEM
open Frodo.Selection

/-- The reference comparison visits the decoded and recomputed residues in
row-major order as canonical uint16_t values. In D=15 the caller masks the
regenerated B' before entering this comparison. -/
def comparisonWords {d r c : Nat} (a b : Matrix d r c) : List (BitVec 16 × BitVec 16) :=
  (List.finRange r).flatMap fun i =>
    (List.finRange c).map fun j => ((a i j).setWidth 16, (b i j).setWidth 16)

private theorem samewords {d r c : Nat} (h : d ≤ 16) (a b : Matrix d r c) :
    agrees (comparisonWords a b) = true ↔ a = b := by
  simp only [agrees, comparisonWords, List.all_eq_true, List.mem_flatMap, List.mem_map,
    Bool.beq_eq_decide_eq, decide_eq_true_eq]
  constructor
  · intro hx
    funext i j
    have h16 : (a i j).setWidth 16 = (b i j).setWidth 16 := by
      have hi : i ∈ List.finRange r := List.mem_ofFn.mpr ⟨i, rfl⟩
      have hj : j ∈ List.finRange c := List.mem_ofFn.mpr ⟨j, rfl⟩
      exact of_decide_eq_true (by simpa using hx _ ⟨i,hi,j,hj,rfl⟩)
    have eq := congrArg (BitVec.setWidth d) h16
    simpa [h] using eq
  · rintro rfl pair ⟨i, _, j, _, rfl⟩
    simp

private theorem comparison_packed (p : Profile) {r c : Nat} (a : Matrix p.d r c)
    (wire : Bytes (p.packedBytes r c)) (aligned : 8 * p.packedBytes r c = r*c*p.d) :
    agrees (comparisonWords (unpack p r c wire) a) = true ↔ pack p a = wire := by
  have hd : p.d ≤ 16 := by cases p with | mk l v g => cases l <;> simp [Profile.d]
  rw [samewords hd]
  constructor
  · intro ha
    rw [← ha]
    apply pack_unpack
    exact aligned
  · rintro rfl
    exact unpack_pack _ _

/-- C's two matrix comparisons select the same key as Algorithm 10's equality
of the two received packed byte strings, for every correctly sized ciphertext. -/
theorem reference_selection (p : Profile) (received : CipherBody p)
    (bp : Matrix p.d 8 p.n) (c : Matrix p.d 8 8)
    (keys : List (BitVec 8 × BitVec 8)) :
    selectKey (verify (comparisonWords (unpack p 8 p.n received.c1) bp) |||
               verify (comparisonWords (unpack p 8 8 received.c2) c)) keys =
      if (CipherBody.mk (pack p bp) (pack p c) = received)
      then keys.map Prod.fst else keys.map Prod.snd := by
  rw [rejection_key]
  congr 1
  apply propext
  rw [Bool.and_eq_true, comparison_packed, comparison_packed]
  · cases received; simp
  · exact (packed_aligned p).2.2
  · exact (packed_aligned p).2.1

end Frodo.KEM
