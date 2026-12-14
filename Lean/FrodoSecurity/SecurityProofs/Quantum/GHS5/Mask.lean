import SecurityProofs.Quantum.GHS5.Project

/-! Removing previously issued addresses from an extraction. The old
and new outcomes can differ only on a compressed match in a removed
cell. A cell known to miss in the ordinary basis contributes at most
twice its fiber density to the probability of a compressed match. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

/-- Ignore cells whose addresses have already issued a challenge. -/
def mask (F : Finset X) (S : X → Finset Y) (x : X) : Finset Y :=
  if x ∈ F then ∅ else S x

private theorem empty_fiber (o : Option Y) : inFiber ∅ o = false := by
  cases o <;> simp [inFiber]

private theorem compressed_match (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y : ℝ) ≤ ε)
    (v : Ket X Y Z) (x : X)
    (miss : ∀ z db, inFiber (S x) (db x) → v (z,db) = 0) :
    (∑ z, ∑ db, if inFiber (S x) (db x) then ‖compress v db z‖^2 else 0) ≤
      2*ε*‖v‖^2 := by
  let B := fun i => if i = x then S x else ∅
  have small (i : X) : (B i).card / (Fintype.card Y : ℝ) ≤ ε := by
    by_cases e : i = x
    · simpa only [B,if_pos e] using cap x
    · have lo : 0 ≤ ε := le_trans (by positivity) (cap x)
      simp [B,e,lo]
  have fixed : Spectral.noneBranch (fun _ : Z => B) (amplitude v) = amplitude v := by
    funext db z
    by_cases h : inFiber (S x) (db x)
    · simp only [Spectral.noneBranch,amplitude,miss z db h,ite_self]
    · have empty : (Finset.univ.filter fun i => inFiber (B i) (db i)) = ∅ := by
        ext i
        by_cases e : i = x
        · subst i; simp [B,h]
        · simp [B,e,empty_fiber]
      simp [Spectral.noneBranch,extraction,empty,first]
  have bound := Spectral.full_miss (Finset.univ : Finset X).toList (Finset.nodup_toList _)
    (by simp) (fun _ : Z => B) (fun _ => x) ε (fun _ => small) (amplitude v)
  rw [fixed,weight] at bound
  simpa only [B,if_true,compress] using bound

private theorem changed (F H : Finset X) (S : X → Finset Y)
    (possible : ∀ x ∈ F, x ∉ H → S x = ∅) (db : DB X Y)
    (ne : extraction S db ≠ extraction (mask F S) db) :
    ∃ x ∈ H, x ∈ F ∧ inFiber (S x) (db x) := by
  by_contra! nope
  apply ne
  unfold extraction
  apply congrArg first
  ext x
  erw [Finset.mem_filter, Finset.mem_filter]
  by_cases h : x ∈ F
  · by_cases mem : x ∈ H
    · simp [mask,h,empty_fiber,nope x mem h]
    · simp [mask,h,empty_fiber,possible x h mem]
  · simp [mask,h]

private theorem indicator_diff (a b : Option X) (c : ℂ) (ne : a ≠ b) :
    (∑ t, ‖(if a = t then c else 0) - (if b = t then c else 0)‖^2) =
      2*‖c‖^2 := by
  have eq (t : Option X) :
      ‖(if a = t then c else 0) - (if b = t then c else 0)‖^2 =
        (if a = t then ‖c‖^2 else 0) + (if b = t then ‖c‖^2 else 0) := by
    by_cases ha : a = t
    · subst t; simp [Ne.symm ne]
    · by_cases hb : b = t <;> simp [ha,hb]
  simp_rw [eq]
  simp [Finset.sum_add_distrib,two_mul]

/-- The relevant count T only needs to bound the number of removed
addresses on which this particular target can have a nonempty fiber. -/
theorem mask_close (F H : Finset X) (S : X → Finset Y) (ε : ℝ) (T : ℕ)
    (lo : 0 ≤ ε) (cap : ∀ x, (S x).card / (Fintype.card Y : ℝ) ≤ ε)
    (possible : ∀ x ∈ F, x ∉ H → S x = ∅) (size : H.card ≤ T)
    (v : Ket X Y Z) (miss : ∀ x ∈ F, ∀ z db, inFiber (S x) (db x) → v (z,db) = 0) :
    Real.sqrt (∑ a, ‖extPart S v a - extPart (mask F S) v a‖^2) ≤
      2 * Real.sqrt (T*ε) * ‖v‖ := by
  apply Real.sqrt_le_iff.mpr
  refine ⟨by positivity,?_⟩
  let C := H ∩ F
  let charge := fun (x : X) z (db : DB X Y) =>
    if inFiber (S x) (db x) then ‖compress v db z‖^2 else 0
  have bound (z : Z) (db : DB X Y) :
      (∑ t, ‖recordBranch (fun _ => S) (compress v) t db z -
        recordBranch (fun _ => mask F S) (compress v) t db z‖^2) ≤
      2 * ∑ x ∈ C, charge x z db := by
    have nn (x : X) (_ : x ∈ C) : 0 ≤ charge x z db := by
      exact ite_nonneg (sq_nonneg _) le_rfl
    by_cases eq : extraction S db = extraction (mask F S) db
    · simp [recordBranch,eq]
      exact Finset.sum_nonneg nn
    · obtain ⟨x,h,f,hit⟩ := changed F H S possible db eq
      unfold recordBranch
      rw [indicator_diff _ _ _ eq]
      have one := Finset.single_le_sum (f := fun i => charge i z db) nn
        (show x ∈ C from Finset.mem_inter.mpr ⟨h,f⟩)
      exact mul_le_mul_of_nonneg_left (by simpa only [charge,if_pos hit] using one) (by norm_num)
  simp only [←compress_weight,compress_sub,ext_mask,bornWeight,Pi.sub_apply]
  rw [Finset.sum_comm]
  calc
    _ ≤ ∑ z, ∑ db, 2 * ∑ x ∈ C, charge x z db := by
      apply Finset.sum_le_sum
      intro z _
      rw [Finset.sum_comm]
      exact Finset.sum_le_sum fun db _ => bound z db
    _ = 2 * ∑ x ∈ C, ∑ z, ∑ db, charge x z db := by
      simp only [←Finset.mul_sum]
      rw [Finset.sum_comm (s:=C)]
      simp_rw [Finset.sum_comm (s:=C)]
    _ ≤ 2 * ∑ _x ∈ C, 2 * ε * ‖v‖^2 := by
      apply mul_le_mul_of_nonneg_left _ (by norm_num)
      exact Finset.sum_le_sum fun x hx => compressed_match S ε cap v x (miss x (Finset.mem_inter.mp hx).2)
    _ ≤ _ := by
      have ct : (C.card : ℝ) ≤ T := Nat.cast_le.mpr
        ((Finset.card_le_card Finset.inter_subset_left).trans size)
      rw [Finset.sum_const,nsmul_eq_mul,mul_pow,mul_pow,Real.sq_sqrt (by positivity : 0 ≤ (T:ℝ)*ε)]
      nlinarith only [mul_le_mul_of_nonneg_right ct (show 0 ≤ ε*‖v‖^2 by positivity)]

end
end Frodo.Security.GHS5
