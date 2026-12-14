import SecurityProofs.Quantum.GHS5.Project

/-! The probability that a fresh verification disagrees with extraction is
small on each individual extraction branch, relative to that branch's mass.
This lets the failure finder stop on the first disagreement. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

/-- Check the addressed encryption coins in the ordinary table basis. -/
def test (S : X → Finset Y) (x : X) (v : Ket X Y Z) (b : Bool) : Ket X Y Z :=
  cut x (inFiber (S x)) v b

theorem test_total (S : X → Finset Y) (x : X) (v : Ket X Y Z) :
    ‖test S x v true‖^2 + ‖test S x v false‖^2 = ‖v‖^2 := by
  simpa only [test,Fintype.sum_bool] using cut_total x (inFiber (S x)) v

private theorem test_mass (S : X → Finset Y) (x : X) (v : Ket X Y Z) (b : Bool) :
    ‖test S x v b‖^2 = ∑ z, ∑ db, if inFiber (S x) (db x) = b then ‖v (z,db)‖^2 else 0 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ),Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro z _
  apply Finset.sum_congr rfl
  intro db _
  by_cases e : inFiber (S x) (db x) = b <;> simp [test,cut,e]

private theorem wrong_flags (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y:ℝ) ≤ ε) (x : X) (v : Ket X Y Z) :
    ‖test S x (extPart S v none) true‖^2 +
      (∑ y, ‖test S y (extPart S v (some y)) false‖^2) ≤ 2 * ε * ‖v‖^2 := by
  have h := Spectral.full_miss_add_stale (Finset.univ : Finset X).toList
    (Finset.nodup_toList _) (by simp) (fun _ : Z => S) (fun _ => x) ε (fun _ => cap) (compress v)
  rw [compress_weight] at h
  simp only [test_mass]
  conv_lhs => rhs; rw [Finset.sum_comm]
  simpa only [Bool.not_eq_true',extPart,decompressed,WithLp.equiv_symm_apply,PiLp.toLp_apply,
    recordBranch,chosen,Spectral.noneBranch] using! h

/-- Apply the joint estimate to the state after the projection. The
projector is idempotent, leaving only its own outcome. -/
theorem test_error (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y:ℝ) ≤ ε) (x : X) (v : Ket X Y Z)
    (t : Option X) (b : Bool) (ok : (b=true ∧ t=some x) ∨ (b=false ∧ t=none)) :
    let w := extPart S v t
    ‖test S x w (!b)‖^2 ≤ 2 * ε * ‖w‖^2 := by
  have idem : extPart S (extPart S v t) t = extPart S v t := by
    have mask : recordBranch (fun _ : Z => S) (compress (extPart S v t)) t =
        recordBranch (fun _ => S) (compress v) t := by
      rw [ext_mask]
      funext db z
      by_cases h : extraction S db = t <;> simp [recordBranch,h]
    ext ⟨z,db⟩
    change basisChange _ (recordBranch _ (compress (extPart S v t)) t) db z = _
    rw [mask]
    rfl
  have h := wrong_flags S ε cap x (extPart S v t)
  rcases ok with ⟨rfl,rfl⟩ | ⟨rfl,rfl⟩
  · have sub := Finset.single_le_sum
      (f := fun y => ‖test S y (extPart S (extPart S v (some x)) (some y)) false‖^2)
      (fun _ _ => sq_nonneg _) (Finset.mem_univ x)
    simp only [idem] at sub
    exact sub.trans ((le_add_of_nonneg_left (sq_nonneg _)).trans h)
  · rw [idem] at h
    exact (le_add_of_nonneg_right (Finset.sum_nonneg fun _ _ => sq_nonneg _)).trans h

theorem test_close (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y:ℝ) ≤ ε) (x : X) (v : Ket X Y Z)
    (t : Option X) (b : Bool) (ok : (b=true ∧ t=some x) ∨ (b=false ∧ t=none)) :
    let w := extPart S v t
    ‖test S x w b - w‖ ≤ Real.sqrt 2 * Real.sqrt ε * ‖w‖ := by
  intro w
  have eq : test S x w b - w = -test S x w (!b) := by
    ext ⟨z,db⟩
    cases b <;> cases e : inFiber (S x) (db x) <;> simp [test,cut,e]
  have pos : 0 ≤ ε := le_trans (by positivity) (cap x)
  rw [eq,norm_neg]
  apply (sq_le_sq₀ (norm_nonneg _) (by positivity)).mp
  rw [mul_pow,mul_pow,Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2),Real.sq_sqrt pos]
  exact test_error S ε cap x v t b ok

/-- A candidate returned by the extractor re-encrypts to its target
except for a fraction at most 2ε of the branch weight. -/
theorem test_success (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y:ℝ) ≤ ε) (x : X) (v : Ket X Y Z) :
    let w := extPart S v (some x)
    ‖w‖^2 ≤ ‖test S x w true‖^2 + 2 * ε * ‖w‖^2 := by
  intro w
  exact (test_total S x w).symm.trans_le
    (add_le_add_right (test_error S ε cap x v (some x) true (.inl ⟨rfl,rfl⟩)) _)

end
end Frodo.Security.GHS5
