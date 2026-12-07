import SecurityProofs.Quantum.ExtractFrodo

/-! Local soundness of compressed-database extraction. The verifier checks
the actual oracle value in its decompressed basis. Its acceptance followed
by a failed search over *all* compressed entries has small joint Born mass.
Both the addressed input and a classical target can be correlated with
arbitrary workspace and the database. -/
namespace Frodo.Security.QuantumExtract
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
open private project_sub project_smul project_inner from SecurityProofs.Quantum.ExtractCell

/-- Select exactly the global extraction outcome `none` on a fixed
configuration of every cell except the cell being verified. -/
def missCell (S : X → Finset Y) (b : Block X Y) (v : Cell Y) : Cell Y :=
  (WithLp.equiv 2 _).symm fun o => if extraction S (table b o) = none then v o else 0

private theorem occupied (S : X → Finset Y) (b : Block X Y) (y : Y) (mem : y ∈ S b.1) :
    extraction S (table b (some y)) ≠ none := by
  have has : (Finset.univ.filter (fun x => inFiber (S x) (table b (some y) x))).Nonempty :=
    ⟨b.1,by simp [table,inFiber,mem]⟩
  simp [extraction,first,has]

private theorem miss_project (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    missCell S b (project (S b.1) v) = 0 := by
  ext o
  cases o with
  | none => simp [missCell,project]
  | some y => by_cases hy : y ∈ S b.1 <;> simp_all [missCell,project,occupied]

private theorem project_miss (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    project (S b.1) (missCell S b v) = 0 := by
  ext o
  cases o with
  | none => simp [project]
  | some y => by_cases hy : y ∈ S b.1 <;> simp_all [missCell,project,occupied]

private theorem miss_sub (S : X → Finset Y) (b : Block X Y) (v u : Cell Y) :
    missCell S b (v-u) = missCell S b v - missCell S b u := by
  ext o
  by_cases h : extraction S (table b o) = none <;> simp [missCell,h]

private theorem miss_smul (S : X → Finset Y) (b : Block X Y) (a : ℂ) (v : Cell Y) :
    missCell S b (a • v) = a • missCell S b v := by
  ext o
  by_cases h : extraction S (table b o) = none <;> simp [missCell,h]

private theorem miss_contract (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    ‖missCell S b v‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  apply Finset.sum_le_sum
  intro o _
  by_cases h : extraction S (table b o) = none <;> simp [missCell,h,sq_nonneg]

/-- A binary verification measurement on the actual value H(x). The
surviving branch is returned to the compressed basis before extraction. -/
def verifyCell (S : Finset Y) (v : Cell Y) : Cell Y :=
  decompress Y (project S (decompress Y v))

private def flip : Equiv.Perm Bool := ⟨Bool.not,Bool.not,Bool.not_not,Bool.not_not⟩

/-- Fresh false flag, with the existing amplitudes carried in that branch. -/
def freshFlag (v : Cell Y) : Joint Y Bool :=
  (WithLp.equiv 2 _).symm fun flag => if flag then 0 else v

/-- Explicit compressed oracle lookup of the binary acceptance predicate.
Postselecting the true answer gives the verification branch used below. -/
theorem verify_flag (S : Finset Y) (v : Cell Y) :
    compressed (fun o => if inFiber S o then flip else Equiv.refl Bool) (freshFlag v) true =
      verifyCell S v := by
  apply congrArg (decompress Y)
  ext o
  cases o with
  | none => simp [raw,inFiber,D,lift,freshFlag,project]
  | some y => by_cases h : y ∈ S <;> simp [raw,inFiber,D,lift,freshFlag,project,h,flip]

/-- Explicit coherent extraction of the binary missing-result predicate.
Postselecting the true flag projects on the global extractor's empty output. -/
theorem miss_flag (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    raw (fun o => if extraction S (table b o) = none then flip else Equiv.refl Bool) (freshFlag v) true =
      missCell S b v := by
  ext o
  by_cases h : extraction S (table b o) = none <;> simp [raw,missCell,freshFlag,h,flip]

theorem verify_then_miss_cell (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    ‖missCell S b (verifyCell (S b.1) v)‖^2 ≤
      2*((S b.1).card/(Fintype.card Y:ℝ))*‖v‖^2 := by
  let w := decompress Y v
  change ‖missCell S b (decompress Y (project (S b.1) w))‖^2 ≤ _
  rw [decompress_apply,miss_sub,miss_project,zero_sub,norm_neg,miss_smul,norm_smul,project_inner]
  have h := mul_le_mul (norm_inner_le_norm (𝕜:=ℂ) (project (S b.1) (axis Y)) w)
    (miss_contract S b (axis Y)) (norm_nonneg _) (mul_nonneg (norm_nonneg _) (norm_nonneg _))
  apply (pow_le_pow_left₀ (mul_nonneg (norm_nonneg _) (norm_nonneg _)) h 2).trans
  rw [mul_pow,mul_pow,project_axis_sq,axis_sq]
  simp only [w,LinearIsometryEquiv.norm_map]
  linarith

theorem miss_then_verify_cell (S : X → Finset Y) (b : Block X Y) (v : Cell Y) :
    ‖verifyCell (S b.1) (missCell S b v)‖^2 ≤
      2*((S b.1).card/(Fintype.card Y:ℝ))*‖v‖^2 := by
  rw [verifyCell,LinearIsometryEquiv.norm_map,decompress_apply,project_sub,project_miss,
    zero_sub,norm_neg,project_smul,norm_smul]
  have h := (norm_inner_le_norm (𝕜:=ℂ) (axis Y) (missCell S b v)).trans
    (mul_le_mul_of_nonneg_left (miss_contract S b v) (norm_nonneg _))
  have h' := mul_le_mul_of_nonneg_right h (norm_nonneg (project (S b.1) (axis Y)))
  apply (pow_le_pow_left₀ (mul_nonneg (norm_nonneg _) (norm_nonneg _)) h' 2).trans
  rw [mul_pow,mul_pow,project_axis_sq,axis_sq]
  apply le_of_eq
  ring

/-- A state split by addressed coordinate, untouched cells, and visible
registers. `World` is the instance with the answer/result/work registers. -/
abbrev VerificationWorld (X Y Z : Type) [Fintype Y] := PiLp 2 (fun _ : Block X Y => Joint Y Z)

inductive CheckOrder where
  | verifyFirst
  | extractFirst

def failedCheck (order : CheckOrder) (S : Z → X → Finset Y) (v : VerificationWorld X Y Z) :
    VerificationWorld X Y Z :=
  (WithLp.equiv 2 _).symm fun b => (WithLp.equiv 2 _).symm fun z =>
    match order with
    | .verifyFirst => missCell (S z) b (verifyCell (S z b.1) (v b z))
    | .extractFirst => verifyCell (S z b.1) (missCell (S z) b (v b z))

/-- Joint probability of verification success and failure to extract any
match, for either order of the two binary measurements. The input may be
subnormalized. Each visible-register value selects its own matching fiber. -/
theorem verification_failure (order : CheckOrder) (S : Z → X → Finset Y) (ε : ℝ)
    (cap : ∀ z x, (S z x).card/(Fintype.card Y:ℝ) ≤ ε) (v : VerificationWorld X Y Z) :
    ‖failedCheck order S v‖^2 ≤ 2*ε*‖v‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),Finset.mul_sum]
  apply Finset.sum_le_sum; intro b _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),Finset.mul_sum]
  apply Finset.sum_le_sum; intro z _
  have upper := mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (cap z b.1) (by norm_num : (0:ℝ) ≤ 2)) (sq_nonneg ‖v b z‖)
  cases order
  · exact (verify_then_miss_cell (S z) b (v b z)).trans upper
  · exact (miss_then_verify_cell (S z) b (v b z)).trans upper

open Figure5Profile Figure5CipherAtom
open Frodo.KEM (Profile)

/-- Figure 5 accepts exactly when the actual G₂ seed re-encrypts to the
target body. A classical outcome may select its own body, digest and salt. -/
theorem frodo_verification_failure (order : CheckOrder) (p : Profile) (pr : Ietf.Primitives)
    (pk : Pub p) (d : Z → Field p) (s : Z → Salt p) (c : Z → Body p)
    (m₀ : Field p) (input : X → List Bool) (v : VerificationWorld X (Seed p × Field p) Z) :
    let S := fun z => decapFiber (K:=Field p) (pke p pr) pk (c z) (parseSlice p (d z) (s z) ∘ input)
    ‖failedCheck order S v‖^2 ≤ 2*cap (pke p pr) pk m₀*‖v‖^2 := by
  intro S
  apply verification_failure
  intro z x
  rw [show (S z x).card = (decapFiber (K:=Field p) (pke p pr) pk (c z) (parseSlice p (d z) (s z) ∘ input) x).card by rfl,decap_mass]
  cases h : (parseSlice p (d z) (s z) ∘ input) x with
  | none => exact Real.sqrt_nonneg _
  | some m => exact profile_atom p pr pk m m₀ (c z)

end
end Frodo.Security.QuantumExtract
