import SecurityProofs.PKE.Theorem3ListRecovery
import SecurityProofs.Classical.Figure5.FreshGenIND

/-! The list test used after programming the ideal SHAKE public matrix.
The simulator uses an auxiliary decoded generator table, the public key and
the ciphertext. Its independent target is used only for list membership. -/
namespace Frodo.Security.Theorem3ProgrammedList
open Frodo Ietf Algebraic AdaptiveNoise Figure5Profile
open Frodo.KEM (Profile)
open Figure5CoeffRecovery (ListProg)
open Figure5FreshMatrixOracle (Table auxiliary withOracle)
open Figure5FreshMatrix (residueLaw retainSeed atSeed)
open Figure5FreshGenIND (seeds participant ordinary)
open Theorem3Direct (guess real colTest rowTest)
open scoped Classical
noncomputable section

def lists (p : Profile) (base : Primitives) (μ : PMF ℤ) (B : Table p → ListProg p) :
    Theorem3ListRecovery.Lists p.d p.n (Field p) :=
  fun a pk c => (auxiliary p (seeds p base)).bind fun z =>
    let G := Function.update z.2 z.1 a
    (AdaptiveNoise.game (profileSeed p) (slots p.n) μ
      (B G ⟨SeededEncryption.bytesEquiv 16 z.1, pk⟩ c)).map (·.getD [])

/-- The real project's two-stage tester and the generic list machine give
the same output law for either message, conditional on both LWE blocks. -/
theorem branch_eq (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (b : Bool) :
    guess (ordinary p base μ g B) (AlgebraicIetf.ops p base).encode b =
      guess (Theorem3ListRecovery.tester (M:=Field p) (Vector.replicate p.secBytes 0) g (lists p base μ B))
        (AlgebraicIetf.ops p base).encode b := by
  funext X rs
  simp only [guess,ordinary,participant,retainSeed,withOracle,atSeed,Figure5FreshPKE.tester,
    Theorem3ListRecovery.tester,lists,PMF.bind_bind,PMF.bind_map,PMF.map_bind,PMF.map_comp,Function.comp_def]
  rw [PMF.bind_comm (auxiliary p (seeds p base))]
  apply congrArg (PMF.uniformOfFintype (Field p)).bind; funext m
  apply congrArg (auxiliary p (seeds p base)).bind; funext z
  congr 1
  funext xs
  by_cases hit : m ∈ (xs.getD []).take g <;> simp [hit]

theorem true_bound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :
    let χ := residueLaw p.d μ
    let F := guess (ordinary p base μ g B) (AlgebraicIetf.ops p base).encode true
    Hybrid.win (real χ F) ≤ (g:ℝ)/(2:ℝ)^(8*p.secBytes) +
      8*PKE.colAdv χ (colTest χ F) + 8*PKE.rowAdv χ (rowTest χ F) := by
  dsimp only
  rw [branch_eq,← show (Fintype.card (Field p):ℝ) = 2^(8*p.secBytes) by
    rw [Figure5Profile.keyspace,Nat.cast_pow,Nat.cast_ofNat]]
  exact Theorem3ListRecovery.recovery_bound _ _ _ _ _

def bound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let F := guess (ordinary p base μ g B) (AlgebraicIetf.ops p base).encode true
  (g:ℝ)/(2:ℝ)^(8*p.secBytes) + 8*PKE.colAdv χ (colTest χ F) + 8*PKE.rowAdv χ (rowTest χ F)

/-- Normalized IND of the concrete list tester after uniform-table SHAKE
programming, for each profile and every allowed list program. -/
theorem shake (p : Profile) (h : p.generator = .shake) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) :
    Figure5FreshGenIND.mixed p (SHAKEMatrix.flat (Table p)) (Figure5FreshGenPrimitives.baseOf p h base)
      μ g B ≤ bound p base μ g B := by
  rw [Figure5FreshGenIND.shake_ind]
  erw [Theorem3Direct.normalized_eq,branch_eq,branch_eq]
  unfold bound
  erw [branch_eq,← Theorem3Direct.normalized_eq,← show (Fintype.card (Field p):ℝ) = 2^(8*p.secBytes) by
    rw [Figure5Profile.keyspace,Nat.cast_pow,Nat.cast_ofNat]]
  exact Theorem3ListRecovery.normalized_list_bound _ _ _ _ _

end
end Frodo.Security.Theorem3ProgrammedList
