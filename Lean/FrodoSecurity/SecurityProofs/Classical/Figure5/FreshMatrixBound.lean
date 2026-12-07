import SecurityProofs.Classical.Figure5.FreshMatrix
import SecurityProofs.Figure5.FreshMatrixUniform

/-! The fresh Figure 5 list tester reduces to the ordinary uniform-matrix
normal-form LWE games with an explicit public-matrix replacement term. -/
namespace Frodo.Security.Figure5FreshMatrix
open Frodo Ietf Algebraic Figure5Profile
open Frodo.KEM (Profile)
open Figure5CoeffRecovery (ListProg)
noncomputable section

theorem seeded_eq_matrix {Seed Msg St : Type} (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (enc : Msg → Mat d 8 8) :
    seededGame χ D gen A enc = D.bind fun s => matrixGame χ (A s) enc (gen s) := by
  simp only [seededGame,Hybrid.game,keyDesign,PMF.bind_map,Function.comp_def,matrixGame]

def uniformLweBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let D := publicSeeds p base
  let op := AlgebraicIetf.ops p base
  let A := atSeed p (Figure5FreshPKE.tester p μ g B)
  let U := retainSeed D A
  2 * replacement χ D op.gen A op.encode +
    16 * PKE.colAdv χ (PKE.columnDistinguisher χ U op.encode) +
    16 * PKE.rowAdv χ (PKE.rowDistinguisher χ U op.encode)

theorem fresh_to_uniform_lwe (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) :
    Figure5FreshPKE.advantage p base μ g B ≤ uniformLweBound p base μ g B := by
  rw [Figure5FreshPKE.ind_normalized]
  dsimp only [uniformLweBound]
  apply le_trans _ (normalized_uniform_bound _ _ _ _ _)
  apply le_of_eq
  apply congrArg (fun law => 2 * |Hybrid.win law-1/2|)
  exact (seeded_eq_fair p base μ _).symm.trans (seeded_eq_matrix _ _ _ _ _)

end
end Frodo.Security.Figure5FreshMatrix
