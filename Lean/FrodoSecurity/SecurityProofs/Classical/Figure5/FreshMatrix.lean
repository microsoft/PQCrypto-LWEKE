import SecurityProofs.Classical.Figure5.FreshMatrixHybrid
import SecurityProofs.Figure5.FreshPKEGame

/-! Identify the fresh Figure 5 tester with the actual seeded public-matrix
experiment in the two-decision-LWE reduction. The public key reveals the
derived matrix seed. The master input used to derive it stays private. -/
namespace Frodo.Security.Figure5FreshMatrix
open Frodo Ietf Algebraic AdaptiveNoise SampleBudget Figure5Profile
open Frodo.KEM (Profile)
open Figure5FreshPKE (Tester indBranch)
open scoped Classical ENNReal
noncomputable section
open private PKE.sample_cols PKE.sample_rows from SecurityProofs.PKE.Theorem3

def publicSeeds (p : Profile) (base : Primitives) : PMF (Bytes 16) :=
  (PMF.uniformOfFintype (Bytes 16)).map (AlgebraicIetf.ops p base).matrixSeed

def atSeed (p : Profile) (A : Tester p St) (s : Bytes 16) :
    PKE.Adversary p.d p.n (Field p) St where
  choose _ B := A.choose ⟨s,B⟩
  guess := A.guess

set_option maxRecDepth 8000 in
set_option maxHeartbeats 1200000 in
theorem seeded_eq_fair (p : Profile) (base : Primitives) (μ : PMF ℤ) (A : Tester p St) :
    seededGame (residueLaw p.d μ) (publicSeeds p base) (AlgebraicIetf.ops p base).gen
      (atSeed p A) (AlgebraicIetf.ops p base).encode =
      PKE.coin.bind fun b => (indBranch p base μ A b).map (fun v => v == b) := by
  simp only [seededGame,Hybrid.game,keyDesign,publicSeeds,PMF.bind_map,Function.comp_def,
    PKE.sample_cols,←key_coins, PKE.columnTest,PKE.sample_rows,←enc_coins,PKE.judge,atSeed,
    indBranch,Figure5FreshPKE.keygen,Figure5FreshPKE.encrypt,PMF.map_bind,PMF.bind_map,PMF.map_comp,PMF.bind_bind]
  let K := NoiseFull.blockLaw (slots p.n) μ .key
  let E := NoiseFull.blockLaw (slots p.n) μ .enc
  let Z := PMF.uniformOfFintype (Bytes 16)
  change ((Z.map (AlgebraicIetf.ops p base).matrixSeed).bind _) = PKE.coin.bind (fun b => Z.bind _)
  erw [PMF.bind_map]
  rw [PMF.bind_comm PKE.coin Z]
  apply congrArg Z.bind; funext z
  change (K.bind _) = PKE.coin.bind (fun b => K.bind _)
  rw [PMF.bind_comm PKE.coin K]
  apply congrArg K.bind; funext x
  let pk := (Figure5CoeffPKE.keyAt p base z x).1
  change (E.bind fun y => (A.choose pk).bind fun t => PKE.coin.bind _) =
    PKE.coin.bind (fun b => (A.choose pk).bind fun t => E.bind _)
  rw [PMF.bind_comm E (A.choose pk), PMF.bind_comm PKE.coin (A.choose pk)]
  apply congrArg (A.choose pk).bind; funext t
  rw [PMF.bind_comm E PKE.coin]
  rfl

/-- Sum of the two normalized decision bounds for the public-seed matrix design. -/
def seededLweBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : Figure5CoeffRecovery.ListProg p) : ℝ :=
    let χ := residueLaw p.d μ
    let D := publicSeeds p base
    let op := AlgebraicIetf.ops p base
    let A := atSeed p (Figure5FreshPKE.tester p μ g B)
    16*colAdv χ D op.gen (colTest χ A op.encode) + 16*rowAdv χ D op.gen (rowTest χ A op.encode)

/-- The actual fresh list tester has two concrete seeded normal-form LWE
distinguishers. The second sample has n+8 coordinates and uses the same
public matrix seed as the first game. -/
theorem fresh_to_seeded_lwe (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : Figure5CoeffRecovery.ListProg p) :
    Figure5FreshPKE.advantage p base μ g B ≤ seededLweBound p base μ g B := by
  rw [Figure5FreshPKE.ind_normalized]
  dsimp only [seededLweBound]
  apply le_trans _ (normalized_seeded_bound _ _ _ _ _)
  exact le_of_eq (congrArg (fun law => 2*|Hybrid.win law-1/2|) (seeded_eq_fair p base μ _).symm)

end
end Frodo.Security.Figure5FreshMatrix
