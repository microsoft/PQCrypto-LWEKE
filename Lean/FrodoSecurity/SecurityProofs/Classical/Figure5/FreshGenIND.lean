import SecurityProofs.Classical.Figure5.FreshMatrixBound
import SecurityProofs.Classical.Figure5.FreshGenPrimitives

/-! Average the two IND branches over the same ideal public Gen table before
taking the distinguishing advantage. In the ordinary matrix experiment the
participant retains a programmed copy of that table across both stages. -/
namespace Frodo.Security.Figure5FreshGenIND
open Frodo Ietf Algebraic Figure5Profile
open Figure5CoeffRecovery (ListProg)
open Figure5FreshMatrix
open Figure5FreshMatrixOracle (Table auxiliary withOracle)
open Figure5FreshPKE (indGame indBranch freshBranch tester)
open SeededEncryption (bytesEquiv)
open SHAKEMatrix (flat)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1200000
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame

def mixed (p : Profile) (π : PMF (Table p)) (base : Table p → Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let law := fun b => π.bind fun G => freshBranch p (base G) μ g (B G) b
  |((law true) (some true)).toReal - ((law false) (some true)).toReal|

private theorem bit_mass (p : PMF Bool) : (p.map some (some true)).toReal = (p true).toReal := by
  simp [PMF.map_apply,PMF.pure_apply,tsum_fintype,Fintype.sum_bool]

/-- Normalize the IND game after sampling its common setup. This step allows
the signs of the conditional distinguishing gaps to vary across tables. -/
private theorem normalized (p : Profile) (π : PMF (Table p)) (base : Table p → Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p) :
    mixed p π base μ g B = 2*|Hybrid.win (π.bind fun G =>
      indGame p (base G) μ (tester p μ g (B G)))-1/2| := by
  let f := fun b => π.bind fun G => indBranch p (base G) μ (tester p μ g (B G)) b
  have accept (b : Bool) :
      ((π.bind fun G => freshBranch p (base G) μ g (B G) b) (some true)).toReal = ((f b) true).toReal := by
    simp only [Figure5FreshPKE.fresh_eq_ind, ← PMF.map_bind]
    exact bit_mass (f b)
  have eq : (π.bind fun G => indGame p (base G) μ (tester p μ g (B G))) =
      PKE.coin.bind fun b => (f b).map (fun v => v == b) := by
    unfold indGame
    rw [PMF.bind_comm π]
    simp only [f, PMF.map_bind, PKE.coin]
  unfold mixed
  dsimp only
  rw [accept, accept, eq, PKE.coin, Figure5FreshPKE.fair_score f, ← abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2), ← abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2)]
  have norm := (AdaptiveNoise.mass_sum (f false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at norm
  change _ = 2*(((f false false).toReal+(f true true).toReal)/2-1/2)
  linarith

def seeds (p : Profile) (base : Primitives) : PMF SHAKEMatrix.Seed :=
  (publicSeeds p base).map (bytesEquiv 16).symm

def participant (p : Profile) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (s : SHAKEMatrix.Seed) (G : Table p) :=
  atSeed p (tester p μ g (B G)) (bytesEquiv 16 s)

def ordinary (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :=
  retainSeed (auxiliary p (seeds p base)) (withOracle p (participant p μ g B))

private theorem conditional (p : Profile) (base replaced : Primitives) (G : Table p) (μ : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p)
    (gen : ∀ s, (AlgebraicIetf.ops p replaced).gen (bytesEquiv 16 s) = G s)
    (seed : ∀ z, (AlgebraicIetf.ops p replaced).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z)
    (enc : ∀ m, (AlgebraicIetf.ops p replaced).encode m = (AlgebraicIetf.ops p base).encode m) :
    indGame p replaced μ (tester p μ g (B G)) = (seeds p base).bind fun s =>
      matrixGame (residueLaw p.d μ) (participant p μ g B s G) (AlgebraicIetf.ops p base).encode (G s) := by
  change (PKE.coin.bind _) = _
  rw [← seeded_eq_fair]
  erw [seeded_eq_matrix]
  have hs : publicSeeds p replaced = publicSeeds p base := congrArg ((flat (Bytes 16)).map) (funext seed)
  rw [hs,seeds,PMF.bind_map,funext enc]
  apply congrArg (publicSeeds p base).bind
  funext s
  have h := gen ((bytesEquiv 16).symm s)
  simp only [Equiv.apply_symm_apply] at h
  simp only [participant, Function.comp_def, Equiv.apply_symm_apply, h]

/-- An arbitrary distribution on decoded Gen tables, with the same
table available to both stages of the list tester. -/
theorem mixed_game (p : Profile) (π : PMF (Table p)) (base : Primitives) (replace : Table p → Primitives)
    (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (gen : ∀ G s, (AlgebraicIetf.ops p (replace G)).gen (bytesEquiv 16 s) = G s)
    (seed : ∀ G z, (AlgebraicIetf.ops p (replace G)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z)
    (enc : ∀ G m, (AlgebraicIetf.ops p (replace G)).encode m = (AlgebraicIetf.ops p base).encode m) :
    mixed p π replace μ g B = 2*|Hybrid.win (π.bind fun G => (seeds p base).bind fun s =>
      matrixGame (residueLaw p.d μ) (participant p μ g B s G) (AlgebraicIetf.ops p base).encode (G s))-1/2| := by
  rw [normalized]
  simp_rw [fun G => conditional p base (replace G) G μ g B (gen G) (seed G) (enc G)]

/-- Full equality on the winning-bit PMF, including the public key's derived
matrix seed and the table used by an arbitrary list program. -/
theorem uniform_game (p : Profile) (base : Primitives) (replace : Table p → Primitives)
    (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (gen : ∀ G s, (AlgebraicIetf.ops p (replace G)).gen (bytesEquiv 16 s) = G s)
    (seed : ∀ G z, (AlgebraicIetf.ops p (replace G)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z)
    (enc : ∀ G m, (AlgebraicIetf.ops p (replace G)).encode m = (AlgebraicIetf.ops p base).encode m) :
    ((flat (Table p)).bind fun G => indGame p (replace G) μ (tester p μ g (B G))) =
      PKE.indCpaGame (residueLaw p.d μ) (ordinary p base μ g B) (AlgebraicIetf.ops p base).encode := by
  simp_rw [fun G => conditional p base (replace G) G μ g B (gen G) (seed G) (enc G)]
  rw [PMF.bind_comm (flat (Table p)) (seeds p base)]
  exact Figure5FreshMatrixOracle.uniform_indCPA_shared p _ _ _ _

/-- The column decision problem uses n samples and the row problem uses
n+8. The factor 16 for each uses Definition 7's normalized advantage. -/
def lweBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let A := ordinary p base μ g B
  let encode := (AlgebraicIetf.ops p base).encode
  16 * PKE.colAdv χ (PKE.columnDistinguisher χ A encode) +
    16 * PKE.rowAdv χ (PKE.rowDistinguisher χ A encode)

/-- The actual decoded SHAKE-Gen table permits exact programming of the
public matrix. The ordinary IND participant retains all other table entries. -/
theorem shake_ind (p : Profile) (h : p.generator = .shake) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) :
    mixed p (flat (Table p)) (Figure5FreshGenPrimitives.baseOf p h base) μ g B =
      2*|Hybrid.win (PKE.indCpaGame (residueLaw p.d μ) (ordinary p base μ g B) (AlgebraicIetf.ops p base).encode)-1/2| := by
  rw [normalized, uniform_game p base _ μ g B
    (Figure5FreshGenPrimitives.gen p h base) (Figure5FreshGenPrimitives.matrixSeed p h base)
    (Figure5FreshGenPrimitives.encode p h base)]

theorem shake_lwe (p : Profile) (h : p.generator = .shake) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) :
    mixed p (flat (Table p)) (Figure5FreshGenPrimitives.baseOf p h base) μ g B ≤ lweBound p base μ g B := by
  rw [shake_ind]
  exact PKE.normalized_classical_bound _ _ _


end
end Frodo.Security.Figure5FreshGenIND
