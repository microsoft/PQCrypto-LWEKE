import SecurityProofs.Classical.Figure5.FreshMatrixAES
import SecurityProofs.Figure5.FreshMatrixOracle

/-! An ideal keyed block cipher assigns an independent permutation to each
public seed. An IND participant receives access to the entire decoded Gen
table. Only the target matrix switches to uniform in the LWE reduction. -/
namespace Frodo.Security.Figure5FreshAESOracle
open Frodo Algebraic Figure5FreshMatrix SHAKEMatrix
open Figure5FreshMatrixOracle (Table withOracle auxiliaryLaw)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1000000

abbrev Cipher := Seed → Equiv.Perm AESMatrix.Block

def decoded (p : Profile) (f : Cipher) : Table p := fun s => AESMatrix.expanded p s (f s)

/-- The decoded tables induced by independently uniform permutations at
each of the 128-bit AES keys, using the profile's Gen operation. -/
def tableLaw (p : Profile) : PMF (Table p) := (flat Cipher).map (decoded p)

private theorem decoded_update (p : Profile) (f : Cipher) (s : Seed) (σ : Equiv.Perm AESMatrix.Block) :
    decoded p (Function.update f s σ) = Function.update (decoded p f) s (AESMatrix.expanded p s σ) := by
  funext t
  by_cases h : t=s
  · subst t; simp [decoded]
  · simp only [decoded,Function.update_of_ne h]

/-- Resampling just the target permutation reconstructs the joint law
of the public matrix and every decoded table value. -/
theorem program (p : Profile) (s : Seed) (K : Table p → Mat p.d p.n p.n → PMF X) :
    (tableLaw p).bind (fun G => K G (G s)) =
      (flat (Equiv.Perm AESMatrix.Block)).bind fun σ =>
      (tableLaw p).bind fun G => K (Function.update G s (AESMatrix.expanded p s σ)) (AESMatrix.expanded p s σ) := by
  simp only [tableLaw,PMF.bind_map,Function.comp_def]
  apply (Figure5FreshMatrixOracle.program s (fun f σ => K (decoded p f) (AESMatrix.expanded p s σ))).trans
  simp only [decoded_update]

/-- The test may inspect the entire decoded table, including at the target
and away from it. The comparison charges one matrix switching error. -/
theorem at_seed (p : Profile) (method : p.generator = .aes) (s : Seed)
    (K : Table p → Mat p.d p.n p.n → PMF Bool) :
    |Hybrid.win ((tableLaw p).bind (fun G => K G (G s))) -
      Hybrid.win ((PKE.drawA p.d p.n).bind fun a => (tableLaw p).bind fun G =>
        K (Function.update G s a) a)| ≤ Figure5FreshMatrixAES.birthday p := by
  rw [program]
  exact Figure5FreshMatrixAES.fixed_seed p method s
    (fun a => (tableLaw p).bind fun G => K (Function.update G s a) a)

/-- Win-probability switching bound for a two-stage IND tester. Its private
state retains both the independent auxiliary table and the challenge matrix.
Future queries at the target seed see that same matrix in either stage. -/
theorem indCPA_shared (p : Profile) (method : p.generator = .aes) (χ : PMF (Residue p.d)) (D : PMF Seed)
    (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    |Hybrid.win (D.bind fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s)) -
      Hybrid.win (PKE.indCpaGame χ (retainSeed (auxiliaryLaw p D (tableLaw p)) (withOracle p A)) enc)| ≤
      Figure5FreshMatrixAES.birthday p := by
  rw [← Figure5FreshMatrixOracle.programmed_indCPA]
  exact Figure5FreshAverage.bind_gap D
    (fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s))
    (fun s => (PKE.drawA p.d p.n).bind fun a => (tableLaw p).bind fun G =>
      matrixGame χ (A s (Function.update G s a)) enc a)
    true _ (fun s => at_seed p method s (fun G a => matrixGame χ (A s G) enc a))

/-- Two ordinary normal-form LWE distinguishers and the birthday error
for the target AES counter outputs, in normalized IND units. -/
theorem normalized (p : Profile) (method : p.generator = .aes) (χ : PMF (Residue p.d)) (D : PMF Seed)
    (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    let U := retainSeed (auxiliaryLaw p D (tableLaw p)) (withOracle p A)
    2 * |Hybrid.win (D.bind fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s)) - 1/2| ≤
      16 * PKE.colAdv χ (PKE.columnDistinguisher χ U enc) +
      16 * PKE.rowAdv χ (PKE.rowDistinguisher χ U enc) + 2 * Figure5FreshMatrixAES.birthday p :=
  (Figure5FreshAverage.ind_le_of_win_gap (indCPA_shared p method χ D A enc)).trans
    (add_le_add_left (PKE.normalized_classical_bound _ _ _) _)

end
end Frodo.Security.Figure5FreshAESOracle
