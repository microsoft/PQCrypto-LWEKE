import SecurityProofs.Classical.Figure5.AESGateSampler
import SecurityProofs.Classical.Figure5.MatrixGate
import SecurityProofs.Classical.Figure5.FreshAESOracle
import SecurityProofs.Classical.Figure5.FreshGenIND
import SecurityProofs.Classical.Figure5.FreshGenAES

/-! Exact transfer of normalized IND advantage from ideal AES Gen to a
uniform public matrix via randomized acceptance of the supplied matrix.
Rejected matrices return an independent, fair guess of the challenge bit. -/
namespace Frodo.Security.Figure5AESGatedIND
open Frodo Ietf Algebraic Figure5FreshMatrix SHAKEMatrix
open Figure5FreshMatrixOracle (Table auxiliaryLaw withOracle)
open Figure5FreshAESOracle (tableLaw)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1000000
open private Figure5FreshMatrix.matrix_retain from SecurityProofs.Figure5.FreshMatrixUniform
open private Figure5FreshMatrixOracle.withOracle_game from SecurityProofs.Figure5.FreshMatrixOracle

variable {Msg St : Type}

private def programmed (p : Profile) (D : PMF Seed)
    (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) :=
  retainSeed (auxiliaryLaw p D (tableLaw p)) (withOracle p A)

/-- Resample the target matrix from its AES law and install it at the
published seed of an independent full AES table used by the participant. -/
private theorem resample (p : Profile) (χ : PMF (Residue p.d))
    (D : PMF Seed) (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8)
    (ν : PMF (Mat p.d p.n p.n)) (hν : ∀ s : Seed, (flat (Equiv.Perm AESMatrix.Block)).map
      (fun σ : Equiv.Perm AESMatrix.Block => AESMatrix.expanded p s σ) = ν) :
    (D.bind fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s)) =
      ν.bind fun a => matrixGame χ (programmed p D A) enc a := by
  have at_seed (s : Seed) : ((tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s)) =
      ν.bind (fun a => (tableLaw p).bind fun G => matrixGame χ (A s (Function.update G s a)) enc a) := by
    rw [Figure5FreshAESOracle.program p s (fun G a => matrixGame χ (A s G) enc a), ← hν s, PMF.bind_map]
    rfl
  simp_rw [at_seed]
  rw [PMF.bind_comm D ν]
  apply congrArg ν.bind
  funext a
  rw [programmed, ← Figure5FreshMatrix.matrix_retain]
  simp only [auxiliaryLaw,PMF.bind_bind,PMF.bind_map,Function.comp_def,Figure5FreshMatrixOracle.withOracle_game]

private def zeroSeed : Seed := fun _ => 0

/-- Complete the high parts of the decoded matrix and accept if the resulting
128-bit counter blocks are pairwise distinct. -/
def admission (p : Profile) (_method : p.generator = .aes) := Figure5AESGateSampler.pass p

def ordinary (p : Profile) (method : p.generator = .aes) (D : PMF Seed)
    (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (dummy : Msg) :=
  Figure5MatrixGate.gated (admission p method) dummy (programmed p D A)

/-- Centering the winning bit removes the rejected mass exactly. The common
admission probability is the probability of distinct ideal 128-bit outputs. -/
theorem exact_adv (p : Profile) (method : p.generator = .aes) (χ : PMF (Residue p.d))
    (D : PMF Seed) (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8)
    (dummy : Msg) :
    2*|Hybrid.win (D.bind fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s))-1/2| *
      Figure5AESCondition.rho p = 2*|Hybrid.win (PKE.indCpaGame χ (ordinary p method D A dummy) enc)-1/2| := by
  let ν := Figure5AESCondition.rowLaw p zeroSeed
  have hs (s : Seed) : (flat (Equiv.Perm AESMatrix.Block)).map
      (fun σ : Equiv.Perm AESMatrix.Block => AESMatrix.expanded p s σ) = ν :=
    Figure5AESCondition.rowLaw_eq p method s zeroSeed
  have h := Figure5GateLaw.gate_advantage (PKE.drawA p.d p.n) ν (Figure5AESCondition.rhoE p)
    (Figure5AESCondition.rhoE_le_one p) (Figure5AESCondition.density_ennreal p method zeroSeed)
    (fun a => matrixGame χ (programmed p D A) enc a)
  rw [Figure5AESCondition.rhoE_toReal] at h
  rw [resample p χ D A enc ν hs, h]
  apply congrArg (fun law => 2*|Hybrid.win law-1/2|)
  rw [← PKE.real_eq_indCpaGame]
  change _ = (PKE.drawA p.d p.n).bind fun a => matrixGame χ (Figure5MatrixGate.gated (admission p method)
    dummy (programmed p D A)) enc a
  simp only [Figure5MatrixGate.matrix_game, admission, Figure5AESGateSampler.eq_gate p method zeroSeed]
  rfl

theorem normalized (p : Profile) (method : p.generator = .aes) (χ : PMF (Residue p.d))
    (D : PMF Seed) (A : Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8)
    (dummy : Msg) :
    let U := ordinary p method D A dummy
    2*|Hybrid.win (D.bind fun s => (tableLaw p).bind fun G => matrixGame χ (A s G) enc (G s))-1/2| ≤
      (16*PKE.colAdv χ (PKE.columnDistinguisher χ U enc) +
       16*PKE.rowAdv χ (PKE.rowDistinguisher χ U enc))/Figure5AESCondition.rho p := by
  apply (le_div_iff₀ (Figure5AESCondition.rho_pos p)).mpr
  rw [exact_adv p method χ D A enc dummy]
  exact PKE.normalized_classical_bound _ _ _

def lweBound (p : Profile) (method : p.generator = .aes) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Table p → Figure5CoeffRecovery.ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let U := ordinary p method (Figure5FreshGenIND.seeds p base) (Figure5FreshGenIND.participant p μ g B)
    (Vector.replicate p.secBytes 0)
  let encode := (AlgebraicIetf.ops p base).encode
  (16*PKE.colAdv χ (PKE.columnDistinguisher χ U encode) + 16*PKE.rowAdv χ (PKE.rowDistinguisher χ U encode)) /
    Figure5AESCondition.rho p

/-- Ordinary column and row normal-form LWE estimates for the fresh IND
participant in the full decoded ideal-AES matrix experiment. -/
theorem aes_lwe (p : Profile) (method : p.generator = .aes) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Table p → Figure5CoeffRecovery.ListProg p) :
    Figure5FreshGenIND.mixed p (tableLaw p) (Figure5FreshGenAES.baseOf p method base) μ g B ≤
      lweBound p method base μ g B := by
  rw [Figure5FreshGenIND.mixed_game p _ base _ μ g B (Figure5FreshGenAES.gen p method base)
    (Figure5FreshGenAES.matrixSeed p method base) (Figure5FreshGenAES.encode p method base)]
  rw [PMF.bind_comm (tableLaw p) (Figure5FreshGenIND.seeds p base)]
  exact normalized p method _ _ _ _ (Vector.replicate p.secBytes 0)

end
end Frodo.Security.Figure5AESGatedIND
