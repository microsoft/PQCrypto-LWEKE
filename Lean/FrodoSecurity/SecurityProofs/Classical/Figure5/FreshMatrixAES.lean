import SecurityProofs.Shared.AESMatrix
import SecurityProofs.Classical.Figure5.FreshMatrix
import SecurityProofs.Figure5.FreshMatrixUniform
import SecurityProofs.Classical.Figure5.FreshAverage

/-! Ideal-AES public-matrix generation for a seed-aware IND tester.
The challenger obtains its public matrix by running the IETF counter layout
at one independent ideal permutation; the tester observes the published seed
and matrix, with no additional ideal-cipher oracle. -/
namespace Frodo.Security.Figure5FreshMatrixAES
open Frodo Ietf Algebraic Figure5Profile Figure5FreshMatrix
open Frodo.KEM (Profile)
open SeededEncryption (bytesEquiv)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 1000
variable {M St : Type}

def idealPermutation := PMF.uniformOfFintype (Equiv.Perm AESMatrix.Block)

/-- One ideal permutation at the published seed suffices for this game. -/
def game (p : Profile) (D : PMF (Bytes 16)) (χ : PMF (Residue p.d))
    (A : Bytes 16 → PKE.Adversary p.d p.n M St) (encode : M → Mat p.d 8 8) : PMF Bool :=
  D.bind fun s => idealPermutation.bind fun σ =>
    matrixGame χ (A s) encode (AESMatrix.expanded p ((bytesEquiv 16).symm s) σ)

def birthday (p : Profile) : ℝ := ((AESMatrix.calls p).choose 2 : ℝ) / (2:ℝ)^128

private theorem win_bind {X : Type} [Fintype X] (D : PMF X) (f : X → PMF Bool) :
    Hybrid.win (D.bind f) = ∑ x, (D x).toReal * Hybrid.win (f x) := by
  simp only [Hybrid.win,PMF.bind_apply,tsum_fintype]
  rw [ENNReal.toReal_sum (fun x _ => ENNReal.mul_ne_top (D.apply_ne_top _) ((f x).apply_ne_top _))]
  simp only [ENNReal.toReal_mul]

private theorem win_uniform {X : Type} [Fintype X] [Nonempty X] (f : X → PMF Bool) :
    Hybrid.win ((PMF.uniformOfFintype X).bind f) = DeferredSampling.mean (fun x => Hybrid.win (f x)) := by
  simp only [win_bind,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,DeferredSampling.mean]
  rw [← Finset.mul_sum,div_eq_inv_mul]

theorem fixed_seed (p : Profile) (method : p.generator = .aes) (s : AESMatrix.Block)
    (test : Mat p.d p.n p.n → PMF Bool) :
    |Hybrid.win (idealPermutation.bind
        (fun σ => test (AESMatrix.expanded p s σ))) -
      Hybrid.win ((PKE.drawA p.d p.n).bind test)| ≤ birthday p := by
  have lo (m) : 0 ≤ Hybrid.win (test m) := ENNReal.toReal_nonneg
  have hi (m) : Hybrid.win (test m) ≤ 1 := by
    simpa only [Hybrid.win,ENNReal.toReal_one] using
      ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) ((test m).coe_le_one true)
  have h := AESMatrix.matrix_only p method (fun _ m => Hybrid.win (test m)) (fun _ => lo) (fun _ => hi)
  simp only [AESMatrix.gen_blocks p method,DeferredSampling.mean_const] at h
  rw [idealPermutation,win_uniform,win_bind]
  simpa only [AESMatrix.gen_blocks p method,birthday] using! h

/-- A different public seed distribution, including the pushforward of the
master-seed sampler, incurs the same switching bound. The permutation is
independent conditional on that seed and only its counter outputs are used. -/
theorem win_gap (p : Profile) (method : p.generator = .aes) (D : PMF (Bytes 16)) (χ : PMF (Residue p.d))
    (A : Bytes 16 → PKE.Adversary p.d p.n M St) (encode : M → Mat p.d 8 8) :
    |Hybrid.win (game p D χ A encode) - Hybrid.win (PKE.indCpaGame χ (retainSeed D A) encode)| ≤ birthday p := by
  rw [← independent_eq χ D A encode]
  unfold game Hybrid.win
  have h (s : Bytes 16) := fixed_seed p method ((bytesEquiv 16).symm s) (fun m => matrixGame χ (A s) encode m)
  unfold Hybrid.win at h
  apply Figure5FreshAverage.bind_gap D _ _ true (birthday p)
  intro s
  exact h s

/-- The normalized IND advantage of this ideal-AES matrix observer is bounded
by the two ordinary uniform-matrix decision advantages and twice the
single-matrix switching error. -/
theorem normalized (p : Profile) (method : p.generator = .aes) (D : PMF (Bytes 16))
    (χ : PMF (Residue p.d)) (A : Bytes 16 → PKE.Adversary p.d p.n M St) (encode : M → Mat p.d 8 8) :
    2*|Hybrid.win (game p D χ A encode)-1/2| ≤
      16*PKE.colAdv χ (PKE.columnDistinguisher χ (retainSeed D A) encode) +
      16*PKE.rowAdv χ (PKE.rowDistinguisher χ (retainSeed D A) encode) + 2*birthday p :=
  (Figure5FreshAverage.ind_le_of_win_gap (win_gap p method D χ A encode)).trans
    (add_le_add_left (PKE.normalized_classical_bound χ (retainSeed D A) encode) _)

/-- Instantiate with the original list tester and the actual law of the
derived public seed, preserving its state across message selection and guess. -/
theorem list_bound (p : Profile) (method : p.generator = .aes) (base : Primitives) (μ : PMF ℤ)
    (g : ℕ) (B : Figure5CoeffRecovery.ListProg p) :
    let D := publicSeeds p base
    let χ := residueLaw p.d μ
    let A := atSeed p (Figure5FreshPKE.tester p μ g B)
    let encode := (AlgebraicIetf.ops p base).encode
    2*|Hybrid.win (game p D χ A encode)-1/2| ≤
      16*PKE.colAdv χ (PKE.columnDistinguisher χ (retainSeed D A) encode) +
      16*PKE.rowAdv χ (PKE.rowDistinguisher χ (retainSeed D A) encode) + 2*birthday p :=
  normalized p method _ _ _ _

end
end Frodo.Security.Figure5FreshMatrixAES
