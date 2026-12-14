import SecurityProofs.GHSFrodo.Game
import SecurityProofs.PKE.LWEBridge

/-! Optional passage from normal-form to uniform-secret decision LWE.
Both distinguishers use a random prefix of n+k samples, aborting on
rank failure in exactly the same manner in the real and ideal worlds.
The common success probability multiplies their distinguishing gaps. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic NormalGame
open private NormalGame.win_accept from SecurityProofs.PKE.NormalFormGame
noncomputable section

private theorem scaled_gap {R : Type} [CommRing R] [Fintype R] {n m t : ℕ} (χ : PMF R)
    (choose : Selector R n t) (test : Mtx R m n × Col R m → PMF Bool) :
    LWEBridge.uniformSecretAdv χ choose test =
      |1 - abort choose| * |Hybrid.win (normalReal χ test) - Hybrid.win (normalIdeal test)| := by
  rw [LWEBridge.uniformSecretAdv, sourceReal_reduce, sourceIdeal_reduce,
      NormalGame.win_accept, NormalGame.win_accept, ← mul_sub, abs_mul]

private def transport {d : ℕ} (χ : PMF (Residue d)) : PMF (LWEBridge.Z d) :=
  χ.map (LWEBridge.residue d).symm

private theorem restore {d : ℕ} (χ : PMF (Residue d)) :
    LWEBridge.law (transport χ) = χ := by
  simp only [LWEBridge.law,transport,PMF.map_comp]
  convert PMF.map_id χ using 1
  exact congrArg (fun f : Residue d → Residue d => χ.map f)
    (funext fun x => (LWEBridge.residue d).apply_symm_apply x)

variable {d n c u : ℕ} [NeZero u] [NeZero c]

/-- For modulus 2^(d+1), the column and row tests take respectively
2n+k and 2n+8+k samples. The tests use the same law for the error. -/
def uniformSecretCost (k : ℕ) (χ : PMF (Residue (d+1)))
    (T : (Fin u → Block (d+1) n c) → PMF Bool) : ℝ :=
  let choose := NormalForm.PivotInverse.select d n (n+k)
  let Bc := LWEBridge.columnTest (d+1) n (colTest χ T)
  let Br := LWEBridge.rowTest (d+1) n (rowTest χ T)
  8*(u:ℝ)*LWEBridge.uniformSecretAdv (transport χ) choose Bc +
    8*((u*c:ℕ):ℝ)*LWEBridge.uniformSecretAdv (transport χ) choose Br

/-- Exact scaling for the two reductions in the multi-target bound. -/
theorem uniformSecretCost_eq (k : ℕ) (χ : PMF (Residue (d+1)))
    (T : (Fin u → Block (d+1) n c) → PMF Bool) :
    uniformSecretCost k χ T =
      |1 - abort (NormalForm.PivotInverse.select d n (n+k))| * decisionCost χ T := by
  simp only [uniformSecretCost,scaled_gap, ← LWEBridge.column_adv, ← LWEBridge.row_adv,
    restore,decisionCost]
  ring

/-- No additive failure term is necessary. At k=8 the factor is at
most 256/255, irrespective of the number of users or challenges. -/
theorem decisionCost_to_uniform (k : ℕ) (hk : 0 < k) (χ : PMF (Residue (d+1)))
    (T : (Fin u → Block (d+1) n c) → PMF Bool) :
    decisionCost χ T ≤ uniformSecretCost k χ T / (1 - 1/(2:ℝ)^k) := by
  have one : (1:ℝ) < 2^k := one_lt_pow₀ (by norm_num) hk.ne'
  have h : 0 < 1 - 1/(2:ℝ)^k := by
    apply sub_pos.mpr
    rw [div_lt_iff₀ (by positivity : 0 < (2:ℝ)^k),one_mul]
    exact one
  rw [le_div_iff₀ h, mul_comm, uniformSecretCost_eq]
  have nn : 0 ≤ decisionCost χ T := by
    unfold decisionCost PKE.colAdv PKE.rowAdv
    positivity
  exact mul_le_mul_of_nonneg_right
    ((sub_le_sub_left (NormalForm.PivotInverse.select_abort d n k) 1).trans
      (le_abs_self _)) nn

end
end Frodo.Security.GHSFrodo
