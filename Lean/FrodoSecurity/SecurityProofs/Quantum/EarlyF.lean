import SecurityProofs.Quantum.DecapPublicSchedule
import SecurityProofs.Quantum.O2H

/-! Reprogramming a hidden final-hash input after a coherent prechallenge
computation. Intervening calls on the shared compressed oracle need only
preserve distances and normalization. The hidden tag may be the prekey or
the joint salt and prekey, and the programmed value may depend on that tag. -/
namespace Frodo.Security.QuantumEarlyF
open QuantumPuncture QROM QuantumDecapInstrument.Sequence Figure5MixtureSecurity
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
variable {D H I K : Type} [Fintype I] [Fintype K] [Nonempty K]

structure Gate (I : Type) [Fintype I] where
  act : State I → State I
  norm : ∀ v, ‖act v‖=‖v‖
  dist : ∀ u v, dist (act u) (act v)=dist u v

inductive Tape (D H I : Type) [Fintype I] where
  | start (v : State I) (unit : ‖v‖=1)
  | gate (prior : Tape D H I) (U : Gate I)
  | ask (prior : Tape D H I) (P : Port D H I)

def state (f : D → H) : Tape D H I → State I
  | .start v _ => v
  | .gate t U => U.act (state f t)
  | .ask t P => fixedQuery P f (state f t)

def count : Tape D H I → ℕ
  | .start _ _ => 0
  | .gate t _ => count t
  | .ask t _ => count t+1

theorem unit (f : D → H) (t : Tape D H I) : ‖state f t‖=1 := by
  induction t with
  | start _ h => exact h
  | gate t U ih => exact (U.norm _).trans ih
  | ask t P ih => exact ((fixedQuery P f).norm_map _).trans ih

def site (tag : D → K) (P : Port D H I) (k : K) : Finset I :=
  Finset.univ.filter fun i => tag (P.address i)=k

private theorem query_off (f g : D → H) (P : Port D H I) (tag : D → K) (k : K)
    (same : ∀ d, tag d ≠ k → g d=f d) (v : State I) :
    fixedQuery P g (keep (site tag P k) v) = fixedQuery P f (keep (site tag P k) v) := by
  ext i
  have inv (y : H) : P.address ((P.write y).symm i)=P.address i := by
    simpa only [Equiv.apply_symm_apply] using (P.fixed y ((P.write y).symm i)).symm
  change keep _ v ((P.write (g (P.address i))).symm i) = keep _ v ((P.write (f (P.address i))).symm i)
  by_cases e : tag (P.address i)=k
  · simp [keep,site,inv,e]
  · rw [same _ e]

private theorem one (f g : D → H) (P : Port D H I) (tag : D → K) (k : K)
    (same : ∀ d, tag d ≠ k → g d=f d) (v : State I) :
    dist (fixedQuery P g v) (fixedQuery P f v) ≤ 2*Real.sqrt (acceptMass (site tag P k) v) := by
  let w := keep (site tag P k) v
  have bridge := query_off f g P tag k same v
  have tri := dist_triangle (fixedQuery P g v) (fixedQuery P g w) (fixedQuery P f v)
  have l : dist (fixedQuery P g v) (fixedQuery P g w)=dist v w := (fixedQuery P g).dist_map ..
  have r : dist (fixedQuery P g w) (fixedQuery P f v)=dist v w := by rw [show fixedQuery P g w = fixedQuery P f w from bridge,LinearIsometryEquiv.dist_map,dist_comm]
  have d : dist v w = Real.sqrt (acceptMass (site tag P k) v) := by
    rw [dist_eq_norm,←Real.sqrt_sq (norm_nonneg (v-w)),removed_sq]
  rw [l,r,d] at tri
  linarith

private theorem blind (tag : D → K) (P : Port D H I) (v : State I) (h : ‖v‖=1) :
    mean (PMF.uniformOfFintype K) (fun k => Real.sqrt (acceptMass (site tag P k) v)) ≤
      Real.sqrt ((Fintype.card K:ℝ)⁻¹) := by
  apply (mean_sqrt _ _ (fun _ => acceptMass_nonneg ..)).trans
  apply Real.sqrt_le_sqrt
  have total : ∑ k, acceptMass (site tag P k) v = ‖v‖^2 := by
    simp only [acceptMass,site,Finset.sum_filter,PiLp.norm_sq_eq_of_L2]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro i _; simp
  simp only [mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum,total,h,one_pow,mul_one,le_refl]

/-- The family of alternative tables can change any entries with the hidden
tag. The estimate charges only actual F calls in the specified prefix. -/
theorem reprogram (tag : D → K) (f : D → H) (g : K → D → H)
    (same : ∀ k d, tag d ≠ k → g k d=f d) (t : Tape D H I) :
    mean (PMF.uniformOfFintype K) (fun k => dist (state (g k) t) (state f t)) ≤
      2*(count t:ℝ)*Real.sqrt ((Fintype.card K:ℝ)⁻¹) := by
  let μ := PMF.uniformOfFintype K
  induction t with
  | start v h => simp [state,count,const_mean]
  | gate t U ih => simpa only [state,U.dist,count] using ih
  | ask t P ih =>
    have step (k : K) : dist (state (g k) (.ask t P)) (state f (.ask t P)) ≤
        dist (state (g k) t) (state f t)+2*Real.sqrt (acceptMass (site tag P k) (state f t)) := by
      change dist (fixedQuery P (g k) (state (g k) t)) (fixedQuery P f (state f t)) ≤ _
      apply (dist_triangle _ (fixedQuery P (g k) (state f t)) _).trans
      rw [LinearIsometryEquiv.dist_map]
      exact add_le_add_right (one f (g k) P tag k (same k) (state f t)) _
    have avg := mean_mono μ (fun k _ => step k)
    rw [mean_add,mean_scale] at avg
    have mass := blind tag P (state f t) (unit f t)
    simp only [count,Nat.cast_add,Nat.cast_one]
    dsimp only [μ] at avg
    linarith

end
end Frodo.Security.QuantumEarlyF
