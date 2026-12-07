import SecurityProofs.Quantum.AdaptiveLooseMonitor

/-! The square root of an adaptive first-hit probability is nonexpansive
on unnormalized inputs. It is the norm of the direct sum of all hit leaves. -/
namespace Frodo.Security.QuantumAdaptiveLoose
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity SHAKEMatrix 
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {p : Profile} {I O : Type} [Fintype I]
open private QuantumAdaptiveLoose.probe from SecurityProofs.Quantum.AdaptiveLooseMonitor

private theorem root_sum [Fintype O] (a : O→ℝ) (n : ∀o, 0≤a o) :
    ‖(WithLp.equiv 2 _).symm (fun o => Real.sqrt (a o))‖ = Real.sqrt (∑o,a o) := by
  apply (sq_eq_sq₀ (norm_nonneg _) (Real.sqrt_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,Real.sq_sqrt (Finset.sum_nonneg fun o _ => n o)]
  exact Finset.sum_congr rfl fun o _ => by simp [Real.norm_eq_abs,abs_of_nonneg (Real.sqrt_nonneg _),Real.sq_sqrt (n o)]

private theorem fork_root [Fintype O] (M : Instrument I O) (u v : State I) (a b : O→ℝ)
    (na : ∀o,0≤a o) (nb : ∀o,0≤b o)
    (each : ∀o,|Real.sqrt (a o)-Real.sqrt (b o)| ≤ ‖M.out u o-M.out v o‖) :
    |Real.sqrt (∑ o,a o)-Real.sqrt (∑ o,b o)| ≤ ‖u-v‖ := by
  let x : EuclideanSpace ℝ O := (WithLp.equiv 2 _).symm (fun o => Real.sqrt (a o))
  let y : EuclideanSpace ℝ O := (WithLp.equiv 2 _).symm (fun o => Real.sqrt (b o))
  rw [←root_sum a na,←root_sum b nb]
  apply (abs_norm_sub_norm_le x y).trans
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,←M.total (u-v)]
  apply Finset.sum_le_sum;intro o _
  change ‖Real.sqrt (a o)-Real.sqrt (b o)‖^2 ≤ _
  rw [Real.norm_eq_abs,M.sub]
  exact pow_le_pow_left₀ (abs_nonneg _) (each o) 2

theorem sqrt_hit_stable (t : Tree p I) (k : Secrets p) (v w : State I) :
    |Real.sqrt (hit t k v)-Real.sqrt (hit t k w)| ≤ ‖v-w‖ := by
  induction t generalizing v w with
  | done => simp [hit]
  | gate U t ih =>
    simpa only [hit,←U.sub,U.norm] using ih (U.act v) (U.act w)
  | split M t ih => exact fork_root M v w _ _ (fun o => (hit_bounds ..).1) (fun o => (hit_bounds ..).1) (fun o => ih o _ _)
  | ask a H t ih =>
    let S := Figure5ExtractMonitor.locus a k
    let M := QuantumAdaptiveLoose.probe S H
    let f := fun (v : State I) (b : Bool) => if b then ‖M.out v b‖^2 else hit t k (M.out v b)
    have pos (v b) : 0≤f v b := by cases b; exact (hit_bounds ..).1; exact sq_nonneg _
    have eval (v) : (∑b,f v b)=hit (.ask a H t) k v := by
      simp only [Fintype.sum_bool,f,M,QuantumAdaptiveLoose.probe,Bool.false_eq_true,if_false,if_true,hit,removed_sq]
      rfl
    rw [←eval,←eval]
    apply fork_root M v w _ _ (pos v) (pos w)
    intro o;cases o
    · exact ih (M.out v false) (M.out w false)
    · simp only [f,if_true,Real.sqrt_sq (norm_nonneg _)]
      exact abs_norm_sub_norm_le .. 

end
end Frodo.Security.QuantumAdaptiveLoose
