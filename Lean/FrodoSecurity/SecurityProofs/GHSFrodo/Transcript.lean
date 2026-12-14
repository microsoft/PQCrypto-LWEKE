import SecurityProofs.GHSFrodo.SeedSetup
import SecurityProofs.GHSFrodo.Amplification

/-! Public transcript criterion for coherent access. The adversary can
use arbitrary private classical coins and a reversible circuit whose
schedule depends on the public transcript. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE Reprogram
noncomputable section
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 400000

theorem mixed_win_bind {A X V : Type} [Fintype A] (p : PMF A)
    (f : (X → V) → A → PMF Bool) (Q2 : ℝ)
    (cost : ∀ a, Mixed (fun T => Hybrid.win (f T a)) Q2) :
    Mixed (fun T => Hybrid.win (p.bind (f T))) Q2 := by
  have mass : ∑ a, (p a).toReal = 1 := by
    rw [← tsum_fintype (L := SummationFilter.unconditional _), ← ENNReal.tsum_toReal_eq p.apply_ne_top, p.tsum_coe, ENNReal.toReal_one]
  refine Mixed.combine (fun a => (p a).toReal) (fun _ => Q2)
    (fun a T => Hybrid.win (f T a)) (fun _ => ENNReal.toReal_nonneg) mass ?_ cost ?_
  · rw [← Finset.sum_mul, mass, one_mul]
  · intro T
    rw [Hybrid.win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
    · simp only [Hybrid.win, ENNReal.toReal_mul]
    · exact fun a _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- It suffices to implement each fixed-transcript guess. In the GHS
monitor the first stage selects the candidate pair independently of the
expansion table. The private state includes the marked message vector. -/
theorem transcript_cost {d n u c : ℕ} {W K L M Z : Type} [Fintype M] [Fintype Z]
    (sample : W → Residue d) (encode : M → Mat d 8 8) (choose : Select d n u c M Z)
    (guess : Table W K L n → Read d n u c Z) (Q2 : ℝ)
    (cost : ∀ z ct, Mixed (fun T => Hybrid.win (guess T z ct)) Q2) (v : Tape W n u c) :
    Mixed (fun T => Hybrid.win (fixedTape sample encode choose (guess T) v)) Q2 := by
  unfold fixedTape
  refine mixed_win_bind (Hybrid.inds u (fun _ => drawA d n)) (fun T a =>
    (choose (fun j => (keyPair sample (a j.1) (v (.inl j.1)).1).1)).bind fun t =>
      guess T t.2.2 fun j => encrypt sample encode
        (keyPair sample (a j.1) (v (.inl j.1)).1).1 (t.2.1 j) (v (.inr j)).2) Q2 ?_
  intro a
  exact mixed_win_bind (choose (fun j => (keyPair sample (a j.1) (v (.inl j.1)).1).1))
    (fun T t => guess T t.2.2 fun j => encrypt sample encode
        (keyPair sample (a j.1) (v (.inl j.1)).1).1 (t.2.1 j) (v (.inr j)).2)
    Q2 (fun _ => cost _ _)

end
end Frodo.Security.GHSFrodo
