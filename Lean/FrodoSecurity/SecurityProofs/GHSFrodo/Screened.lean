import SecurityProofs.GHSFrodo.Screen
import SecurityProofs.GHSFrodo.Means
import SecurityProofs.GHSFrodo.Seeded
import SecurityProofs.GHSFrodo.SeedBad
import SecurityProofs.GHSFrodo.Collision

/-! Seeded CCA with explicit spread and key collisions. The average
of the conditional worst-case failure rate is the only correctness input. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind GHS5
open DeferredSampling (mean)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 10000
set_option maxHeartbeats 280000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
set_option pp.maxSteps 450

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W I M R S K Z : Type}
  [Fintype W] [Nonempty W] [Fintype I] [Nonempty I] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]
  [Fintype Z] [Nonempty Z] [LinearOrder (Design d n × M × S)]

theorem screened_cca_to_lwe (sample : W → Residue d)
    (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (A : Table W I R n → GHS5.Adversary u c (Design d n) M R (Body d n) S K Z)
    (g h D : ℕ) (cap : ∀ T, (A T).Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R)
    (p : ℝ) (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p)
    (δ : ℝ) (avg : mean (fun T : Table W I R n =>
      Figure5MixtureSecurity.mean (shortKeys sample T u)
        (worst (shortScheme sample encode decode T))) ≤ δ) :
    let P := fun T : Table W I R n => shortScheme sample encode decode T
    let keys := fun T : Table W I R n => shortKeys sample T u
    let ε : ℝ := 1 / Fintype.card R
    let ps := familySchedule A g h D
      let E := fun T => Compile.online (P T).enc (A T).screen.toCPA ps
      ∀ (z : R) (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2)
      (b : ℕ) (_ : onePass (fun T => (P T).enc) E b) (amp : Bool),
      mean (fun T => cca (P T) (keys T) z (A T) false) ≤
        seedPrice sample encode (fun T => (P T).enc) E (g+h+D) L pos amp b +
        failurePrice g D δ ε (tau u c S) + jointPrice ε g D (tau u c S) +
        ((u.choose 2 : ℝ) / Fintype.card (Mat d n n)) / 2 +
        (u * ((Fintype.card R).choose 2 : ℝ) * p^(8*(n+8))) / 2 := by
  intro P keys ε
  have all := screened_common_event P A g h D cap fit large
  intro ps E z L pos size b access amp
  let m := method L pos amp
  let enc := fun T => (P T).enc
  have det := seed_detect sample encode enc E m (2*(g+h+D))
    (fun T pk => ((all T).1 pk).le) (Reprogram.budget 0 b m) (onePass.mixed enc E b access m)
  have lo : 0 ≤ ε := by unfold ε; positivity
  have hi : ε ≤ 1 := by
    apply div_le_self (by norm_num)
    exact_mod_cast (Fintype.card_pos : 0 < Fintype.card R)
  have fail := integrated_failure keys (fun T => worst (P T)) g D ε (tau u c S) δ
    (fun T => worst_nonneg (P T)) avg
  have bad := badKeys_mean (I:=I) (R:=R) (n:=n) sample u p bound
  have event (T : Table W I R n) := (all T).2 (keys T) z ε lo hi
    (fun ks => ∀ i, goodKey sample T (pub ks i))
    (fun ks _ hgood i => goodKey_spread sample encode decode T (pub ks i) (hgood i))
    L pos size amp
  exact integrate_screen _ _ _ _ _ _ _ _ _ _ _ _ amp event det fail
    (fun T => shortKeys_collision sample T u) (by
      refine le_trans (le_of_eq ?_) bad
      apply congrArg (mean (X:=Table W I R n))
      funext T
      apply congrArg (Figure5MixtureSecurity.mean (keys T))
      funext ks
      by_cases h : ∀ i, goodKey sample T (pub ks i)
      · rw [ite_eq_left h,ite_eq_left h]
      · rw [ite_eq_right h,ite_eq_right h])

end
end Frodo.Security.GHSFrodo
