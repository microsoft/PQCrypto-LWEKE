import SecurityProofs.GHSFrodo.Schedule
import SecurityProofs.Quantum.Figure5.QuantumRecovery

/-! Condition on a complete key vector. The spread estimate is needed only on
the good vectors, while a bad vector costs at most half its mass in fair bias. -/
namespace Frodo.Security.GHSFrodo
open QuantumPuncture Rewind GHS5 Figure5MixtureSecurity
open private Figure5QuantumCPA.mean_pure Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option synthInstance.maxSize 4500
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false

variable {PK SK M R C S K Z X : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
  [NeZero u] [NeZero c] [Nonempty PK] [Nonempty C] [Nonempty Z] [Fintype X]

private theorem avg_abs {Y : Type} [Fintype Y] (p : PMF Y) (f : Y → ℝ) :
    |mean p f| ≤ mean p (fun y => |f y|) := by
  unfold mean
  refine (Finset.abs_sum_le_sum_abs ..).trans_eq ?_
  simp only [abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]

private theorem mean_half {Y : Type} [Fintype Y] (p : PMF Y) (f : Y → ℝ) :
    mean p (fun y => f y / 2) = mean p f / 2 := by
  simp only [mean,← mul_div_assoc,← Finset.sum_div]

private theorem mean_one {Y : Type} [Fintype Y] (p : PMF Y) (f : Y → ℝ)
    (h : ∀ y, f y ≤ 1) : mean p f ≤ 1 :=
  (mean_mono p (fun y _ => h y)).trans_eq (const_mean p 1)

private theorem cca_half (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) : cca P keys z A false ≤ 1 / 2 := by
  unfold cca expectation
  apply div_le_div_of_nonneg_right _ (by norm_num : (0:ℝ) ≤ 2)
  apply (avg_abs keys _).trans
  apply mean_one
  intro ks
  apply (avg_abs _ _).trans
  apply mean_one
  intro w
  apply (avg_abs _ _).trans
  apply mean_one
  intro salt
  have pos := A.trial_range P (pub ks) (sec ks) z salt w true false
  have neg := A.trial_range P (pub ks) (sec ks) z salt w false false
  dsimp only [Adversary.margin]
  exact abs_le.mpr (by constructor <;> linarith)

private theorem cca_convex (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) :
    cca P keys z A false ≤ mean keys (fun ks => cca P (PMF.pure ks) z A false) := by
  simp only [cca, expectation, Figure5QuantumCPA.mean_pure, mean_half]
  exact div_le_div_of_nonneg_right (avg_abs _ _) (by norm_num)

private theorem hit_mean {Y : Type} (keys : PMF (Keys u PK SK)) (enc : Public.Encrypt PK M R C)
    (B : Public.Adversary (Slot u c) PK M C Y) :
    mean keys (fun ks => Hybrid.win (Public.branch (Public.slotKeys c ((PMF.pure ks).map pub)) enc B true)) =
      Hybrid.win (Public.branch (Public.slotKeys c (keys.map pub)) enc B true) := by
  simp only [Hybrid.win, Public.branch, Public.slotKeys, PMF.bind_map, Function.comp_def, PMF.pure_bind]
  rw [Figure5QuantumCPA.atom_bind]

private theorem collision_mean (keys : PMF (Keys u PK SK)) :
    mean keys (fun ks => collision (PMF.pure ks)) = collision keys := by
  simp only [collision, Figure5QuantumCPA.mean_pure]

private theorem screened_average {Y : Type} [Fintype Y] (μ : PMF Y)
    (f hit loss coll bad : Y → ℝ) (a b j : ℝ)
    (step : ∀ y, μ y ≠ 0 → f y ≤ a+b*hit y+loss y+j+coll y/2+bad y/2) :
    mean μ f ≤ a+b*mean μ hit+mean μ loss+j+mean μ coll/2+mean μ bad/2 := by
  refine (mean_mono μ step).trans_eq ?_
  simp only [mean_add, mean_scale, const_mean, mean_half]

/-- A common schedule, with the monitor in either mode. Spread is required only
on good key vectors. The correctness price uses the actual vector in each run. -/
theorem screened_common_event (P : X → STU.Base PK SK C M R)
    (A : X → Adversary u c PK M R C S K Z)
    (g h D : ℕ) (cap : ∀ t, (A t).Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    let ps := familySchedule A g h D
    ∀ t,
      (∀ pk, ((Compile.online (P t).enc (A t).screen.toCPA ps).circuit pk).queries = 2*(g+h+D)) ∧
      ∀ (keys : PMF (Keys u PK SK)) (z : R) (ε : ℝ) (_ : 0 ≤ ε) (_ : ε ≤ 1)
      (good : Keys u PK SK → Prop)
      (_ : ∀ ks, keys ks ≠ 0 → good ks → ∀ i, Spread (P t) (pub ks i) ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2) (amp : Bool),
      let E := Compile.online (P t).enc (A t).screen.toCPA ps
      cca (P t) keys z (A t) false ≤
        Online.Adversary.overhead (Slot u c) M S R (g+h+D) +
        coefficient (2*(g+h+D)) amp * Hybrid.win (Public.branch (Public.slotKeys c (keys.map pub))
          (P t).enc (E.reduction E.serial (method L pos amp)) true) +
        mean keys (fun ks => failurePrice g D (worst (P t) ks) ε (tau u c S)) +
        jointPrice ε g D (tau u c S) + collision keys / 2 +
        mean keys (fun ks => if good ks then 0 else 1) / 2 := by
  intro ps
  have H := common_event P A g h D cap fit large
  refine fun t => ⟨(H t).1, ?_⟩
  intro keys z ε lo hi good hp L pos size amp E
  apply (cca_convex _ _ _ _).trans
  rw [← hit_mean, ← collision_mean]
  apply screened_average
  intro ks positive
  by_cases ok : good ks
  · rw [ite_eq_left ok, zero_div, add_zero]
    have spread : SpreadOn (P t) (PMF.pure ks) ε := by
      intro v hv
      have e : v = ks := by
        by_contra hne
        exact hv (by simp [PMF.pure_apply,hne])
      subst v
      exact hp ks positive ok
    have bound := (H t).2 (PMF.pure ks) z (worst (P t) ks) ε
      (by rw [Figure5QuantumCPA.mean_pure]) lo hi spread L pos size
    have ev := event_le (P t).enc ((PMF.pure ks).map pub) (A t).screen.toCPA ps (g+h+D) L pos amp
    exact bound.trans (add_le_add (add_le_add (add_le_add ev le_rfl) le_rfl) le_rfl)
  · rw [ite_eq_right ok]
    apply (cca_half _ _ _ _).trans
    apply le_add_of_nonneg_left
    have co : 0 ≤ coefficient (2*(g+h+D)) amp := by unfold coefficient; split <;> positivity
    have col : 0 ≤ collision (PMF.pure ks) := by
      rw [collision, Figure5QuantumCPA.mean_pure]
      split <;> norm_num
    have ov : 0 ≤ Online.Adversary.overhead (Slot u c) M S R (g+h+D) := by
      unfold Online.Adversary.overhead
      dsimp only
      positivity
    have jo : 0 ≤ jointPrice ε g D (tau u c S) := by
      rw [jointPrice_eq]
      unfold tau
      positivity
    exact add_nonneg (add_nonneg (add_nonneg (add_nonneg ov
      (mul_nonneg co ENNReal.toReal_nonneg)) (sq_nonneg _)) jo) (by positivity)

end
end Frodo.Security.GHSFrodo
