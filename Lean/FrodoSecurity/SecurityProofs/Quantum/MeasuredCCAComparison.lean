import SecurityProofs.Quantum.Figure5.MeasuredBudget
import SecurityProofs.Quantum.MeasuredNormalizedLoss

/-! Combine the erasure of private extraction records and replacement of the
decapsulation reply on the same expansion table. Only the probability of the
first wrong extracted plaintext is charged, and the exceptional table event
is charged once for the entire interaction, including the challenge read. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasuredComparison
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Figure5Expansion
open Figure5ExpansionAtom ExtractableFrodoFailure Measured Figure5MixtureSecurity FirstFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 900000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

theorem public_cost (b : QROM.Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (spread : b.gamma ≤ 8*p.seedSEBytes) :
    (b.qD:ℝ)*((g+b.qD:ℕ):ℝ)*Deferred.scale (seedMass p) + b.qD*(4*Real.sqrt (seedMass p))
      ≤ QROM.simulationLoss b := by
  have c : 4*Real.sqrt (seedMass p) ≤ Deferred.scale (seedMass p) := by
    apply mul_le_mul_of_nonneg_right _ (Real.sqrt_nonneg _)
    nlinarith [Real.sq_sqrt (by norm_num : (0:ℝ)≤2),Real.sqrt_nonneg 2]
  apply (add_le_add_right (mul_le_mul_of_nonneg_left c (Nat.cast_nonneg _)) _).trans
  calc
    _ = ((b.qD*(g+b.qD+1):ℕ):ℝ)*Deferred.scale (seedMass p) := by push_cast; ring
    _ ≤ ((b.qD*(b.totalQueries+4*b.qD):ℕ):ℝ)*Deferred.scale (seedMass p) := by
      apply mul_le_mul_of_nonneg_right _ (by unfold Deferred.scale; positivity)
      exact_mod_cast (show b.qD*(g+b.qD+1) ≤ b.qD*(b.totalQueries+4*b.qD) by
        by_cases z : b.qD=0
        · simp [z]
        · exact Nat.mul_le_mul_left _ (by omega))
    _ ≤ _ := by
      apply Deferred.cost_le_simulationLoss
      unfold seedMass
      rw [Real.rpow_neg (by norm_num : (0:ℝ) ≤ 2),Real.rpow_natCast,one_div]
      exact inv_anti₀ (by positivity) (pow_le_pow_right₀ (by norm_num) spread)

theorem honest_cost (b : QROM.Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (delta : (tableFailureMass p).toReal ≤ b.delta) :
    8*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal ≤ QROM.correctnessLoss b := by
  unfold QROM.correctnessLoss
  apply mul_le_mul _ delta ENNReal.toReal_nonneg (by positivity)
  have sum : (g:ℝ)+b.qD ≤ b.totalQueries+b.qD+1 := by exact_mod_cast (show g+b.qD ≤ b.totalQueries+b.qD+1 by omega)
  have sq := pow_le_pow_left₀ (show 0 ≤ (g:ℝ)+b.qD by positivity) sum 2
  linarith [sq_nonneg ((b.totalQueries:ℝ)+b.qD+1)]

private theorem unrecord_nonneg (pr : Ietf.Primitives) (w : Bool) (tree : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    0 ≤ MeasNoRecord.run pr w tree v := by
  induction tree generalizing v with
  | done => exact QROM.acceptMass_nonneg .. 
  | gate _ _ ih | read _ _ ih => exact ih _
  | observe _ _ ih | decap _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

theorem sharp_fixed_good (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (good : ¬Bad p base T) (tree : Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (caps : within tree g b.qD) (spread : b.gamma ≤ 8*p.seedSEBytes) (v : Ket X (G2Answer p) Z) (unit : ‖v‖=1)
    (visible : MeasNoRecord.visibleEnds tree) :
    let pr := primitives p base T
    |MeasNoRecord.run pr true tree v - Measured.run .sim pr tree v| ≤
      QROM.simulationLoss b / 2 + fail pr tree v := by
  intro pr
  have erase := MeasNoRecord.sharpErase pr (seedMass p) tree (g+b.qD) b.qD
    (Figure5MeasuredCCA.queries_of_within tree g b.qD caps) (within_budget tree g b.qD caps)
    visible (good_bounded p base T good tree) v
  have cmp := comparison pr (seedMass p) (by unfold seedMass; positivity) tree b.qD
    (within_budget tree g b.qD caps) (good_bounded p base T good tree) v
  simp only [unit,one_pow,mul_one] at erase cmp
  apply (abs_sub_le _ (Measured.run .real pr tree v) _).trans ((add_le_add erase cmp).trans ?_)
  rw [←add_assoc]
  apply add_le_add_left
  linarith only [MeasNoRecord.normalized_public_cost b p g ng spread]

theorem fixed_good (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (good : ¬Bad p base T) (tree : Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (caps : within tree g b.qD) (spread : b.gamma ≤ 8*p.seedSEBytes) (v : Ket X (G2Answer p) Z) (unit : ‖v‖=1)
    (visible : MeasNoRecord.visibleEnds tree) :
    let pr := primitives p base T
    |MeasNoRecord.run pr true tree v - Measured.run .sim pr tree v| ≤
      QROM.simulationLoss b + fail pr tree v := by
  apply (sharp_fixed_good b p base T good tree g ng caps spread v unit visible).trans
  have nn : 0 ≤ QROM.simulationLoss b := by unfold QROM.simulationLoss; positivity
  linarith only [nn]

open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA

theorem sharp_branch_of_failure (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (tree : Table p → Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) (loss : ℝ)
    (failBound : mean (tableLaw p) (fun T => fail (primitives p base T) (tree T) (uniformTable (ψ T))) ≤ loss) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b / 2 + loss + exceptionalBound p := by
  let pr := primitives p base
  let v := fun T => (uniformTable (ψ T) : Ket X (G2Answer p) Z)
  let R := fun T => MeasNoRecord.run (pr T) true (tree T) (v T)
  let S := fun T => Measured.run .sim (pr T) (tree T) (v T)
  let F := fun T => fail (pr T) (tree T) (v T)
  have un (T) : ‖v T‖=1 := (uniform_norm (ψ T)).trans (unit T)
  have each (T) : |R T-S T| ≤ (QROM.simulationLoss b / 2 + F T) + if Bad p base T then 1 else 0 := by
    by_cases bad : Bad p base T
    · rw [if_pos bad]
      have hR : 0 ≤ R T := unrecord_nonneg .. 
      have hR' := MeasNoRecord.conserve (pr T) (tree T) (v T)
      rw [un,one_pow] at hR'
      change R T + _ = 1 at hR'
      have pR := unrecord_nonneg (pr T) false (tree T) (v T)
      have hS := run_bounds .sim (pr T) (tree T) (v T)
      rw [un,one_pow] at hS
      change 0≤S T ∧ S T≤1 at hS
      have f : 0 ≤ F T := fail_nonneg ..
      have nn : 0 ≤ QROM.simulationLoss b := by unfold QROM.simulationLoss; positivity
      exact abs_le.mpr ⟨by linarith [hS.2],by linarith [hS.1]⟩
    · rw [if_neg bad,add_zero]
      exact sharp_fixed_good b p base T bad (tree T) g ng (caps T) spread (v T) (un T) (visible T)
  apply (QuantumPuncture.mean_abs_diff (tableLaw p) R S).trans
  apply (mean_mono (tableLaw p) fun T _ => each T).trans
  rw [mean_add,mean_add,const_mean,Figure5Expansion.indicator_mean]
  exact add_le_add (add_le_add_right failBound _) (bad_bound p base)

theorem sharp_branch_raw (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (a : Ietf.Bytes 16) (sk : Seed p) (tree : Table p → Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (keys : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b / 2 + 8*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p :=
  sharp_branch_of_failure b p base tree g ng caps spread ψ unit visible _
    (average p base a sk tree g b.qD keys caps ψ unit)

theorem raw (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (a : Ietf.Bytes 16) (sk : Seed p) (tree : Table p → Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (keys : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b + 8*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p := by
  apply (sharp_branch_raw b p base a sk tree g ng keys caps spread ψ unit visible).trans
  have nn : 0 ≤ QROM.simulationLoss b := by unfold QROM.simulationLoss; positivity
  linarith only [nn]

theorem amended (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (a : Ietf.Bytes 16) (sk : Seed p) (tree : Table p → Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (keys : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : (tableFailureMass p).toReal ≤ b.delta)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b + QROM.correctnessLoss b + exceptionalBound p :=
  (raw b p base a sk tree g ng keys caps spread ψ unit visible).trans
    (add_le_add_left (add_le_add_right (honest_cost b p g ng delta) _) _)

theorem exception_le_table4 (p : Profile) : exceptionalBound p ≤ table4 p := by
  rw [exceptionalBound,exception_compact,table4]
  apply (exception_uniform p).trans
  rw [one_div,←Real.rpow_natCast,←Real.rpow_neg (by norm_num : (0:ℝ) ≤ 2)]
  apply Real.rpow_le_rpow_of_exponent_le (by norm_num)
  rcases q : SamplerLaw.level p with _ | _ | _ <;> norm_num [FailureBounds.failureTenths]

/-- Table 4 leaves room for the probability of the exceptional ideal expansion
table in the numerical coefficient of the amended correctness term. -/
theorem table4_cost (b : QROM.Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (delta : table4 p ≤ b.delta) :
    8*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p ≤ QROM.correctnessLoss b := by
  let N : ℝ := b.totalQueries+b.qD+1
  have big : 1 ≤ N := by dsimp [N]; linarith [Nat.cast_nonneg (α:=ℝ) b.qD,Nat.cast_nonneg (α:=ℝ) b.totalQueries]
  have bd : (g:ℝ)+b.qD ≤ N := by dsimp [N]; exact_mod_cast (show g+b.qD ≤ b.totalQueries+b.qD+1 by omega)
  have mass : (tableFailureMass p).toReal ≤ b.delta := (tableFailureMass_lt p).le.trans delta
  have top := mul_le_mul (mul_le_mul_of_nonneg_left
    (pow_le_pow_left₀ (show 0 ≤ (g:ℝ)+b.qD by positivity) bd 2) (by norm_num : (0:ℝ)≤8)) mass
    ENNReal.toReal_nonneg (show 0≤8*N^2 by positivity)
  have nn : 0 ≤ b.delta := ENNReal.toReal_nonneg.trans mass
  have small := (exception_le_table4 p).trans delta
  have spare : b.delta ≤ N^2*b.delta := by
    simpa using mul_le_mul_of_nonneg_right (one_le_pow₀ big (n:=2)) nn
  change _ ≤ 10*N^2*b.delta
  linarith only [top,small,spare,mul_nonneg (sq_nonneg N) nn]

theorem paper (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (a : Ietf.Bytes 16) (sk : Seed p) (tree : Table p → Tree p X Z) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (keys : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b + QROM.correctnessLoss b := by
  apply (raw b p base a sk tree g ng keys caps spread ψ unit visible).trans
  rw [add_assoc]
  exact add_le_add_right (table4_cost b p g ng delta) _

end
end Frodo.Security.QuantumDecapInstrument.MeasuredComparison
