import SecurityProofs.Quantum.MeasuredCCAComparison

/-! The normalized, two-branch leakage term for amended Theorem 2.
When the spreadness charge is below one it also controls all repeated
leakage. Both exceptional-table charges fit the same correctness budget. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasuredComparison
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Figure5Expansion
open Figure5ExpansionAtom ExtractableFrodoFailure Measured Figure5MixtureSecurity FirstFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 900000
set_option synthInstance.maxSize 2000

/-- In the nontrivial spreadness regime, the multiplicative amplitude
increase from all decapsulations is at most 1/32. -/
theorem leakage_increment (b : QROM.Budget) (p : Profile) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (small : QROM.simulationLoss b < 1) :
    (b.qD:ℝ)*Real.sqrt (2*seedMass p) ≤ 1/32 := by
  let s := (2:ℝ)^(-(b.gamma:ℝ)/2)
  have sp : 0 ≤ s := Real.rpow_nonneg (by norm_num) _
  have he : seedMass p ≤ (2:ℝ)^(-(b.gamma:ℝ)) := by
    unfold seedMass
    rw [Real.rpow_neg (by norm_num : (0:ℝ)≤2),Real.rpow_natCast,one_div]
    exact inv_anti₀ (by positivity) (pow_le_pow_right₀ (by norm_num) spread)
  have sm : Real.sqrt (seedMass p) ≤ s := by
    apply (Real.sqrt_le_sqrt he).trans_eq
    rw [Real.sqrt_eq_rpow,←Real.rpow_mul (by norm_num : (0:ℝ)≤2)]
    congr 1; ring
  by_cases zero : b.qD=0
  · simp [zero]
  have d1 : (1:ℝ) ≤ b.qD := by exact_mod_cast (show 1 ≤ b.qD by omega)
  have dlo : 4 ≤ (b.totalQueries:ℝ)+4*b.qD := by linarith only [d1,Nat.cast_nonneg (α:=ℝ) b.totalQueries]
  have ds : (b.qD:ℝ)*s ≤ 1/48 := by
    have scale := mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left dlo (by positivity : 0 ≤ 12*(b.qD:ℝ))) sp
    change 12*(b.qD:ℝ)*(b.totalQueries+4*(b.qD:ℝ))*s < 1 at small
    linarith only [scale,small]
  rw [Real.sqrt_mul (by norm_num : (0:ℝ) ≤ 2)]
  have root : Real.sqrt 2 ≤ 3/2 := by nlinarith [Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2)]
  calc
    _ ≤ (b.qD:ℝ)*(3/2*s) := mul_le_mul_of_nonneg_left (mul_le_mul root sm (Real.sqrt_nonneg _) (by norm_num)) (Nat.cast_nonneg _)
    _ ≤ _ := by linarith only [ds]

/-- The exact two-branch correction, including the two exceptional-table
terms, fits the paper's coefficient 10 for every decapsulation budget. -/
theorem normalized_leak_cost (b : QROM.Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta) (small : QROM.simulationLoss b < 1) :
    2*(4*((g:ℝ)+b.qD)^2*(1+b.qD*Real.sqrt (2*seedMass p))^2*(tableFailureMass p).toReal+
      exceptionalBound p) ≤ QROM.correctnessLoss b := by
  let N : ℝ := b.totalQueries+b.qD+1
  let A : ℝ := g+b.qD
  let w := 1+(b.qD:ℝ)*Real.sqrt (2*seedMass p)
  let F := (tableFailureMass p).toReal
  have N1 : 1 ≤ N := by dsimp [N]; linarith [Nat.cast_nonneg (α:=ℝ) b.qD,Nat.cast_nonneg (α:=ℝ) b.totalQueries]
  have A0 : 0 ≤ A := by dsimp [A]; positivity
  have sq : A^2 ≤ N^2 := pow_le_pow_left₀ A0 (by dsimp [A,N]; exact_mod_cast (show g+b.qD ≤ b.totalQueries+b.qD+1 by omega)) 2
  have mass : F ≤ b.delta := (tableFailureMass_lt p).le.trans delta
  have dp : 0≤b.delta := ENNReal.toReal_nonneg.trans mass
  have weighted := mul_le_mul sq mass ENNReal.toReal_nonneg (sq_nonneg N)
  have except := (exception_le_table4 p).trans delta
  change 2*(4*A^2*w^2*F+exceptionalBound p) ≤ 10*N^2*b.delta
  by_cases z : b.qD=0
  · have wz : w=1 := by simp [w,z]
    rw [wz,one_pow,mul_one]
    have leftover : b.delta ≤ N^2*b.delta := by simpa using mul_le_mul_of_nonneg_right (one_le_pow₀ N1 (n:=2)) dp
    linarith only [except,weighted,leftover]
  · have d1 : (1:ℝ) ≤ b.qD := by exact_mod_cast (show 1≤b.qD by omega)
    have N2 : 2 ≤ N := by dsimp [N]; linarith [Nat.cast_nonneg (α:=ℝ) b.totalQueries]
    have keep : 2*b.delta ≤ N^2*b.delta := mul_le_mul_of_nonneg_right (by nlinarith only [sq_le_sq' (by linarith : -(N) ≤ 2) N2]) dp
    have w0 : 0 ≤ w := by dsimp [w]; positivity
    have wCap : w ≤ 33/32 := by dsimp [w]; linarith only [leakage_increment b p spread small]
    have coefficient : 8*w^2 ≤ 9 := (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ w0 wCap 2)
      (by norm_num : (0:ℝ) ≤ 8)).trans (by norm_num)
    have main := mul_le_mul coefficient weighted (mul_nonneg (sq_nonneg A) ENNReal.toReal_nonneg) (by norm_num : (0:ℝ) ≤ 9)
    nlinarith only [main,except,keep]

/-- Normalize two branches to the IND distinguishing advantage. The
trivial probability bound handles a spreadness term of at least one. -/
theorem normalized_leak_transfer (b : QROM.Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta) (R S : Bool → ℝ)
    (unit : ∀ bit, 0 ≤ R bit ∧ R bit ≤ 1)
    (branch : ∀ bit, |R bit-S bit| ≤ QROM.simulationLoss b/2 +
      4*((g:ℝ)+b.qD)^2*(1+b.qD*Real.sqrt (2*seedMass p))^2*(tableFailureMass p).toReal+exceptionalBound p) :
    |R true-R false| ≤ |S true-S false|+QROM.simulationLoss b+QROM.correctnessLoss b := by
  by_cases small : QROM.simulationLoss b < 1
  · have cost := normalized_leak_cost b p g ng spread delta small
    have tri : |R true-R false| ≤ |R true-S true|+|R false-S false|+|S true-S false| := by
      calc
        _ = |((R true-S true)-(R false-S false))+(S true-S false)| := by congr 1; ring
        _ ≤ _ := (abs_add_le ..).trans (add_le_add_left (abs_sub ..) _)
    linarith only [tri,branch true,branch false,cost]
  · have one : |R true-R false| ≤ 1 :=
      abs_le.mpr ⟨by linarith only [(unit true).1,(unit false).2],by linarith only [(unit true).2,(unit false).1]⟩
    have dn : 0 ≤ b.delta := ENNReal.toReal_nonneg.trans ((tableFailureMass_lt p).le.trans delta)
    have cn : 0 ≤ QROM.correctnessLoss b := by unfold QROM.correctnessLoss; positivity
    linarith only [one,le_of_not_gt small,abs_nonneg (S true-S false),cn]

open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA
open private unrecord_nonneg from SecurityProofs.Quantum.MeasuredCCAComparison

/-- Average a pointwise comparison when the failure estimate is available
only on good expansion tables. Each bad table contributes at most one. -/
theorem average_good_sharp (p : Profile) (base : Ietf.Primitives) (R S F : Table p → ℝ)
    (a loss : ℝ) (an : 0 ≤ a)
    (good : ∀ T, ¬Bad p base T → |R T-S T| ≤ a+F T)
    (bad : ∀ T, Bad p base T → |R T-S T| ≤ 1)
    (failure : mean (tableLaw p) (fun T => if Bad p base T then 0 else F T) ≤ loss) :
    |mean (tableLaw p) R-mean (tableLaw p) S| ≤ a+loss+exceptionalBound p := by
  apply (mean_abs_diff (tableLaw p) R S).trans
  have each (T) : |R T-S T| ≤
    (a+(if Bad p base T then 0 else F T))+(if Bad p base T then 1 else 0) := by
    by_cases ex : Bad p base T
    · simp only [ex,if_true,add_zero]; linarith only [bad T ex,an]
    · simpa [ex] using good T ex
  apply (mean_mono (tableLaw p) fun T _ => each T).trans
  rw [mean_add,mean_add,const_mean,Figure5Expansion.indicator_mean]
  exact add_le_add (add_le_add_right failure _) (bad_bound p base)

theorem sharp_branch_of_good_failure {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
    (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives) (tree : Table p → Tree p X Z)
    (g : ℕ) (ng : g ≤ b.totalQueries+1) (caps : ∀ T, within (tree T) g b.qD)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1)
    (visible : ∀ T, MeasNoRecord.visibleEnds (tree T)) (loss : ℝ)
    (failure : mean (tableLaw p) (fun T => if Bad p base T then 0 else
      fail (primitives p base T) (tree T) (uniformTable (ψ T))) ≤ loss) :
    |mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))) -
      mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T)))| ≤
      QROM.simulationLoss b/2+loss+exceptionalBound p := by
  let pr := primitives p base
  let v := fun T => (uniformTable (ψ T) : Ket X (G2Answer p) Z)
  have un (T) : ‖v T‖=1 := (uniform_norm (ψ T)).trans (unit T)
  apply average_good_sharp p base _ _ _ _ loss (by unfold QROM.simulationLoss; positivity) _ _ failure
  · intro T good; exact sharp_fixed_good b p base T good (tree T) g ng (caps T) spread (v T) (un T) (visible T)
  · intro T _
    have hr := MeasNoRecord.conserve (pr T) (tree T) (v T)
    have hs := run_bounds .sim (pr T) (tree T) (v T)
    rw [un,one_pow] at hr hs
    have lo := unrecord_nonneg (pr T) true (tree T) (v T)
    have hi := unrecord_nonneg (pr T) false (tree T) (v T)
    change |MeasNoRecord.run (pr T) true (tree T) (v T)-Measured.run .sim (pr T) (tree T) (v T)| ≤ 1
    exact abs_le.mpr ⟨by linarith only [lo,hs.2],by linarith only [hi,hr,hs.1]⟩

end
end Frodo.Security.QuantumDecapInstrument.MeasuredComparison
