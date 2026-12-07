import SecurityProofs.Shared.NoiseMixture

/-! Composition of the verified Figure 6 reductions with a change of setup
law. A complete finite coefficient table always gives a permissible tape.
Specializing to a shorter replay tape requires a separate game equality. -/
namespace Frodo.Security.NoiseComposition
open OracleComp Games NoiseMixture USimulation Lemma4Reduction UChallengeGame UKeySeparation Lemma4MultiUser
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

def factor (X Y : PMF ℤ) (a : ℝ) (s : ℕ) (v : ℝ) :=
  (v * Real.exp ((s:ℝ)*Renyi.fullDivergence (AdaptiveNoise.mass X) (AdaptiveNoise.mass Y) a)) ^ (1-1/a)

theorem factor_mono (X Y : PMF ℤ) (a : ℝ) (ha : 1<a) (s : ℕ) {x y : ℝ}
    (nn : 0≤x) (le : x ≤ y) : factor X Y a s x ≤ factor X Y a s y := by
  apply Real.rpow_le_rpow (mul_nonneg nn (Real.exp_pos _).le)
    (mul_le_mul_of_nonneg_right le (Real.exp_pos _).le)
  rw [one_div]
  exact sub_nonneg.mpr (inv_le_one_of_one_le₀ ha.le)

/-- Apply the change of law to a search probability with a proved upper
bound in the second experiment. Clipping keeps the averaged bound in [0,1]. -/
theorem full_tape_change (X Y : PMF ℤ) (a : ℝ) (ha : 1<a) (s : ℕ)
    (ac : ∀ x, AdaptiveNoise.mass Y x = 0 → AdaptiveNoise.mass X x = 0)
    (moment : Summable (fun x => AdaptiveNoise.mass Y x *
      (AdaptiveNoise.mass X x / AdaptiveNoise.mass Y x)^a))
    (w b : (Fin s → ℤ) → ℝ) (hw : ∀ t, w t ∈ Set.Icc 0 1) (hb : ∀ t, w t ≤ b t) :
    avg (Hybrid.inds s (fun _ => X)) w ≤
      factor X Y a s (avg (Hybrid.inds s (fun _ => Y)) (fun t => min 1 (b t))) := by
  have expand (L : PMF ℤ) (t : Fin s → ℤ) :
      ((Hybrid.inds s (fun _ => L)) t).toReal = Renyi.tapeMass s (AdaptiveNoise.mass L) t := by
    simp [Hybrid.inds_apply,ENNReal.toReal_prod,Renyi.tapeMass,AdaptiveNoise.mass]
  have swap := Renyi.lemma3 s (AdaptiveNoise.mass X) (AdaptiveNoise.mass Y) a ha
    (fun _ => ENNReal.toReal_nonneg) (fun _ => ENNReal.toReal_nonneg)
    (AdaptiveNoise.mass_sum X) (AdaptiveNoise.mass_sum Y) ac moment w (fun t => (hw t).1) (fun t => (hw t).2)
  apply le_trans (b:=factor X Y a s (avg (Hybrid.inds s (fun _ => Y)) w))
  · simpa only [avg,expand,factor] using swap
  · apply factor_mono _ _ _ ha _ (tsum_nonneg (fun t => mul_nonneg ENNReal.toReal_nonneg (hw t).1))
    exact avg_mono _ hw (fun t => ⟨le_min zero_le_one ((hw t).1.trans (hb t)),min_le_left _ _⟩)
      (fun t => le_min (hw t).2 (hb t))

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

def selectorBase {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (c qG qF qD t : ℕ) (dummy : M) (A : Attack u PK M S C R K) :=
  base P total c (qG+(if u=1 then 0 else qD)+(u-1)*c)
    (UCandidateMachine.knownLimit u qF qD) t dummy (USelectLazy.solver P c dummy A)

def pairBase (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (dummy : M) :=
  base P total 1 1 0 1 dummy (pairSolver (S:=S) P)

theorem sel_le_base {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (c qG qF qD t : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    selectOW P c dummy A ≤ selectorBase P total c qG qF qD t dummy A :=
  Lemma2.owPCA_le (K:=K) P total 1 c _ _ t dummy _
    (fun pub => USelectLazy.solver_g_budget P c dummy A pub qG qD hg hd)
    (fun pub => USelectLazy.solver_p_budget P c dummy A pub qF qD hf hd)

theorem pair_le_base (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (dummy : M) :
    crossOW (S:=S) (K:=K) P ≤ pairBase (S:=S) P total dummy :=
  Lemma2.owPCA_le (K:=K) P total 1 1 1 0 1 dummy _
    (fun pub => (pairSolver_budget P pub).1) (fun pub => (pairSolver_budget P pub).2.1)

theorem ow_range (P : STU.Base PK SK C M R) (c : ℕ) (B : Lemma2.Attacker 1 PK M S C R) :
    ow (K:=K) P c B ∈ Set.Icc 0 1 := by
  refine ⟨ENNReal.toReal_nonneg,?_⟩
  apply ENNReal.toReal_le_of_le_ofReal (by norm_num)
  simpa using (probOutput_le_one (oa:=runROM (owPCA (STU.st (K:=K) P) 1 c (fun pub => STSecret.withG (B pub)))) (x:=true))

/-- Both OW solvers and their four base IND tests are the actual programs
from Lemmas 2 and 4. The exponent here charges the whole shared setup tape. -/
theorem mixed_cca_full_tape {u : ℕ} [NeZero u] (X Y : PMF ℤ) (a : ℝ) (ha : 1<a) (s : ℕ)
    (ac : ∀ z, AdaptiveNoise.mass Y z = 0 → AdaptiveNoise.mass X z = 0)
    (moment : Summable (fun z => AdaptiveNoise.mass Y z * (AdaptiveNoise.mass X z / AdaptiveNoise.mass Y z)^a))
    (P : (Fin s → ℤ) → STU.Base PK SK C M R) (total : ∀ t, probFailure (P t).keygen = 0)
    (c qG qF qD mult : ℕ) (dummy : M) (A : (Fin s → ℤ) → Attack u PK M S C R K)
    (hg : ∀ t pub, Within UQueryExtraction.gCost (A t pub) qG)
    (hf : ∀ t pub, Within UQueryExtraction.fCost (A t pub) qF)
    (hd : ∀ t pub, Within UQueryExtraction.dCost (A t pub) qD)
    (ok : ∀ t, probFailure (cca (P t) c (A t)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let old := Hybrid.inds s (fun _ => X)
    let newLaw := Hybrid.inds s (fun _ => Y)
    2*|((mixture old (fun t => cca (P t) c (A t))) (some true)).toReal-1/2| ≤
      (u:ℝ)*factor X Y a s (avg newLaw (fun t => min 1 (selectorBase (P t) (total t) c qG qF qD mult dummy (A t)))) +
      ((c*u*(u-1):ℕ):ℝ)*factor X Y a s (avg newLaw (fun t => min 1 (pairBase (S:=S) (P t) (total t) dummy))) +
      ((u*c:ℕ):ℝ)*avg old (fun t => (STSecret.oneKeyFailure (P t) (total t)).toReal) +
      (((u*p:ℕ):ℝ)/Fintype.card M + guessingTerm u c qD (Fintype.card M) (Fintype.card S)) := by
  apply (mixed_cca _ P total c qF qD dummy A hf hd ok).trans
  apply add_le_add_left; apply add_le_add_left; apply add_le_add
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact full_tape_change X Y a ha s ac moment _ _ (fun t => ow_range (P t) _ _)
      (fun t => sel_le_base (P t) (total t) c qG qF qD mult dummy (A t) (hg t) (hf t) (hd t))
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact full_tape_change X Y a ha s ac moment _ _ (fun t => ow_range (P t) _ _)
      (fun t => pair_le_base (P t) (total t) dummy)

end
end Frodo.Security.NoiseComposition
