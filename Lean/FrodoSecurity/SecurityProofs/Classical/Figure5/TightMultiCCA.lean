import SecurityProofs.Classical.Figure5.TightOneCCA
import SecurityProofs.Classical.Figure5.CoeffMultiCCA

/-! Multi-user (`u ≥ 1`, `c ≥ 1`) concrete Figure 5 classical IND-CCA reduction
across all twelve FrodoKEM profiles with:
1. **Exact paper Rényi sample count `s = 32n + 64`** (`transfer p 1 1`: 20,544 /
   31,296 / 43,072 — non-vacuous factor 1.946 / 1.550 / 3.118, independent of
   `u, c, k, e, d, g`), decoupling the challenger's seeds on `signedLaw p` BEFORE
   applying Rényi divergence while keeping the simulator's table fixed at exact
   finite 16-bit Table 3 noise `signedLaw p`;
2. **Cached decapsulation re-encryption across all `u` users and `c` slots**,
   cutting the simulator's encryption-row seed-collision budget from
   `e + (N - 1) + d + d * g'` down to `e + (N - 1) + d + (if d = 0 then 0 else g')`,
   placed linearly OUTSIDE the Rényi exponent;
3. **Padded `8 + 8` uniform-secret rounded-Gaussian decision-LWE** across ideal
   SHAKE and ideal AES matrix generators (`1 / acceptance p`), plus a strictly
   330-bit finite-coin variant `many_finite` whose finite-approximation error is
   independent of `u, c, k, e, d, g`. -/

namespace Frodo.Security.Figure5TightMultiCCA
open Frodo Ietf Algebraic Games OracleComp USimulation Figure5Profile AdaptiveNoise
open Figure5CoeffRecovery (ListProg recover transfer rawSuccess)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffHybrid (Att pair)
open Figure5FreshMatrixOracle (Table)
open Figure5FreshGenSource (family law rawGame)
open Figure5GatedGenCCA (acceptance acceptance_pos)
open Figure5Expansion (table4 seedMass exceptionBits)
open Figure5ChallengeRenyi (mixedBranch raw_to_mixed_branch)
open Figure5TightOneCCA (uniformBound finiteUniformBound)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1500000

open private Figure5FreshSetup.atom_mean Figure5FreshSetup.mixed_source from SecurityProofs.Classical.Figure5.FreshSetup
open private Figure5TightOneCCA.mixed_challenger_finite_gap from SecurityProofs.Classical.Figure5.TightOneCCA

/-- Cached list-recovery program for one user-slot pair `(j, s)`. -/
def pairListCached (p : Profile) (base : Primitives) (c : ℕ) (A : Att p u)
    (j : Fin u) (s : Fin c) : ListProg p :=
  Figure5CoeffSimCached.listCached p base (pair p base c A j s)

/-- Uniform mixture over all `(j, s) ∈ Fin u × Fin c` of cached pair list programs. -/
def listMultiCached (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Att p u) : ListProg p :=
  Figure5CoeffPairList.mix p u c (pairListCached p base c A)

theorem listMultiCached_budget (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Att p u) (k e q qG d : ℕ) (hq : ∀ pub, Within (rowCost k e) (A pub) q)
    (hg : ∀ pub, Within gCost (A pub) qG) (hd : ∀ pub, Within dCost (A pub) d)
    (pk : Pub p) (body : Body p) :
    Within (NoiseTape.weight k e) (listMultiCached p base u c A pk body)
      ((q + k * (u - 1) + e * (u * c - 1) + e * d) +
       if d = 0 then 0 else (qG + (u * c - 1) + d) * e) := by
  apply Figure5CoeffPairList.mix_budget
  intro j s
  exact Figure5CoeffSimCached.listCached_budget p base (pair p base c A j s) pk body k e
    (q + k * (u - 1) + e * (u * c - 1) + e * d) (qG + (u * c - 1) + d) d
    (Figure5CoeffHybrid.row_bound p base c A j s k e q d hq hd)
    (Figure5CoeffHybrid.g_bound p base c A j s qG d hg hd)
    (Figure5CoeffHybrid.d_bound p base c A j s d hd)

theorem row_budgets_cached (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Att p u) (qG d qK qE : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE) :
    let N := u * c
    let g := qG + (N - 1) + d
    (∀ pk body, Within (NoiseTape.weight 1 0) (listMultiCached p base u c A pk body) (qK + (u - 1))) ∧
    (∀ pk body, Within (NoiseTape.weight 0 1) (listMultiCached p base u c A pk body)
      (qE + (N - 1) + d + if d = 0 then 0 else g)) := by
  constructor <;> intro pk body
  · have hb := listMultiCached_budget p base u c A 1 0 qK qG d hk hg hd pk body
    simpa only [Nat.one_mul, Nat.zero_mul, Nat.mul_zero, Nat.add_zero, ite_self] using hb
  · have hb := listMultiCached_budget p base u c A 0 1 qE qG d he hg hd pk body
    simpa only [Nat.one_mul, Nat.zero_mul, Nat.mul_one, Nat.add_zero, Nat.zero_add] using hb

theorem raw_multi_cached (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Att p u) (qG qF d : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within dCost (A pub) d)
    (ok : Figure5CoeffMultiCCA.game p base u c A none = 0) :
    let N := u * c
    let g := qG + (N - 1) + d
    let f := qF + (N - 1) + 2 * d
    Figure5MixtureSecurity.advantage (Figure5CoeffMultiCCA.game p base u c A) ok ≤
      (N : ℝ) * (rawSuccess p base g (listMultiCached p base u c A) +
        searchCorrection p g f d (table4 p) (seedMass p)) +
      (if d = 0 then 0 else 1 / (2 : ℝ) ^ exceptionBits p) := by
  let N := u * c
  let g := qG + (N - 1) + d
  have hfix (T : Figure5Expansion.Table p) :
      NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (recover p base g (listMultiCached p base u c A)) =
      NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (recover p base g (Figure5CoeffMultiCCA.list p base u c A)) := by
    rw [Figure5CoeffRecovery.fixed_recover, Figure5CoeffRecovery.fixed_recover]
    have hfn : (fun pk body => NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (listMultiCached p base u c A pk body)) =
        (fun pk body => NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (Figure5CoeffMultiCCA.list p base u c A pk body)) := by
      funext pk body
      unfold listMultiCached Figure5CoeffMultiCCA.list
      rw [Figure5CoeffPairList.fixed_mix, Figure5CoeffPairList.fixed_mix]
      apply congrArg (Games.uniform (Fin u × Fin c)).bind; funext x
      unfold pairListCached Figure5CoeffMultiCCA.pairListProgram
      exact (Figure5CoeffSimCached.fixed_listCached p base T (pair p base c A x.1 x.2) pk body).trans
        (Figure5CoeffOneCCA.fixed_list p base T (pair p base c A x.1 x.2) pk body).symm
    rw [hfn]
  have heq : rawSuccess p base g (listMultiCached p base u c A) =
      rawSuccess p base g (Figure5CoeffMultiCCA.list p base u c A) := by
    unfold rawSuccess NoiseMixture.mixture
    apply congrArg (fun D : PMF (Option Bool) => (D (some true)).toReal)
    apply congrArg (Figure5Expansion.tableLaw p).bind; funext T
    exact congrArg (fun q => (evalDist q).run) (hfix T)
  dsimp only
  rw [heq]
  exact Figure5CoeffMultiCCA.raw_multi p base u c A qG qF d hg hf hd ok

/-- Closed-form multi-user Figure 5 classical IND-CCA bound with exact paper
Rényi sample count `s = 32n + 64` (`1*(16n) + 1*(16n + 64)`), cached decapsulation
re-encryption, and linear seed-collision term outside the Rényi exponent. -/
def bound (p : Profile) (u c qG qF d qK qE : ℕ) (baseAdv : ℝ) : ℝ :=
  let N := u * c
  let g := qG + (N - 1) + d
  let f := qF + (N - 1) + 2 * d
  let Ksim := qK + (u - 1)
  let Esim := qE + (N - 1) + d + if d = 0 then 0 else g
  let s := 1 * (16 * p.n) + 1 * (16 * p.n + 64)
  let success := min 1 (baseAdv + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes))
  (N : ℝ) * ((success * Real.exp ((s : ℝ) * (Figure5GaussianDivergence.ceiling p : ℝ))) ^
      (1 - 1 / NoiseOWGaussian.order p) +
    ((Ksim : ℝ) + Esim) / (2 : ℝ) ^ (8 * p.seedSEBytes) +
    searchCorrection p g f d (table4 p) (seedMass p)) +
  (if d = 0 then 0 else 1 / (2 : ℝ) ^ exceptionBits p)

/-- **Multi-user classical Figure 5 IND-CCA theorem (exact rounded-Gaussian LWE,
all 12 profiles, `s = 32n + 64` Rényi, cached decaps, padded `8 + 8` LWE).** -/
theorem many_att (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Table p → Att p u) (qG qF d qK qE t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) qG)
    (hf : ∀ G pub, Within fCost (A G pub) qF)
    (hd : ∀ G pub, Within dCost (A G pub) d)
    (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) qK)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) qE)
    (ok : rawGame p base u c A none = 0) :
    let N := u * c
    let g := qG + (N - 1) + d
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let P := signedLaw p
    let B := fun G => listMultiCached p (family p base G) u c (A G)
    Figure5MixtureSecurity.advantage (rawGame p base u c A) ok ≤
      bound p u c qG qF d qK qE (uniformBound p base Q P g B t) := by
  let N := u * c
  let g := qG + (N - 1) + d
  let f := qF + (N - 1) + 2 * d
  let Ksim := qK + (u - 1)
  let Esim := qE + (N - 1) + d + if d = 0 then 0 else g
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let P := signedLaw p
  let B := fun G => listMultiCached p (family p base G) u c (A G)
  let π := law p
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d = 0 then (0 : ℝ) else 1 / (2 : ℝ) ^ exceptionBits p
  let src := Figure5FreshGenSource.raw_eq p base u c A
  have legal : Figure5FreshSetup.game π p (family p base) u c A none = 0 := src ▸ ok
  have hsrc : Figure5MixtureSecurity.advantage
      (Figure5FreshSetup.game π p (family p base) u c A) legal ≤
      Figure5MixtureSecurity.mean π (fun G => (N : ℝ) * (rawSuccess p (family p base G) g (B G) + s) + j) :=
    Figure5FreshSetup.mixed_source π _ legal _ (fun G ht =>
      raw_multi_cached p (family p base G) u c (A G) qG qF d (hg G) (hf G) (hd G) ht)
  have hmean_scale (r : ℝ) (fn : Table p → ℝ) :
      Figure5MixtureSecurity.mean π (fun G => r * fn G) = r * Figure5MixtureSecurity.mean π fn := by
    unfold Figure5MixtureSecurity.mean
    rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro G _; ring
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean, hmean_scale,
      Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hsrc
  have hpt (G : Table p) :
      rawSuccess p (family p base G) g (B G) ≤
        transfer p 1 1 (min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)) +
        ((Ksim : ℝ) + Esim) / (2 : ℝ) ^ (8 * p.seedSEBytes) := by
    have hbud := row_budgets_cached p (family p base G) u c (A G) qG d qK qE (hg G) (hd G) (hk G) (he G)
    have h1 := raw_to_mixed_branch p (family p base G) g (B G) Ksim Esim hbud.1 hbud.2
    have hle1 : ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal ≤ 1 := by
      simpa using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤)
        ((mixedBranch p (family p base G) Q P g (B G) true).coe_le_one (some true))
    rw [min_eq_right hle1]; exact h1
  let v := fun G => min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)
  have hv_nn (G : Table p) : 0 ≤ v G := le_min zero_le_one ENNReal.toReal_nonneg
  have hmean := Figure5MixtureSecurity.mean_mono π (fun G _ => hpt G)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hmean
  have hjensen := Figure5FreshJensen.mean_transfer p 1 1 π v hv_nn
  have hmv_nn : 0 ≤ Figure5MixtureSecurity.mean π v := by
    unfold Figure5MixtureSecurity.mean
    exact Finset.sum_nonneg (fun G _ => mul_nonneg ENNReal.toReal_nonneg (hv_nn G))
  have hmv_le : Figure5MixtureSecurity.mean π v ≤
      min 1 (uniformBound p base Q P g B t + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes)) := by
    apply le_min
    · exact (Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_left _ _)).trans_eq
        (Figure5MixtureSecurity.const_mean π 1)
    · have h2 : Figure5MixtureSecurity.mean π v ≤
          Figure5MixtureSecurity.mean π (fun G => ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal) :=
        Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_right 1 _)
      have hrec := Figure5TightOneCCA.true_recovery p base Q P g B t
      rw [Figure5FreshSetup.atom_mean] at hrec
      exact h2.trans hrec
  have htrans := hjensen.trans (Figure5FreshJensen.transfer_mono p 1 1 hmv_nn hmv_le)
  have hub_nn : 0 ≤ uniformBound p base Q P g B t := by
    unfold uniformBound LWEBridge.uniformSecretAdv
    exact div_nonneg (by positivity) (acceptance_pos p).le
  have hprint := Figure5GaussianDivergence.transfer_le_printed p 1 1
    (min 1 (uniformBound p base Q P g B t + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes)))
    (le_min zero_le_one (add_nonneg hub_nn (by positivity)))
  have hinner := hmean.trans (add_le_add_left (htrans.trans hprint) _)
  have hcomb := hsrc.trans (add_le_add_left
    (mul_le_mul_of_nonneg_left (add_le_add_left hinner s) (Nat.cast_nonneg N)) j)
  change 2 * |((rawGame p base u c A) (some true)).toReal - 1 / 2| ≤ _
  rw [src]
  unfold bound
  exact hcomb

/-- Multi-user Figure 5 IND-CCA theorem for an interactive adversary with
explicit `Gen` oracle access (`Player p u`, exact same source game and
hypotheses as `Figure5ClassicalGen.many`). -/
theorem many (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5ClassicalGen.Player p u) (qG qF d qK qE t : ℕ)
    (caps : Figure5ClassicalGen.Caps A qG qF d qK qE)
    (ok : Figure5ClassicalGen.game p base u c A none = 0) :
    let N := u * c
    let g := qG + (N - 1) + d
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let P := signedLaw p
    let B := fun G => listMultiCached p (family p base G) u c (Figure5ClassicalGen.attacker A G)
    Figure5MixtureSecurity.advantage (Figure5ClassicalGen.game p base u c A) ok ≤
      bound p u c qG qF d qK qE (uniformBound p base Q P g B t) :=
  many_att p base u c (Figure5ClassicalGen.attacker A) qG qF d qK qE t
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.hash pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.keyRow pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.encRow pk)) ok

/-- Strictly 330-bit finite-coin variant for multi-user Figure 5 IND-CCA across
all 12 profiles (`s = 32n + 64` Rényi, cached decaps, finite-coin error
independent of `u, c, k, e, d, g`). -/
theorem many_finite (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5ClassicalGen.Player p u) (qG qF d qK qE t : ℕ)
    (caps : Figure5ClassicalGen.Caps A qG qF d qK qE)
    (ok : Figure5ClassicalGen.game p base u c A none = 0) :
    let N := u * c
    let g := qG + (N - 1) + d
    let B := fun G => listMultiCached p (family p base G) u c (Figure5ClassicalGen.attacker A G)
    Figure5MixtureSecurity.advantage (Figure5ClassicalGen.game p base u c A) ok ≤
      bound p u c qG qF d qK qE (finiteUniformBound p base g B t) := by
  let N := u * c
  let g := qG + (N - 1) + d
  let f := qF + (N - 1) + 2 * d
  let Ksim := qK + (u - 1)
  let Esim := qE + (N - 1) + d + if d = 0 then 0 else g
  let Q := Figure5OneFinite.gaussian p
  let F₀ := Figure5OneFinite.finite p
  let P := signedLaw p
  let A' := Figure5ClassicalGen.attacker A
  let B := fun G => listMultiCached p (family p base G) u c (A' G)
  let π := law p
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d = 0 then (0 : ℝ) else 1 / (2 : ℝ) ^ exceptionBits p
  let err := (Figure5FiniteGaussian320.coefficientBudget p 1 1 : ℝ) / (2 : ℝ) ^ 320
  have hshift := Figure5FreshAverage.bind_gap π
    (fun G => mixedBranch p (family p base G) Q P g (B G) true)
    (fun G => mixedBranch p (family p base G) F₀ P g (B G) true)
    (some true) err (fun G => Figure5TightOneCCA.mixed_challenger_finite_gap p (family p base G) g (B G) true (some true))
  have hfin := Figure5TightOneCCA.true_recovery p base F₀ P g B t
  have hchal : uniformBound p base F₀ P g B t ≤ finiteUniformBound p base g B t - err := by
    unfold uniformBound finiteUniformBound err
    have hcol := Figure5OneFiniteLWE.uniform_adv_le p (Figure5IdealGenUniformSecret.selector p t)
      (LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest (Figure5FreshMatrix.residueLaw p.d F₀)
        (Figure5TightOneCCA.test p base P g B)))
    have hrow := Figure5OneFiniteLWE.uniform_adv_le p (Figure5IdealGenUniformSecret.selector p t)
      (LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest (Figure5FreshMatrix.residueLaw p.d F₀)
        (Figure5TightOneCCA.test p base P g B)))
    rw [add_sub_cancel_right]
    apply div_le_div_of_nonneg_right _ (acceptance_pos p).le
    push_cast at hcol hrow ⊢
    apply (add_le_add (add_le_add (mul_le_mul_of_nonneg_left hcol (by norm_num : (0:ℝ) ≤ 8))
      (mul_le_mul_of_nonneg_left hrow (by norm_num : (0:ℝ) ≤ 8))) (le_refl _)).trans_eq
    ring
  have hest : ((π.bind fun G => mixedBranch p (family p base G) Q P g (B G) true)
      (some true)).toReal ≤ finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes) := by
    linarith only [(abs_le.mp hshift).2, hfin, hchal]
  let src := Figure5FreshGenSource.raw_eq p base u c A'
  have legal : Figure5FreshSetup.game π p (family p base) u c A' none = 0 := src ▸ ok
  have hsrc : Figure5MixtureSecurity.advantage
      (Figure5FreshSetup.game π p (family p base) u c A') legal ≤
      Figure5MixtureSecurity.mean π (fun G => (N : ℝ) * (rawSuccess p (family p base G) g (B G) + s) + j) :=
    Figure5FreshSetup.mixed_source π _ legal _ (fun G ht =>
      raw_multi_cached p (family p base G) u c (A' G) qG qF d
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk))
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.hash pk))
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk)) ht)
  have hmean_scale (r : ℝ) (fn : Table p → ℝ) :
      Figure5MixtureSecurity.mean π (fun G => r * fn G) = r * Figure5MixtureSecurity.mean π fn := by
    unfold Figure5MixtureSecurity.mean
    rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro G _; ring
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean, hmean_scale,
      Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hsrc
  have hpt (G : Table p) :
      rawSuccess p (family p base G) g (B G) ≤
        transfer p 1 1 (min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)) +
        ((Ksim : ℝ) + Esim) / (2 : ℝ) ^ (8 * p.seedSEBytes) := by
    have hbud := row_budgets_cached p (family p base G) u c (A' G) qG d qK qE
      (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk))
      (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk))
      (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.keyRow pk))
      (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.encRow pk))
    have h1 := raw_to_mixed_branch p (family p base G) g (B G) Ksim Esim hbud.1 hbud.2
    have hle1 : ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal ≤ 1 := by
      simpa using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤)
        ((mixedBranch p (family p base G) Q P g (B G) true).coe_le_one (some true))
    rw [min_eq_right hle1]; exact h1
  let v := fun G => min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)
  have hv_nn (G : Table p) : 0 ≤ v G := le_min zero_le_one ENNReal.toReal_nonneg
  have hmean := Figure5MixtureSecurity.mean_mono π (fun G _ => hpt G)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hmean
  have hjensen := Figure5FreshJensen.mean_transfer p 1 1 π v hv_nn
  have hmv_nn : 0 ≤ Figure5MixtureSecurity.mean π v := by
    unfold Figure5MixtureSecurity.mean
    exact Finset.sum_nonneg (fun G _ => mul_nonneg ENNReal.toReal_nonneg (hv_nn G))
  have hmv_le : Figure5MixtureSecurity.mean π v ≤
      min 1 (finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes)) := by
    apply le_min
    · exact (Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_left _ _)).trans_eq
        (Figure5MixtureSecurity.const_mean π 1)
    · have h2 : Figure5MixtureSecurity.mean π v ≤
          Figure5MixtureSecurity.mean π (fun G => ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal) :=
        Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_right 1 _)
      rw [Figure5FreshSetup.atom_mean] at hest
      exact h2.trans hest
  have htrans := hjensen.trans (Figure5FreshJensen.transfer_mono p 1 1 hmv_nn hmv_le)
  have hfb_nn : 0 ≤ finiteUniformBound p base g B t := by
    unfold finiteUniformBound LWEBridge.uniformSecretAdv
    exact add_nonneg (div_nonneg (by positivity) (acceptance_pos p).le) (by positivity)
  have hprint := Figure5GaussianDivergence.transfer_le_printed p 1 1
    (min 1 (finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ) ^ (8 * p.secBytes)))
    (le_min zero_le_one (add_nonneg hfb_nn (by positivity)))
  have hinner := hmean.trans (add_le_add_left (htrans.trans hprint) _)
  have hcomb := hsrc.trans (add_le_add_left
    (mul_le_mul_of_nonneg_left (add_le_add_left hinner s) (Nat.cast_nonneg N)) j)
  change 2 * |((rawGame p base u c A') (some true)).toReal - 1 / 2| ≤ _
  rw [src]
  unfold bound
  exact hcomb

end
end Frodo.Security.Figure5TightMultiCCA
