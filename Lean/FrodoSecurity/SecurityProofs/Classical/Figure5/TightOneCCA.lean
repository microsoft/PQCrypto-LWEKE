import SecurityProofs.Classical.Figure5.ChallengeRenyi
import SecurityProofs.Classical.Figure5.CoeffSimCached
import SecurityProofs.Classical.Figure5.ClassicalGenCCA

/-! Single-user (`u = 1, c = 1`) classical Figure 5 IND-CCA reduction with:
1. Exact paper Rényi sample count `s = 32n + 64` (`transfer p 1 1`: 1 key row +
   1 encryption row; 20,544 for Frodo-640, 31,296 for Frodo-976, 43,072 for
   Frodo-1344) by decoupling the challenger's seeds on `signedLaw p` BEFORE
   applying Rényi divergence and keeping the simulator's table at exact finite
   16-bit Table 3 noise `signedLaw p`;
2. Cached decapsulation re-encryption (`CoeffSimCached`), reducing the
   simulator's encryption-row seed-collision budget from `e + d * g` to
   `e + (if d = 0 then 0 else g)`, placed linearly OUTSIDE the Rényi exponent;
3. Padded 8-column + 8-row uniform-secret rounded-Gaussian decision-LWE terms
   across both ideal SHAKE and ideal AES matrix generators (`1 / acceptance p`). -/
namespace Frodo.Security.Figure5TightOneCCA
open Frodo Ietf Algebraic Games OracleComp USimulation Figure5Profile AdaptiveNoise
open Figure5CoeffRecovery (ListProg transfer rawSuccess)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table withOracle auxiliaryLaw)
open Figure5FreshMatrix (residueLaw retainSeed matrixGame atSeed)
open Figure5FreshGenSource (family law rawGame)
open Figure5FreshGenIND (seeds)
open Figure5GatedGenCCA (acceptance acceptance_pos)
open Figure5IdealGenUniformSecret (ringLaw selector normal_to_uniform)
open Figure5OnePadOracle (padded)
open Figure5GaussianDivergence (ceiling)
open Figure5Expansion (table4 seedMass exceptionBits)
open Figure5ChallengeRenyi (mixedBranch mixed_eq_ind mixed_dummy raw_to_mixed_branch)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 1200000

open private Figure5FreshPKE.fair_score Figure5FreshPKE.bind_bounded from SecurityProofs.Figure5.FreshPKEGame
open private Figure5FreshGenIND.bit_mass from SecurityProofs.Classical.Figure5.FreshGenIND
open private Figure5FreshSetup.atom_mean Figure5FreshSetup.mixed_source from SecurityProofs.Classical.Figure5.FreshSetup
open private Figure5AESGatedIND.programmed from SecurityProofs.Classical.Figure5.AESGatedIND
open private Theorem3PaddedList.bind_le from SecurityProofs.PKE.Theorem3PaddedList
open private Figure5OneFinite.block_gap Figure5OneFinite.bind_step from SecurityProofs.Classical.Figure5.OneFinite

/-- Mixed-law IND advantage where the challenger uses `μ_chal` and the list
simulator's independent noise table uses `μ_table`. -/
def mixedAdv (p : Profile) (π : PMF (Table p)) (base : Table p → Primitives)
    (μ_chal μ_table : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let branch := fun b => π.bind fun G => mixedBranch p (base G) μ_chal μ_table g (B G) b
  |((branch true) (some true)).toReal - ((branch false) (some true)).toReal|

/-- Ordinary IND-CPA participant whose private list table uses `μ_table`
(instantiated at exact finite Table 3 `signedLaw p`). -/
def participant (p : Profile) (μ_table : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (s : SHAKEMatrix.Seed) (G : Table p) :=
  atSeed p (Figure5FreshPKE.tester p μ_table g (B G)) (SeededEncryption.bytesEquiv 16 s)

def ordinary (p : Profile) (base : Primitives) (μ_table : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p) : Σ st : Type, PKE.Adversary p.d p.n (Field p) st :=
  if h : p.generator = .aes then
    ⟨_, Figure5AESGatedIND.ordinary p h (seeds p base) (participant p μ_table g B)
      (Vector.replicate p.secBytes 0)⟩
  else
    ⟨_, retainSeed (Figure5FreshMatrixOracle.auxiliary p (seeds p base))
      (withOracle p (participant p μ_table g B))⟩

def test (p : Profile) (base : Primitives) (μ_table : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p) :=
  Theorem3Direct.guess (ordinary p base μ_table g (fun G => padded p g (B G))).2
    (AlgebraicIetf.ops p base).encode true

def normalBound (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ_chal
  let F := test p base μ_table g B
  (8 * PKE.colAdv χ (Theorem3Direct.colTest χ F) +
   8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ F)) / acceptance p

def uniformBound (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d μ_chal
  let ψ := ringLaw p χ
  let F := test p base μ_table g B
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  (8 * LWEBridge.uniformSecretAdv ψ (selector p t) C +
   8 * LWEBridge.uniformSecretAdv ψ (selector p t) R + 16 / (2 : ℝ)^t) / acceptance p

private theorem normalized (p : Profile) (π : PMF (Table p)) (base : Table p → Primitives)
    (μ_chal μ_table : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :
    mixedAdv p π base μ_chal μ_table g B =
      2 * |Hybrid.win (π.bind fun G =>
        Figure5FreshPKE.indGame p (base G) μ_chal (Figure5FreshPKE.tester p μ_table g (B G))) - 1/2| := by
  let f := fun b => π.bind fun G =>
    Figure5FreshPKE.indBranch p (base G) μ_chal (Figure5FreshPKE.tester p μ_table g (B G)) b
  have accept (b : Bool) :
      ((π.bind fun G => mixedBranch p (base G) μ_chal μ_table g (B G) b) (some true)).toReal =
        ((f b) true).toReal := by
    simp only [mixed_eq_ind, ← PMF.map_bind]
    exact Figure5FreshGenIND.bit_mass (f b)
  have eq : (π.bind fun G =>
      Figure5FreshPKE.indGame p (base G) μ_chal (Figure5FreshPKE.tester p μ_table g (B G))) =
      PKE.coin.bind fun b => (f b).map (fun v => v == b) := by
    unfold Figure5FreshPKE.indGame
    rw [PMF.bind_comm π]
    simp only [f, PMF.map_bind, PKE.coin]
  unfold mixedAdv
  dsimp only
  rw [accept, accept, eq, PKE.coin, Figure5FreshPKE.fair_score f,
    ← abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2), ← abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2)]
  have norm := (AdaptiveNoise.mass_sum (f false)).tsum_eq
  simp only [tsum_fintype, Fintype.sum_bool, AdaptiveNoise.mass] at norm
  change _ = 2 * (((f false false).toReal + (f true true).toReal) / 2 - 1/2)
  linarith

private theorem conditional (p : Profile) (base replaced : Primitives) (G : Table p)
    (μ_chal μ_table : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (gen : ∀ s, (AlgebraicIetf.ops p replaced).gen (SeededEncryption.bytesEquiv 16 s) = G s)
    (seed : ∀ z, (AlgebraicIetf.ops p replaced).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z)
    (enc : ∀ m, (AlgebraicIetf.ops p replaced).encode m = (AlgebraicIetf.ops p base).encode m) :
    Figure5FreshPKE.indGame p replaced μ_chal (Figure5FreshPKE.tester p μ_table g (B G)) =
      (seeds p base).bind fun s =>
        matrixGame (residueLaw p.d μ_chal) (participant p μ_table g B s G)
          (AlgebraicIetf.ops p base).encode (G s) := by
  change (PKE.coin.bind _) = _
  rw [← Figure5FreshMatrix.seeded_eq_fair]
  erw [Figure5FreshMatrix.seeded_eq_matrix]
  have hs : Figure5FreshMatrix.publicSeeds p replaced = Figure5FreshMatrix.publicSeeds p base :=
    congrArg ((SHAKEMatrix.flat (Bytes 16)).map) (funext seed)
  rw [hs, seeds, PMF.bind_map, funext enc]
  apply congrArg (Figure5FreshMatrix.publicSeeds p base).bind
  funext s
  have h := gen ((SeededEncryption.bytesEquiv 16).symm s)
  simp only [Equiv.apply_symm_apply] at h
  simp only [participant, Function.comp_def, Equiv.apply_symm_apply, h]

private theorem mixed_true_le (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : ListProg p) :
    ((mixedBranch p base μ_chal μ_table g B true) (some true)).toReal ≤
      ((mixedBranch p base μ_chal μ_table g (padded p g B) true) (some true)).toReal := by
  simp only [mixed_eq_ind, Figure5FreshGenIND.bit_mass]
  apply Theorem3PaddedList.bind_le; intro key
  apply Theorem3PaddedList.bind_le; intro t
  apply Theorem3PaddedList.bind_le; intro c
  simp only [Figure5FreshPKE.tester, Figure5OnePadOracle.law, PMF.map_comp,
    Function.comp_def, Option.getD_some]
  apply Theorem3PaddedList.bind_le; intro xs
  by_cases hit : t.2.2.2 ∈ (xs.getD []).take g
  · simp [Hybrid.win, hit, Theorem3PaddedList.contains g (xs.getD []) t.2.2.2 hit]
  · simp [Hybrid.win, hit, PMF.pure_apply]

theorem mixed_le_normal (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) :
    mixedAdv p (law p) (family p base) μ_chal μ_table g (fun G => padded p g (B G)) ≤
      normalBound p base μ_chal μ_table g B := by
  let V := fun G => padded p g (B G)
  let D := seeds p base
  let C := participant p μ_table g V
  let χ := residueLaw p.d μ_chal
  let enc := (AlgebraicIetf.ops p base).encode
  let zero := Vector.replicate p.secBytes (0 : UInt8)
  have eq : mixedAdv p (law p) (family p base) μ_chal μ_table g V =
      2 * |Hybrid.win ((law p).bind fun G => D.bind fun s => matrixGame χ (C s G) enc (G s)) - 1/2| := by
    rw [normalized]
    congr 1; congr 1; congr 1; congr 1; apply congrArg (law p).bind; funext G
    exact conditional p base (family p base G) G μ_chal μ_table g V
      (Figure5FreshGenSource.gen_eq p base G) (Figure5FreshGenSource.matrixSeed_eq p base G)
      (Figure5FreshGenSource.encode_eq p base G)
  rw [eq, PMF.bind_comm (law p) D]
  cases h : p.generator with
  | shake =>
    have ha : p.generator ≠ .aes := by rw [h]; decide
    have tab : law p = SHAKEMatrix.flat (Table p) := by simp [law, h]
    let π := Figure5FreshMatrixOracle.auxiliary p D
    let A := retainSeed π (withOracle p C)
    have chosen : ordinary p base μ_table g V = ⟨_, A⟩ := dif_neg ha
    rw [tab]
    erw [Figure5FreshMatrixOracle.uniform_indCPA_shared]
    change 2 * |Hybrid.win (PKE.indCpaGame χ A enc) - 1/2| ≤ _
    unfold normalBound test
    change _ ≤ (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess (ordinary p base μ_table g V).2 enc true)) +
      8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess (ordinary p base μ_table g V).2 enc true))) / acceptance p
    rw [chosen, acceptance, if_neg ha, div_one]
    erw [Theorem3Direct.normalized_eq]
    have e (b : Bool) := Figure5OnePadOracle.branch_eq p base μ_table g B π b
    change ∀ b, Theorem3Direct.guess A enc b = _ at e
    erw [e true, e false, ← Theorem3Direct.normalized_eq]
    exact Theorem3PaddedList.normalized _ _ _ _ _
  | aes =>
    have tab : law p = Figure5FreshAESOracle.tableLaw p := by simp [law, h]
    let π := auxiliaryLaw p D (Figure5FreshAESOracle.tableLaw p)
    let U := Figure5AESGatedIND.ordinary p h D C zero
    have chosen : ordinary p base μ_table g V = ⟨_, U⟩ := dif_pos h
    rw [tab]
    unfold normalBound test
    change _ ≤ (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess (ordinary p base μ_table g V).2 enc true)) +
      8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess (ordinary p base μ_table g V).2 enc true))) / acceptance p
    rw [chosen, acceptance, if_pos h]
    apply (le_div_iff₀ (Figure5AESCondition.rho_pos p)).mpr
    rw [Figure5AESGatedIND.exact_adv p h χ D C enc zero]
    exact Figure5PaddedGate.normalized χ zero g (Figure5OnePadOracle.lists p μ_table π B)
      (Figure5AESGatedIND.admission p h) (Figure5AESGatedIND.programmed p D C) enc
      (Figure5OnePadOracle.branch_eq p base μ_table g B π)

theorem normal_le_uniform (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    normalBound p base μ_chal μ_table g B ≤ uniformBound p base μ_chal μ_table g B t := by
  let χ := residueLaw p.d μ_chal
  let F := test p base μ_table g B
  apply div_le_div_of_nonneg_right _ (acceptance_pos p).le
  have h := normal_to_uniform p t χ (Theorem3Direct.colTest χ F) (Theorem3Direct.rowTest χ F)
  dsimp only at h ⊢
  rw [div_eq_mul_inv] at h ⊢
  linarith

theorem true_recovery (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    (((law p).bind fun G => mixedBranch p (family p base G) μ_chal μ_table g (B G) true)
      (some true)).toReal ≤ uniformBound p base μ_chal μ_table g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes) := by
  let F := fun b G => mixedBranch p (family p base G) μ_chal μ_table g (padded p g (B G)) b
  have dom := Figure5FreshAverage.bind_le_add (law p)
    (fun G => mixedBranch p (family p base G) μ_chal μ_table g (B G) true) (F true) (some true) 0
    (fun G => by simpa only [add_zero] using mixed_true_le p (family p base G) μ_chal μ_table g (B G))
  rw [add_zero] at dom
  have lo : (((law p).bind (F false)) (some true)).toReal ≤ (g : ℝ) / (2 : ℝ)^(8 * p.secBytes) :=
    Figure5FreshPKE.bind_bounded _ _ _ _ (by positivity)
      (fun G => mixed_dummy p (family p base G) μ_chal μ_table g (padded p g (B G)))
  have gap := (mixed_le_normal p base μ_chal μ_table g B).trans (normal_le_uniform p base μ_chal μ_table g B t)
  change |(((law p).bind (F true)) (some true)).toReal - (((law p).bind (F false)) (some true)).toReal| ≤ _ at gap
  exact dom.trans (by linarith [(abs_le.mp gap).2])

/-- Tight single-user printed bound: Rényi sample count is strictly
`32n + 64 = 1*(16n) + 1*(16n + 64)` (independent of `k, e, d, g`), and the
seed-collision term `(k + e + (if d = 0 then 0 else g)) / 2^{8·seedSEBytes}`
lies linearly outside the Rényi exponent. -/
def bound (p : Profile) (g f d k e : ℕ) (ε : ℝ) : ℝ :=
  let E := e + if d = 0 then 0 else g
  let N := 1 * (16 * p.n) + 1 * (16 * p.n + 64)
  let success := min 1 (ε + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes))
  (success * Real.exp ((N : ℝ) * (ceiling p : ℝ)))^(1 - 1 / NoiseOWGaussian.order p) +
    ((k : ℝ) + E) / (2 : ℝ)^(8 * p.seedSEBytes) +
    searchCorrection p g f d (table4 p) (seedMass p) +
    (if d = 0 then 0 else 1 / (2 : ℝ)^exceptionBits p)

theorem bound_mono (p : Profile) (g f d k e : ℕ) {a b : ℝ} (ha : 0 ≤ a) (h : a ≤ b) :
    bound p g f d k e a ≤ bound p g f d k e b := by
  unfold bound
  apply add_le_add_left
  apply add_le_add_left
  apply add_le_add_left
  apply Real.rpow_le_rpow
  · exact mul_nonneg (le_min zero_le_one (by positivity)) (Real.exp_pos _).le
  · exact mul_le_mul_of_nonneg_right (min_le_min_left _ (add_le_add_left h _)) (Real.exp_pos _).le
  · have hord := NoiseOWGaussian.order_gt_one p
    exact sub_nonneg.mpr ((div_le_one (by linarith)).mpr hord.le)

/-- Single-user (`u = 1, c = 1`) classical Figure 5 IND-CCA reduction to
exact rounded-Gaussian uniform-secret decision LWE, with exact paper Rényi
sample count `s = 32n + 64`, cached simulator budget `E = e + (if d = 0 then 0 else g)`,
and finite 16-bit Table 3 noise inside the reduced list testers. -/
theorem one_att (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let P := signedLaw p
    let B := fun G => Figure5CoeffSimCached.listCached p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      bound p g f d k e (uniformBound p base Q P g B t) := by
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let P := signedLaw p
  let E := e + if d = 0 then 0 else g
  let B := fun G => Figure5CoeffSimCached.listCached p (family p base G) (A G)
  let π := law p
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d = 0 then (0 : ℝ) else 1 / (2 : ℝ)^exceptionBits p
  let src := Figure5FreshGenSource.raw_eq p base 1 1 A
  have legal : Figure5FreshSetup.game π p (family p base) 1 1 A none = 0 := src ▸ ok
  have hsrc : Figure5MixtureSecurity.advantage (Figure5FreshSetup.game π p (family p base) 1 1 A) legal ≤
      Figure5MixtureSecurity.mean π (fun G => rawSuccess p (family p base G) g (B G) + s + j) :=
    Figure5FreshSetup.mixed_source π _ legal _ (fun G ht =>
      Figure5CoeffSimCached.raw_one_cached p (family p base G) (A G) g f d (hg G) (hf G) (hd G) ht)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.mean_add,
    Figure5MixtureSecurity.const_mean, Figure5MixtureSecurity.const_mean] at hsrc
  have hpt (G : Table p) :
      rawSuccess p (family p base G) g (B G) ≤
        transfer p 1 1 (min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)) +
        ((k : ℝ) + E) / (2 : ℝ)^(8 * p.seedSEBytes) := by
    have h1 := raw_to_mixed_branch p (family p base G) g (B G) k E
      (fun pk c => by
        have hb := Figure5CoeffSimCached.listCached_budget p (family p base G) (A G) pk c 1 0 k g d (hk G) (hg G) (hd G)
        simpa [Nat.mul_zero] using hb)
      (fun pk c => by
        have hb := Figure5CoeffSimCached.listCached_budget p (family p base G) (A G) pk c 0 1 e g d (he G) (hg G) (hd G)
        simpa [E, Nat.mul_one] using hb)
    have hle1 : ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal ≤ 1 := by
      simpa using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤)
        ((mixedBranch p (family p base G) Q P g (B G) true).coe_le_one (some true))
    rw [min_eq_right hle1]
    exact h1
  let v := fun G => min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)
  have hv_nn (G : Table p) : 0 ≤ v G := le_min zero_le_one ENNReal.toReal_nonneg
  have hmean := Figure5MixtureSecurity.mean_mono π (fun G _ => hpt G)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hmean
  have hjensen := Figure5FreshJensen.mean_transfer p 1 1 π v hv_nn
  have hmv_nn : 0 ≤ Figure5MixtureSecurity.mean π v := by
    unfold Figure5MixtureSecurity.mean
    exact Finset.sum_nonneg (fun G _ => mul_nonneg ENNReal.toReal_nonneg (hv_nn G))
  have hmv_le : Figure5MixtureSecurity.mean π v ≤
      min 1 (uniformBound p base Q P g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes)) := by
    apply le_min
    · exact (Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_left _ _)).trans_eq
        (Figure5MixtureSecurity.const_mean π 1)
    · have h2 : Figure5MixtureSecurity.mean π v ≤
          Figure5MixtureSecurity.mean π (fun G => ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal) :=
        Figure5MixtureSecurity.mean_mono π (fun G _ => min_le_right 1 _)
      have hest := true_recovery p base Q P g B t
      rw [Figure5FreshSetup.atom_mean] at hest
      exact h2.trans hest
  have htrans := hjensen.trans (Figure5FreshJensen.transfer_mono p 1 1 hmv_nn hmv_le)
  have hub_nn : 0 ≤ uniformBound p base Q P g B t := by
    unfold uniformBound LWEBridge.uniformSecretAdv
    exact div_nonneg (by positivity) (acceptance_pos p).le
  have hprint := Figure5GaussianDivergence.transfer_le_printed p 1 1
    (min 1 (uniformBound p base Q P g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes)))
    (le_min zero_le_one (add_nonneg hub_nn (by positivity)))
  have hcomb := hsrc.trans (add_le_add_left (add_le_add_left (hmean.trans (add_le_add_left (htrans.trans hprint) _)) s) j)
  change 2 * |((rawGame p base 1 1 A) (some true)).toReal - 1/2| ≤ _
  rw [src]
  unfold bound
  exact hcomb

/-- Tight single-user classical Figure 5 IND-CCA theorem for an interactive
adversary with explicit `Gen` oracle access (`Player p 1`, exact same source
game and hypotheses as `Figure5ClassicalGen.one`). -/
theorem one (p : Profile) (base : Primitives) (A : Figure5ClassicalGen.Player p 1)
    (g f d k e t : ℕ) (caps : Figure5ClassicalGen.Caps A g f d k e)
    (ok : Figure5ClassicalGen.game p base 1 1 A none = 0) :
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let P := signedLaw p
    let B := fun G => Figure5CoeffSimCached.listCached p (family p base G) (Figure5ClassicalGen.attacker A G)
    Figure5MixtureSecurity.advantage (Figure5ClassicalGen.game p base 1 1 A) ok ≤
      bound p g f d k e (uniformBound p base Q P g B t) :=
  one_att p base (Figure5ClassicalGen.attacker A) g f d k e t
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.hash pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.keyRow pk))
    (fun G pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.encRow pk)) ok

/-- Strictly finite-coin variant: even the `7` hybrid LWE columns/rows inside
the two reduced LWE distinguishers use 330-bit finite draws (`finite p`), while
the LWE challenger uses exact rounded-Gaussian noise (`gaussian p`) and the
adversary's list simulator uses exact 16-bit Table 3 noise (`signedLaw p`).
The finite-approximation loss is `(32n + 64) / 2^320` plus the LWE hybrid
term, with ZERO dependence on `k, e, d, g`. -/
def finiteUniformBound (p : Profile) (base : Primitives) (g : ℕ)
    (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d (Figure5OneFinite.finite p)
  let ψ := ringLaw p (residueLaw p.d (Figure5OneFinite.gaussian p))
  let F := test p base (signedLaw p) g B
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  (8 * LWEBridge.uniformSecretAdv ψ (selector p t) C +
   8 * LWEBridge.uniformSecretAdv ψ (selector p t) R + 16 / (2 : ℝ)^t +
   8 * ((2 * p.n + t : ℕ) + (2 * p.n + 8 + t : ℕ) : ℝ) / (2 : ℝ)^320) / acceptance p +
  (Figure5FiniteGaussian320.coefficientBudget p 1 1 : ℝ) / (2 : ℝ)^320

private theorem mixed_challenger_finite_gap (p : Profile) (base : Primitives)
    (g : ℕ) (B : ListProg p) (b : Bool) (v : Option Bool) :
    |((mixedBranch p base (Figure5OneFinite.gaussian p) (signedLaw p) g B b) v).toReal -
      ((mixedBranch p base (Figure5OneFinite.finite p) (signedLaw p) g B b) v).toReal| ≤
      (Figure5FiniteGaussian320.coefficientBudget p 1 1 : ℝ) / (2 : ℝ)^320 := by
  have cost : (Figure5FiniteGaussian320.coefficientBudget p 1 1 : ℝ) / (2 : ℝ)^320 =
      Fintype.card (slots p.n .key) * ((1 : ℝ) / 2^320) +
      Fintype.card (slots p.n .enc) * ((1 : ℝ) / 2^320) := by
    simp only [slots, SampleBudget.card_key, SampleBudget.card_enc,
      Figure5FiniteGaussian320.coefficientBudget]
    push_cast; ring
  rw [cost]
  unfold mixedBranch
  apply Figure5OneFinite.bind_step _ _ _ _ _ _ _ (Figure5OneFinite.block_gap p .key _ _)
  intro x
  exact Figure5OneFinite.block_gap p .enc _ _

theorem one_finite (p : Profile) (base : Primitives) (A : Figure5ClassicalGen.Player p 1)
    (g f d k e t : ℕ) (caps : Figure5ClassicalGen.Caps A g f d k e)
    (ok : Figure5ClassicalGen.game p base 1 1 A none = 0) :
    let B := fun G => Figure5CoeffSimCached.listCached p (family p base G) (Figure5ClassicalGen.attacker A G)
    Figure5MixtureSecurity.advantage (Figure5ClassicalGen.game p base 1 1 A) ok ≤
      bound p g f d k e (finiteUniformBound p base g B t) := by
  let Q := Figure5OneFinite.gaussian p
  let F₀ := Figure5OneFinite.finite p
  let P := signedLaw p
  let E := e + if d = 0 then 0 else g
  let B := fun G => Figure5CoeffSimCached.listCached p (family p base G) (Figure5ClassicalGen.attacker A G)
  let π := law p
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d = 0 then (0 : ℝ) else 1 / (2 : ℝ)^exceptionBits p
  let err := (Figure5FiniteGaussian320.coefficientBudget p 1 1 : ℝ) / (2 : ℝ)^320
  have hshift := Figure5FreshAverage.bind_gap π
    (fun G => mixedBranch p (family p base G) Q P g (B G) true)
    (fun G => mixedBranch p (family p base G) F₀ P g (B G) true)
    (some true) err (fun G => mixed_challenger_finite_gap p (family p base G) g (B G) true (some true))
  have hfin := true_recovery p base F₀ P g B t
  have hchal : uniformBound p base F₀ P g B t ≤
      finiteUniformBound p base g B t - err := by
    unfold uniformBound finiteUniformBound err
    have hcol := Figure5OneFiniteLWE.uniform_adv_le p (selector p t)
      (LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest (residueLaw p.d F₀) (test p base P g B)))
    have hrow := Figure5OneFiniteLWE.uniform_adv_le p (selector p t)
      (LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest (residueLaw p.d F₀) (test p base P g B)))
    rw [add_sub_cancel_right]
    apply div_le_div_of_nonneg_right _ (acceptance_pos p).le
    push_cast at hcol hrow ⊢
    apply (add_le_add (add_le_add (mul_le_mul_of_nonneg_left hcol (by norm_num : (0:ℝ) ≤ 8))
      (mul_le_mul_of_nonneg_left hrow (by norm_num : (0:ℝ) ≤ 8))) (le_refl _)).trans_eq
    ring
  have hest : ((π.bind fun G => mixedBranch p (family p base G) Q P g (B G) true)
      (some true)).toReal ≤ finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes) := by
    linarith only [(abs_le.mp hshift).2, hfin, hchal]
  let src := Figure5FreshGenSource.raw_eq p base 1 1 (Figure5ClassicalGen.attacker A)
  have legal : Figure5FreshSetup.game π p (family p base) 1 1 (Figure5ClassicalGen.attacker A) none = 0 := src ▸ ok
  have hsrc : Figure5MixtureSecurity.advantage
      (Figure5FreshSetup.game π p (family p base) 1 1 (Figure5ClassicalGen.attacker A)) legal ≤
      Figure5MixtureSecurity.mean π (fun G => rawSuccess p (family p base G) g (B G) + s + j) :=
    Figure5FreshSetup.mixed_source π _ legal _ (fun G ht =>
      Figure5CoeffSimCached.raw_one_cached p (family p base G) (Figure5ClassicalGen.attacker A G) g f d
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk))
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.hash pk))
        (fun pk => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk)) ht)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.mean_add,
    Figure5MixtureSecurity.const_mean, Figure5MixtureSecurity.const_mean] at hsrc
  have hpt (G : Table p) :
      rawSuccess p (family p base G) g (B G) ≤
        transfer p 1 1 (min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)) +
        ((k : ℝ) + E) / (2 : ℝ)^(8 * p.seedSEBytes) := by
    have h1 := raw_to_mixed_branch p (family p base G) g (B G) k E
      (fun pk c => by
        have hb := Figure5CoeffSimCached.listCached_budget p (family p base G)
          (Figure5ClassicalGen.attacker A G) pk c 1 0 k g d
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.keyRow pk'))
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk'))
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk'))
        simpa [Nat.mul_zero] using hb)
      (fun pk c => by
        have hb := Figure5CoeffSimCached.listCached_budget p (family p base G)
          (Figure5ClassicalGen.attacker A G) pk c 0 1 e g d
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.encRow pk'))
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.digest pk'))
          (fun pk' => Figure5ClassicalGen.original_budget p G _ _ _ (caps.decap pk'))
        simpa [E, Nat.mul_one] using hb)
    have hle1 : ((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal ≤ 1 := by
      simpa using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤)
        ((mixedBranch p (family p base G) Q P g (B G) true).coe_le_one (some true))
    rw [min_eq_right hle1]
    exact h1
  let v := fun G => min 1 (((mixedBranch p (family p base G) Q P g (B G) true) (some true)).toReal)
  have hv_nn (G : Table p) : 0 ≤ v G := le_min zero_le_one ENNReal.toReal_nonneg
  have hmean := Figure5MixtureSecurity.mean_mono π (fun G _ => hpt G)
  rw [Figure5MixtureSecurity.mean_add, Figure5MixtureSecurity.const_mean] at hmean
  have hjensen := Figure5FreshJensen.mean_transfer p 1 1 π v hv_nn
  have hmv_nn : 0 ≤ Figure5MixtureSecurity.mean π v := by
    unfold Figure5MixtureSecurity.mean
    exact Finset.sum_nonneg (fun G _ => mul_nonneg ENNReal.toReal_nonneg (hv_nn G))
  have hmv_le : Figure5MixtureSecurity.mean π v ≤
      min 1 (finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes)) := by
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
    (min 1 (finiteUniformBound p base g B t + (g : ℝ) / (2 : ℝ)^(8 * p.secBytes)))
    (le_min zero_le_one (add_nonneg hfb_nn (by positivity)))
  have hcomb := hsrc.trans (add_le_add_left (add_le_add_left (hmean.trans (add_le_add_left (htrans.trans hprint) _)) s) j)
  change 2 * |((rawGame p base 1 1 (Figure5ClassicalGen.attacker A)) (some true)).toReal - 1/2| ≤ _
  rw [src]
  unfold bound
  exact hcomb

end
end Frodo.Security.Figure5TightOneCCA
