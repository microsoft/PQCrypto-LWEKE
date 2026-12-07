import SecurityProofs.Classical.Figure5.ClassicalGenCCA
import SecurityProofs.Classical.Figure5.TightOneCCA
import SecurityProofs.Classical.Figure5.TightMultiCCA
import SecurityProofs.AppendixC.Theorem1TightEq3
import SecurityProofs.AppendixC.Theorem1TightFrodo
import SecurityProofs.Quantum.MultiLimitedTester
import SecurityProofs.Quantum.Figure5.SingleUserLWE
import SecurityProofs.Quantum.Figure5.MultiParallelCPA
import SecurityProofs.Quantum.Figure5.MultiUserLWE
import SecurityProofs.PKE.Theorem3RectangularLWE
import SecurityProofs.PKE.Theorem3MultiUser
import SecurityProofs.PKE.Theorem4ReductionWork
import SecurityProofs.PKE.Theorem4BitReduction
import SecurityProofs.Lattice.DecisionOracle.ClosedDecoder
import SecurityProofs.Lattice.Remark3DGS
import SecurityProofs.Lattice.Theorem5EndToEnd
import SecurityProofs.Additional.RobustnessBinding
import SecurityProofs.Additional.Anonymity
import SecurityProofs.Shared.ReductionComplexity

/-! # Security reductions for ePrint 2025/1861

Import this module to inspect all verified FrodoKEM results together: the five main
theorems, Remarks 3 and 4, all 13 Section 7.3 additional KEM properties (anonymity,
robustness, and positive/negative binding), and explicit lazy-ROM and reduction
complexity certificates. Each exported name resolves to the theorem proving the claim.
The claim ledger records the conventions for advantages, admissible games, and costs.
-/
namespace Frodo.Security.Paper

/-! Classical Figure 5 IND-CCA to decision LWE and unconditional tight
multi-user Equation (3):
- `one`, `one_finite`: single-user (`u = 1, c = 1`) concrete Figure 5 with exact
  paper Rényi `s = 32n + 64`, cached decaps, and padded `8 + 8` uniform-secret LWE.
- `many`, `many_finite`: multi-user (`u, c ≥ 1`) concrete Figure 5 across all 12
  profiles with exact paper Rényi `s = 32n + 64`, cached decaps (`d*g → g`), and
  padded `8 + 8` uniform-secret LWE.
- `tight_eq3_distribution_switch`, `tight_eq3_same_law`: unconditional tight
  multi-user Equation (3) for key-tagged salted FO (`U_tag[ST[PKE_X, G], F]`,
  GHS25 Fig. 13) with ZERO `u · c` loss on `IND_{c, u}-CPA(PKE_Q)`.
- `tight_frodo_cca_same_law_matrix_lwe`, `tight_frodo_cca_eq3_matrix_lwe`,
  `tight_frodo_cca_profile_uniform_secret`: end-to-end composition of `Theorem1TightEq3`
  with `Theorem3MultiUser` on concrete algebraic `FrodoPKE` across all 12 profiles
  with ZERO `u · c` loss to multi-instance matrix LWE (and sharp `32u + 32uc`
  uniform-secret LWE). -/
namespace Theorem1
export Figure5TightOneCCA (one one_finite)
export Figure5TightMultiCCA (many many_finite)
export Theorem1TightEq3 (tight_eq3_distribution_switch tight_eq3_same_law)
export Theorem1TightFrodo (indCPA_eq_realMulti tight_frodo_cca_same_law_matrix_lwe
  tight_frodo_cca_eq3_matrix_lwe tight_frodo_cca_profile_uniform_secret)
end Theorem1

/-! Adaptive quantum Figure 5 IND-CCA and tight depth-sensitive Eq. (4) CPA:
- `one_to_lwe`: single-user end-to-end coherent `G₁, G₂, F, Gen, 0x5F, 0x96`
  quantum IND-CCA → uniform-secret rounded-Gaussian decision-LWE (`s = 32n + 64`).
- `multi_ext_to_lwe`, `multi_ext_to_lwe_sum`: multi-user (`u, c ≥ 1`) end-to-end
  coherent `G₁, G₂, F, Gen, 0x5F, 0x96` quantum IND-CCA → uniform-secret
  rounded-Gaussian decision-LWE across all 12 profiles, closing all 4 remaining
  multi-user gaps between Theorem 2 and Theorems 3–4.
- `multi_parallel_cpa_bound`, `multi_parallel_cpa_salted_eq4`,
  `multi_parallel_monitor_to_matrix_lwe`, `multi_parallel_monitor_to_uniform_secret_lwe`:
  tight multi-user, multi-challenge depth-sensitive Equation (4) (ZERO `u · c`
  multiplier, exact depth `d`, total queries `Q`, salt-multiplicity tail, and
  end-to-end composition with Multi-User Theorem 3 + Theorem 4).
- `fair_limited_tester`, `completed_random_tester`: randomized seeded PKE tester. -/
namespace Theorem2
export Figure5QuantumSingleUser (one_to_lwe)
export Figure5QuantumMultiUser (multi_ext_to_lwe multi_ext_to_lwe_sum)
export Figure5MultiParallelCPA (multi_parallel_cpa_bound multi_parallel_cpa_salted_eq4
  multi_parallel_monitor_to_matrix_lwe multi_parallel_monitor_to_uniform_secret_lwe)
export QuantumMultiSecurity (fair_limited_tester completed_random_tester)
end Theorem2

/-! Random-design PKE IND-CPA to decision LWE:
- `ordinary_bound`: single-challenge rectangular bound (`2nb · ε_col + 2mb · ε_row`).
- `event_gap_matrix`, `normalized_matrix_bound`, `adaptive_matrix_bound`:
  tight multi-user, multi-challenge (both batch and fully adaptive interactive
  `IND_{c, u}-CPA`) → multi-instance matrix decision-LWE with ZERO `u`/`c` loss.
- `event_gap_single_secret`, `normalized_single_secret_bound`,
  `frodo_multiuser_uniform_secret`, `adaptive_frodo_uniform_secret`:
  sharp single-secret normal-form and uniform-secret (Theorem 4) decision-LWE
  (`16u · ε_col + 16uc · ε_row`, saving a full factor of `c` on public keys). -/
namespace Theorem3
export PKE.Rectangular (ordinary_bound)
export Theorem3MultiUser (event_gap_matrix normalized_matrix_bound adaptive_matrix_bound
  event_gap_single_secret normalized_single_secret_bound
  frodo_multiuser_uniform_secret_event frodo_multiuser_uniform_secret adaptive_frodo_uniform_secret)
end Theorem3

/-! Normal-form to uniform-secret decision LWE over a power-of-two modulus:
both the printed additive-loss pivot reduction on m+n+k samples and the
four-times-loss Boolean preprocessing circuit on m+n samples. -/
namespace Theorem4
export NormalForm.PivotWork (counted_theorem4)
export NormalForm.BitCircuit (circuit_theorem4)
end Theorem4

/-! Rounded decision LWE and dual discrete-Gaussian sampling to lattice
decoding:
- `certified_closed_decoder`: finite closed-radius opaque-oracle decoder.
- `certified_bit_time_decoder`: unified end-to-end polynomial bit-time Theorem 5
  combining grid square root, scalar Gaussian table compilation, online draws,
  register controller, LWE row bit-circuits, and terminal inner/outer verification.
- `theorem5_remark3_fixed_width_dgs`: adaptive composition with Remark 3 fixed-width
  coset DGS simulation (`≤ 8 N ε` TV distance).
- `full_radius`: analytical real-lattice theorem. -/
namespace Theorem5
export Lattice.BDDOpaque (certified_closed_decoder)
export Lattice.Theorem5EndToEnd (certified_bit_time_decoder theorem5_remark3_fixed_width_dgs)
export Lattice.BDDFullRadius (full_radius)
end Theorem5

/-! Remark 3 (`[Pei10, Theorem 3.1]`): fixed-width coset DGS simulation up to
`2ε/(1+ε) ≤ 8ε` single-query TV distance and `8 N ε` adaptive `BDDwDGS` oracle
replacement across `N` adaptive queries. -/
namespace Remark3
export Lattice.BDDRemark3 (remark3_pointwise_ratio remark3_single_tv remark3_single_8eps
  remark3_adaptive_oracle remark3_adaptive_8eps)
end Remark3

namespace Remark4
open Lattice.BDDOHCP

/-- In the fractional-loss range of Remark 4, one constant C works for every
choice of the scale parameters of the decoding radius. -/
theorem radius_fraction (δ : ℝ) (hδ : 0 < δ) (hlt : δ < 1) :
    ∃ C : ℝ, 1 < C ∧ ∀ α q r : ℝ, radius C α q r = (1 - δ) * α * q / r := by
  have pos : 0 < δ * (2 - δ) := mul_pos hδ (by linarith)
  have below_one : δ * (2 - δ) < 1 := by nlinarith [sq_pos_of_pos (sub_pos.mpr hlt)]
  let w := Real.sqrt (δ * (2 - δ))
  have w_pos : 0 < w := Real.sqrt_pos.2 pos
  have w_sq : w ^ 2 = δ * (2 - δ) := Real.sq_sqrt pos.le
  have w_lt_one : w < 1 := by nlinarith
  refine ⟨1 / w, (lt_div_iff₀ w_pos).mpr (by linarith), ?_⟩
  intro α q r
  have inv_sq : 1 / (1 / w)^2 = δ * (2 - δ) := by simpa [one_div, inv_pow] using w_sq
  have radicand : 1 - δ * (2 - δ) = (1 - δ)^2 := by ring
  rw [radius, inv_sq, radicand, Real.sqrt_sq (sub_nonneg.mpr hlt.le)]
end Remark4

/-! Section 7.3 additional KEM properties (all 13 claims):
- Anonymity: `FrodoPKE ANO-CPA` → LWE (`frodoPKE_ano_cpa_*`) and adaptive
  `eFrodoKEM`/`FrodoKEM ANO-CCA` → base PKE `ANO-CPA` + `IND-CPA` (`saltedFO_ano_cca`).
- Robustness: `eFrodoKEM`/`FrodoKEM SCFR-CCA` (`scfr_cca_bound`).
- Positive binding (`[CDM24]`): `MAL-BIND-K-CT`, `LEAK-BIND-K-CT`, `LEAK-BIND-K,PK-CT`,
  `LEAK-BIND-K-PK`, and `LEAK-BIND-K,CT-PK`.
- Negative binding counterexamples (`[CDM24]`): explicit attacks violating
  `HON/LEAK/MAL-BIND-CT-PK`, `HON/LEAK/MAL-BIND-CT-K`, and `MAL-BIND-K-PK`. -/
namespace Section73
export Section73.Anonymity (frodoPKE_ano_cpa_matrix frodoPKE_ano_cpa_single_secret
  frodoPKE_ano_cpa_uniform_secret saltedFO_ano_cca)
export Section73.RobustnessBinding (scfr_cca_bound mal_bind_k_ct leak_bind_k_ct
  leak_bind_k_pk_ct leak_bind_k_pk leak_bind_k_ct_pk
  hon_bind_ct_pk_attack leak_bind_ct_pk_attack mal_bind_ct_pk_attack
  hon_bind_ct_k_attack leak_bind_ct_k_attack mal_bind_ct_k_attack mal_bind_k_pk_attack)
end Section73

/-! Explicit lazy-ROM table equivalence and reduction complexity certificates for
Theorems 1 & 3 and Lemmas 2 & 4. -/
namespace Complexity
export ReductionComplexity (lazy_eq_full_table theorem1_multi_cached_work
  theorem1_lazy_gen_complexity lemma2_reduction_complexity lemma4_tight_reduction_complexity
  simulateMultiUserPKE_spec theorem3_4_multiuser_complexity)
end Complexity

end Frodo.Security.Paper
