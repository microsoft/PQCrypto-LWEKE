import SecurityProofs.Quantum.Tagged.CPAFoundation
import SecurityProofs.Quantum.Tagged.CPAJoint
import SecurityProofs.Quantum.Tagged.CPAMonitor
import SecurityProofs.Quantum.Tagged.Blind
import SecurityProofs.Quantum.Tagged.CPABound
import SecurityProofs.Quantum.Tagged.CPASalted
import SecurityProofs.Quantum.Tagged.CPAMatrix
import SecurityProofs.Quantum.Tagged.CPAMatrixBound
import SecurityProofs.Quantum.Tagged.Adaptive
import SecurityProofs.Quantum.Tagged.AdaptiveTape
import SecurityProofs.Quantum.Tagged.AdaptiveFinal
import SecurityProofs.Quantum.Tagged.AdaptiveProgramming
import SecurityProofs.Quantum.Tagged.AdaptiveGame
import SecurityProofs.Quantum.Tagged.FinalQuery
import SecurityProofs.Quantum.Tagged.AdaptiveMonitor
import SecurityProofs.Quantum.Tagged.AdaptiveBound
import SecurityProofs.Quantum.Tagged.SimReply
import SecurityProofs.Quantum.Tagged.ExactScheme
import FrodoPaperTheorems
import SecurityProofs.Claims.Correctness
import SecurityProofs.Claims.PKE
import SecurityProofs.Claims.AppendixC
import SecurityProofs.Claims.Classical
import SecurityProofs.Claims.Quantum
import SecurityProofs.Claims.Lattice
import SecurityProofs.Claims.Additional
import SecurityProofs.Claims.GHS
import SecurityProofs.GHSFrodo.Audit
import Lean.Util.CollectAxioms
import Lean.Elab.Command

/-! Replaying the default target checks every public proof in the security namespace.
Any new axiom (including sorryAx) reachable from one of these proofs fails the build. -/
set_option maxHeartbeats 0 in
open Lean in
run_cmd do
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let required := #[
    ``Frodo.Security.QuantumTagged.CPA.theoremtwo_cpa,
    ``Frodo.Security.QuantumTagged.CPA.theoremtwo_salted_eq4,
    ``Frodo.Security.QuantumTagged.actual_encapsulation,
    ``Frodo.Security.QuantumTagged.actual_decapsulation,
    ``Frodo.Security.Tagged.SimReply.legalNode_score,
    ``Frodo.Security.QuantumTagged.CPA.Matrix.theoremtwo_matrix,
    ``Frodo.Security.Tagged.Adaptive.game_gap_by_honestHit,
    -- Theorem 1
    ``Frodo.Security.Paper.Theorem1.one, ``Frodo.Security.Paper.Theorem1.one_finite,
    ``Frodo.Security.Paper.Theorem1.many, ``Frodo.Security.Paper.Theorem1.many_finite,
    ``Frodo.Security.Paper.Theorem1.tight_eq3_distribution_switch,
    ``Frodo.Security.Paper.Theorem1.tight_eq3_same_law,
    ``Frodo.Security.Paper.Theorem1.indCPA_eq_realMulti,
    ``Frodo.Security.Paper.Theorem1.tight_frodo_cca_same_law_matrix_lwe,
    ``Frodo.Security.Paper.Theorem1.tight_frodo_cca_eq3_matrix_lwe,
    ``Frodo.Security.Paper.Theorem1.tight_frodo_cca_profile_uniform_secret,
    -- Theorem 2
    ``Frodo.Security.Paper.Theorem2.one_to_lwe,
    ``Frodo.Security.Paper.Theorem2.multi_ext_to_lwe,
    ``Frodo.Security.Paper.Theorem2.multi_ext_to_lwe_sum,
    ``Frodo.Security.Paper.Theorem2.multi_parallel_cpa_bound,
    ``Frodo.Security.Paper.Theorem2.multi_parallel_cpa_salted_eq4,
    ``Frodo.Security.Paper.Theorem2.multi_parallel_monitor_to_matrix_lwe,
    ``Frodo.Security.Paper.Theorem2.multi_parallel_monitor_to_uniform_secret_lwe,
    ``Frodo.Security.Paper.Theorem2.fair_limited_tester,
    -- Theorem 3
    ``Frodo.Security.Paper.Theorem3.ordinary_bound,
    ``Frodo.Security.Paper.Theorem3.normalized_matrix_bound,
    ``Frodo.Security.Paper.Theorem3.adaptive_matrix_bound,
    ``Frodo.Security.Paper.Theorem3.normalized_single_secret_bound,
    ``Frodo.Security.Paper.Theorem3.frodo_multiuser_uniform_secret,
    ``Frodo.Security.Paper.Theorem3.adaptive_frodo_uniform_secret,
    -- Theorem 4
    ``Frodo.Security.Paper.Theorem4.counted_theorem4,
    ``Frodo.Security.Paper.Theorem4.circuit_theorem4,
    -- Theorem 5 & Remarks 3–4
    ``Frodo.Security.Paper.Theorem5.certified_closed_decoder,
    ``Frodo.Security.Paper.Theorem5.certified_bit_time_decoder,
    ``Frodo.Security.Paper.Theorem5.theorem5_remark3_fixed_width_dgs,
    ``Frodo.Security.Paper.Remark3.remark3_single_tv,
    ``Frodo.Security.Paper.Remark3.remark3_single_8eps,
    ``Frodo.Security.Paper.Remark3.remark3_adaptive_oracle,
    ``Frodo.Security.Paper.Remark3.remark3_adaptive_8eps,
    ``Frodo.Security.Paper.Remark4.radius_fraction,
    -- Section 7.3 (all 13 additional KEM properties)
    ``Frodo.Security.Paper.Section73.frodoPKE_ano_cpa_matrix,
    ``Frodo.Security.Paper.Section73.frodoPKE_ano_cpa_single_secret,
    ``Frodo.Security.Paper.Section73.frodoPKE_ano_cpa_uniform_secret,
    ``Frodo.Security.Paper.Section73.saltedFO_ano_cca,
    -- Supplemental: VCVio-style pre-challenge decapsulation (not a paper export)
    ``Frodo.Security.Section73.Anonymity.TwoPhase.saltedFO_ano_cca_two_phase,
    ``Frodo.Security.OWPCVABridge.merged_explicit_eq,
    ``Frodo.Security.OWPCVABridge.merged_st_eq_candidate,
    ``Frodo.Security.OWPCVABridge.Front.merged_eq_experiment,
    ``Frodo.Security.OWPCVABridge.Obstruction.card_le_budget,
    ``Frodo.Security.Paper.Section73.scfr_cca_bound,
    ``Frodo.Security.Paper.Section73.mal_bind_k_ct,
    ``Frodo.Security.Paper.Section73.leak_bind_k_ct,
    ``Frodo.Security.Paper.Section73.leak_bind_k_pk_ct,
    ``Frodo.Security.Paper.Section73.leak_bind_k_pk,
    ``Frodo.Security.Paper.Section73.leak_bind_k_ct_pk,
    ``Frodo.Security.Paper.Section73.hon_bind_ct_pk_attack,
    ``Frodo.Security.Paper.Section73.leak_bind_ct_pk_attack,
    ``Frodo.Security.Paper.Section73.mal_bind_ct_pk_attack,
    ``Frodo.Security.Paper.Section73.hon_bind_ct_k_attack,
    ``Frodo.Security.Paper.Section73.leak_bind_ct_k_attack,
    ``Frodo.Security.Paper.Section73.mal_bind_ct_k_attack,
    ``Frodo.Security.Paper.Section73.mal_bind_k_pk_attack,
    -- Lazy-ROM & explicit reduction complexity certificates
    ``Frodo.Security.Paper.Complexity.lazy_eq_full_table,
    ``Frodo.Security.Paper.Complexity.theorem1_multi_cached_work,
    ``Frodo.Security.Paper.Complexity.theorem1_lazy_gen_complexity,
    ``Frodo.Security.Paper.Complexity.lemma2_reduction_complexity,
    ``Frodo.Security.Paper.Complexity.lemma4_tight_reduction_complexity,
    ``Frodo.Security.Paper.Complexity.simulateMultiUserPKE_spec,
    ``Frodo.Security.Paper.Complexity.theorem3_4_multiuser_complexity,
    -- Lemmas 1–4 & quantum counterexample
    ``Frodo.Security.Decoding.lemma1,
    ``Frodo.Security.Lemma2.owPCA_le, ``Frodo.Security.Lemma2.exists_paper_bound_salted,
    ``Frodo.Security.Lemma2Model.lemma2_counterexample,
    ``Frodo.Security.Renyi.lemma3, ``Frodo.Security.NoiseTape.experiment_substitution,
    ``Frodo.Security.Lemma4.exists_multiuser_owPCA, ``Frodo.Security.Lemma4.multiuser_to_base_IND,
    ``Frodo.Security.Lemma4Tight.tight_multiuser_owPCA, ``Frodo.Security.Lemma4Tight.tight_multiuser_base_IND,
    ``Frodo.Security.QuantumFinalQueryBudget.literal_budget_fails]
  for name in required do
    unless (← getConstInfo name).isTheorem do
      throwError "expected a theorem at {name}"
  let env ← getEnv
  let mut count : Nat := 0
  for (name, info) in env.constants.toList do
    if (`Frodo.Security).isPrefixOf name && info.isTheorem then
      for ax in (← Lean.collectAxioms name) do
        unless allowed.contains ax do
          throwError "unexpected axiom {ax} in {name}"
      count := count + 1
  logInfo m!"Checked transitive axioms of {count} Frodo.Security theorems."
