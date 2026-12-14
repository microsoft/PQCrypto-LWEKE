import SecurityProofs.Claims.Audit
import SecurityProofs.Claims.GHSQuantum
import SecurityProofs.GHS.Classical
import SecurityProofs.GHS.SelectedError
import SecurityProofs.GHS.Printed
import SecurityProofs.GHS.BoundedComposition
import SecurityProofs.GHS.PointComposition
import SecurityProofs.GHS.EarlierDecapsulation
import SecurityProofs.GHS.Theorem7Counterexample
import SecurityProofs.GHS.FinalHash

/-! # GHS25 security reductions

The numbers below follow the published paper. Theorem 5 handles explicit
rejection, Theorem 6 the quantum CPA reduction, and Theorems 7 and 8 the
classical transforms. The simulation assumptions appear in the statements.

The axiom audit includes private lemmas and definitions in the supporting
modules. The Frodo-specific results have their own GHSFrodo.Audit entry. -/

set_option maxHeartbeats 0 in
open Lean Frodo.Security Frodo.Security.GHS Frodo.Security.QuantumPuncture in
run_cmd do
  let required := #[
    -- Theorem 5. Explicit rejection and the failure term.
    ``GHS5.theorem5_absorbed_user, ``GHS5.theorem5_correctness_user, ``GHS5.theorem5_correctness,
    ``GHS5.theorem5_user, ``GHS5.theorem5, ``GHS5.joint_bound_user, ``GHS5.joint_bound,
    ``GHS5.joint_general_user, ``GHS5.joint_general, ``GHS5.general_user, ``GHS5.general,
    ``GHS5.failure_screen, ``GHS5.failure_sum, ``GHS5.Tree.joint_erase, ``GHS5.Tree.real_eq,
    ``GHS5.FFP.solver_eq, ``GHS5.FFP.solver_avoids, ``GHS5.Adversary.toCPA_layers,
    ``GHS5.Adversary.screen_layers, ``GHS5.seeded_eq, ``GHS5.Work.worst_case, ``GHS5.Work.paper,
    ``GHS5.Work.separate_costs, ``GHS5.Work.one_challenge,

    -- Theorem 6. Adaptive IND-CPA and the reversible reductions.
    ``Rewind.Online.Adversary.reads, ``Rewind.Online.Adversary.adaptive,
    ``Rewind.Online.Adversary.sequential, ``Rewind.Online.Adversary.adaptive_seeded,
    ``Rewind.Online.Adversary.work, ``Rewind.Public.Work.visits_steps, ``Rewind.Public.Work.worst_case,
    ``Rewind.Endpoints.rates,
    ``Rewind.Flag.amplified_find, ``Rewind.occupancy_mean, ``Rewind.duplicate_mean,

    -- Theorems 5 and 6. Composition with the same CPA adversary.
    ``GHS5.composed_correctness_user, ``GHS5.composed_correctness, ``GHS5.composed_user,
    ``GHS5.composed, ``GHS5.cpa_rewind, ``GHS5.CPA.run_live, ``GHS5.CPA.common_schedule,
    ``GHS5.Compile.build_play, ``GHS5.Compile.online_trial, ``GHS5.Compile.compile_cpa,

    -- Theorem 7. Plaintext checks, key generation and the single-challenge case.
    ``Theorem7.bounded_keygen, ``Theorem7.bounded_paper, ``Theorem7.bounded_one_per_user,
    ``Theorem7.correctness, ``Theorem7.exists_base_adversary, ``Theorem7.one_challenge,
    ``Theorem7.watch_bound, ``Theorem7.paired_score_bound, ``Theorem7.paired_bound,
    ``Theorem7.paired_budget, ``Theorem7.paired_congr, ``Theorem7.Pair.bound,
    ``Theorem7.Pair.matched, ``Theorem7.Swap.exchange, ``Theorem7.probe_score,
    ``Theorem7.probe_hit, ``Theorem7.probe_dummy, ``Theorem7.counted_eq, ``Theorem7.test_draw,
    ``Theorem7.afterScan_keygen, ``Theorem7.KeygenCalls.budget,
    ``Theorem7.KeygenCalls.serve_requests, ``Theorem7.Pair.scan_budget,
    ``Theorem7.Pair.countedScan_correct, ``Theorem7.Pair.scan_correct,
    ``Theorem7.preprocessing_bound, ``Theorem7.per_user, ``Theorem7.per_user_direct,
    ``Theorem7.paper_bound, ``Theorem7.point_bound, ``Theorem7.joint_play,
    ``Theorem7.public_reduction, ``Theorem7.online_bound, ``Theorem7.one_per_user,
    ``LocalSalt.slots_bound, ``Theorem7Counterexample.external_budget_fails,

    -- Theorem 8. Query budgets, batch correctness and the two compositions.
    ``Theorem8.direct_to_indCPA, ``Theorem8.bounded_to_indCPA, ``Theorem8.fixed_budget,
    ``Theorem8.printed_same_budget, ``Theorem8.printed_with_budget, ``Theorem8.printed,
    ``Theorem8.correctness, ``Theorem8.cca_touch, ``Theorem8.Duplicate.improve_stopped,
    ``Theorem8.point_to_indCPA, ``Theorem8.exists_point_owPCA, ``Theorem8.one_challenge,
    ``Theorem8.extractor_budget, ``Theorem8.extraction, ``Theorem8.extraction_to_indCPA,
    ``Theorem8.combined_budget, ``Theorem8.repaired, ``Theorem8.correction_eq_zero_iff,
    ``Theorem8.batch_bound, ``Theorem8.printed_of_batch, ``Theorem8.residual_cutoff,
    ``Theorem8.Duplicate.improve_disjoint, ``Theorem8.SelectedError.selection_gap,
    ``Theorem8.Blind.game, ``Theorem8.collision_control, ``Theorem8.Duplicate.trials_bound,
    ``Theorem8.Duplicate.improve_skip, ``Theorem8.guess_free, ``Theorem8.mix_game,
    ``Theorem8.solverLimit_le, ``Theorem8.simultaneous, ``Theorem8.keyCollision_le,
    ``Theorem8.paper_bound, ``Theorem8.simultaneous_to_indCPA, ``Theorem8.Earlier.bias,
    ``Extract.touchScore_le_watch, ``Survival.trace_bound, ``Survival.disjoint,
    ``Survival.batch_le, ``Survival.batch_le_worst, ``indCCA_to_indCPA,

    -- Final hash inputs in GHS Figure 7 and Frodo Figure 5.
    ``FinalHash.ghs, ``FinalHash.figure5_profile]
  Frodo.Audit.check required "GHS25" fun env name =>
    match env.getModuleIdxFor? name with
    | none => false
    | some idx =>
      let modName := env.header.moduleNames[idx.toNat]!
      (`SecurityProofs.GHS).isPrefixOf modName ||
      (`SecurityProofs.Quantum.GHS5).isPrefixOf modName ||
      (`SecurityProofs.GHSCompat).isPrefixOf modName ||
      modName.toString.startsWith "SecurityProofs.Quantum.Rewind" ||
      [`SecurityProofs.Quantum.ExtractJointRecord, `SecurityProofs.Quantum.ExtractJointSchedule,
        `SecurityProofs.Quantum.ExtractSparseResponse].contains modName
