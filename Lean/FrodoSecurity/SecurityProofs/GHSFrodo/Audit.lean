import Lean.Elab.Command
import Lean.Util.CollectAxioms
import SecurityProofs.GHSFrodo.Frodo

/-!
# Replay the GHS25 proof audit

Run `lake build SecurityProofs.GHSFrodo.Audit` from the FrodoSecurity directory.

The per-module inventories list all source theorem names from the 4.19
archive, first public and then private. Compiler-generated names may change
between Lean versions. The audit checks those too, without fixing a count
for them. It also checks the imported GHS and rewinding support modules.
-/
set_option maxHeartbeats 0 in
open Lean in
run_cmd do
  let env ← getEnv
  let inventory : Array (Name × Array Name × Array Name) := #[
    (`Amplification,
      #[`Reprogram.Mixed.combine, `Reprogram.moment_eq, `Reprogram.Mixed.amplified],
      #[`Reprogram.sum_schedule]),
    (`Blind,
      #[`uniform_tape],
      #[`move_user, `move_body]),
    (`Coins,
      #[`keyPair_matrix, `rowsOf_law, `keyLaw_pub],
      #[`flat_pair, `word_vector, `one_row, `one_column]),
    (`Collision,
      #[`setup_collision, `shortKeys_collision],
      #[`projected_collision]),
    (`Detection,
      #[`dilation_nonneg, `score_le, `detect],
      #[]),
    (`FixedTape,
      #[],
      #[]),
    (`Fresh,
      #[`fresh_event, `fresh_cca_to_lwe],
      #[]),
    (`FreshOracle,
      #[`fresh_oracle],
      #[]),
    (`Frodo,
      #[`budget_dilation, `frodo_fresh, `frodo_seeded],
      #[`plenty]),
    (`Game,
      #[`test_real, `test_ideal, `mix_game, `multi_bias, `marked_branch],
      #[`separate, `blind_win]),
    (`Hybrid,
      #[`block_identity, `block_bound],
      #[`user_gap, `col_gap, `row_gap]),
    (`Independent,
      #[`independent_bound],
      #[`independent_public]),
    (`Interface,
      #[`public_branch, `left_right_to_lwe, `one_target],
      #[]),
    (`Main,
      #[`fresh_bound, `seeded_bound],
      #[]),
    (`Mask,
      #[`Reprogram.Realized.bounded, `Reprogram.Realized.planted],
      #[]),
    (`Means,
      #[`integrated_failure, `integrate_screen],
      #[`failure_average, `flat_eq]),
    (`Mixed,
      #[`Reprogram.Mixed.of_weighted, `Reprogram.Realized.mixed, `Reprogram.Mixed.mono,
        `Reprogram.Mixed.bounded, `Reprogram.Mixed.planted],
      #[]),
    (`Model,
      #[],
      #[]),
    (`Monitor,
      #[`event_correctness_user_counted],
      #[`event_transfer, `event_rates, `event_parallel, `event_online, `event_cpa]),
    (`Plant,
      #[`Plant.put_at, `Plant.put_away, `Plant.read_put, `Plant.exchange_twice, `Plant.joint,
        `Plant.joint_mean, `Plant.tagged_injective],
      #[]),
    (`Product,
      #[`inds_pair, `flat_slots, `flat_slots_map],
      #[`joint_mass]),
    (`Profile,
      #[`profileSample_cap, `profileBits_eq, `profileCap_pow, `profile_spreadOn],
      #[]),
    (`ProfileFailure,
      #[`profile_failure_eq, `profile_failure_lt, `profile_failure],
      #[`failure_mean, `direct, `all_messages, `full_eq_byteRate]),
    (`ProfileRound,
      #[`round_recover],
      #[`over_words]),
    (`ProfileWords,
      #[`wordSample_keyS, `wordSample_keyE, `wordSample_encS, `wordSample_encE,
        `wordSample_encE2, `draw_keyWords, `draw_encWords, `wordSample_law,
        `wordSample_cap],
      #[`wordSample_slotted]),
    (`QueryPlan,
      #[`Reprogram.Calls.post, `Reprogram.Calls.trans, `Reprogram.Reversible.fixed,
        `Reprogram.Reversible.trans, `Reprogram.Reversible.xor,
        `Reprogram.Calls.realized, `Reprogram.Witness.iterated,
        `Reprogram.guess_from_plan],
      #[`Reprogram.same_prefix, `Reprogram.schedule, `Reprogram.repeat_eq,
        `Reprogram.repeat_cost, `Reprogram.mass_formula]),
    (`Readout,
      #[`Reprogram.plain_eq, `Reprogram.amplified_eq, `Reprogram.readout_cost,
        `Reprogram.guess_cost],
      #[`Reprogram.reject]),
    (`Reprogram,
      #[`Reprogram.Queries.close_run, `Reprogram.Queries.Close.measure,
        `Reprogram.Queries.reprogram, `Reprogram.sparse_of_marginal,
        `Reprogram.execute_norm, `Reprogram.hidden_set],
      #[`Reprogram.avg_mono, `Reprogram.abs_avg, `Reprogram.cross,
        `Reprogram.Queries.step_dist, `Reprogram.Queries.step_inner,
        `Reprogram.Queries.at_unit, `Reprogram.Queries.sq_step,
        `Reprogram.Queries.proj_step, `Reprogram.Queries.score_diff, `Reprogram.inner_re,
        `Reprogram.symmetric, `Reprogram.contraction, `Reprogram.observable_score]),
    (`Schedule,
      #[`common_event, `event_le, `mean_event],
      #[]),
    (`Screen,
      #[`screened_common_event],
      #[`avg_abs, `mean_half, `mean_one, `cca_half, `cca_convex, `hit_mean, `collision_mean,
        `screened_average]),
    (`Screened,
      #[`screened_cca_to_lwe],
      #[]),
    (`SeedBad,
      #[`badKeys_mean],
      #[`failure_union, `shuffle, `split_table, `bound_keys]),
    (`SeedBounds,
      #[`SeedBounds.collision, `SeedBounds.hit],
      #[`SeedBounds.as_mean, `SeedBounds.by_count, `SeedBounds.one_collision,
        `SeedBounds.one_hit]),
    (`SeedCorrect,
      #[`fresh_failure, `seeded_failure],
      #[`one_bad, `many_bad, `uniform, `tagged, `tagged_average, `one_average]),
    (`SeedDetection,
      #[`seed_detect],
      #[`mixed_batch, `mix_marked]),
    (`SeedGame,
      #[`SeedGame.compare, `SeedGame.mixed_bridge, `SeedGame.bridge,
        `SeedGame.mixed_tagged_bridge, `SeedGame.tagged_bridge],
      #[`SeedGame.move, `SeedGame.range_mean, `SeedGame.mean_gap, `SeedGame.mean_eq]),
    (`SeedMarginal,
      #[`user_marginal],
      #[]),
    (`SeedMonitor,
      #[`onePass.mixed],
      #[]),
    (`SeedOracle,
      #[`short_to_fresh],
      #[`uniform_win, `flexible_bridge]),
    (`SeedSetup,
      #[`seeded_oracle],
      #[`separate_seeds]),
    (`SeedSpread,
      #[`goodKey_spread, `badKey_mean],
      #[`mean_le, `pair_mean, `noninj_mean, `uniform_mean_hit]),
    (`Seeded,
      #[`seeded_cca_to_lwe],
      #[]),
    (`Setup,
      #[`setup_public, `cipher_formula],
      #[]),
    (`Spread,
      #[`spreadOn],
      #[`injective_bound, `mixture_bound, `repeated_bound, `row_bound, `body_inj, `uniform_hit]),
    (`Tape,
      #[`tape_projection, `independent_keys],
      #[`uniform_pair_tape, `uniform_project]),
    (`Transcript,
      #[`mixed_win_bind, `transcript_cost],
      #[]),
    (`UniformSecret,
      #[`uniformSecretCost_eq, `decisionCost_to_uniform],
      #[`scaled_gap, `restore]),
    (`Xor,
      #[`Reprogram.controlled_twice, `Reprogram.controlled_inv, `Reprogram.controlled_local,
        `Reprogram.realized_controlled, `Reprogram.inverse_layer,
        `Reprogram.realized_run],
      #[`Reprogram.prefix_eq, `Reprogram.retime])]

  let root := `SecurityProofs.GHSFrodo
  let ns := `Frodo.Security.GHSFrodo
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let mut checked : Nat := 0
  let mut theorems : Nat := 0
  let mut support : Nat := 0
  let mut seen : NameSet := {}
  let mut found : Std.HashSet (Name × Name × Bool) := {}
  for (name, info) in env.constants.toList do
    let some idx := env.getModuleIdxFor? name | continue
    let mdl := env.header.moduleNames[idx.toNat]!
    let belongs := root.isPrefixOf mdl
    unless belongs || (`SecurityProofs.GHS).isPrefixOf mdl ||
        (`SecurityProofs.Quantum.GHS5).isPrefixOf mdl ||
        (`SecurityProofs.GHSCompat).isPrefixOf mdl ||
        mdl.toString.startsWith "SecurityProofs.Quantum.Rewind" ||
        [`SecurityProofs.Quantum.ExtractJointRecord, `SecurityProofs.Quantum.ExtractJointSchedule,
          `SecurityProofs.Quantum.ExtractSparseResponse].contains mdl do
      continue
    if belongs then
      checked := checked + 1
      if info.isTheorem then
        theorems := theorems + 1
        found := found.insert (mdl, privateToUserName name, isPrivateName name)
    else
      support := support + 1
    for ax in (← Lean.collectAxioms name) do
      unless allowed.contains ax do
        throwError "Unexpected axiom {ax} in {name} from {mdl}"
      seen := seen.insert ax
  let mut nPublic : Nat := 0
  let mut nPrivate : Nat := 0
  for (modSuffix, pubNames, privNames) in inventory do
    let mdl := root.append modSuffix
    unless (env.getModuleIdx? mdl).isSome do
      throwError "Missing module {mdl}"
    for (names, priv) in #[(pubNames, false), (privNames, true)] do
      for suffix in names do
        let n := ns.append suffix
        unless found.contains (mdl, n, priv) do
          throwError "Expected theorem {n} in {mdl} (private = {priv})"
      if priv then nPrivate := nPrivate + names.size else nPublic := nPublic + names.size
  unless inventory.size == 48 && nPublic == 124 && nPrivate == 95 do
    throwError "The original 4.19 theorem inventory is incomplete"
  logInfo m!"Verified {nPublic} public and {nPrivate} private source theorem names in {inventory.size} modules."
  logInfo m!"Audited {checked} GHSFrodo declarations including {theorems} theorems, plus {support} support declarations."
  logInfo m!"Transitive axioms: {seen.toArray.qsort Name.lt}"

#print axioms Frodo.Security.GHSFrodo.frodo_fresh
#print axioms Frodo.Security.GHSFrodo.frodo_seeded
#print axioms Frodo.Security.GHSFrodo.left_right_to_lwe
#print axioms Frodo.Security.GHSFrodo.decisionCost_to_uniform
