import SecurityProofs.Quantum.ExtractObserved
import SecurityProofs.Quantum.ExtractExpansion

/-! Charge deferred records in Frodo's shared expansion-table experiment.
Every record uses its addressed re-encryption fiber. Public reads and
decapsulation slots are counted separately on each recorded transcript. -/
namespace Frodo.Security.QuantumExtract.Deferred
open Frodo Figure5Profile Figure5Expansion Figure5ExpansionAtom Figure5MixtureSecurity QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {H X Y A E W : Type} [Fintype H] [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000
set_option synthInstance.maxHeartbeats 400000
set_option synthInstance.maxSize 2000
set_option maxRecDepth 5000

theorem crossings_le (t : Program X Y A E W) : crossings t ≤ (records t).length * reads t := by
  induction t with
  | nil => simp [crossings, records, reads]
  | cons s t ih =>
    cases s with
    | ordinary a => exact ih.trans (Nat.mul_le_mul_left _ (Nat.le_succ _))
    | evolve U => exact ih
    | record S out =>
      simpa only [records, List.length_cons, reads, crossings, Nat.succ_mul] using
        Nat.add_le_add_right ih (reads t)

/-- A private write is labeled by an honest Frodo public key, digest,
salt and ciphertext body on the indicated expansion table. -/
def frodoTargets (p : Profile) (base : Ietf.Primitives) (T : Table p) (input : X → List Bool) :
    Program X (G2Answer p) A E W → Prop
  | [] => True
  | .ordinary _ :: t | .evolve _ :: t => frodoTargets p base T input t
  | .record S _ :: t => (∃ pk d s c, S = frozenFiber p base T pk d s c input) ∧
      frodoTargets p base T input t

theorem targets_bounded (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬ Bad p base T)
    (input : X → List Bool) (t : Program X (G2Answer p) A E W) (targets : frodoTargets p base T input t) :
    bounded (seedMass p) t := by
  induction t with
  | nil => trivial
  | cons s t ih =>
    cases s with
    | ordinary | evolve => exact ih targets
    | record S out =>
      obtain ⟨⟨pk,d,s,c,rfl⟩,tail⟩ := targets
      exact ⟨good_fiber p base T good pk d s c input, ih tail⟩

def acceptance (t : H → Program X Y A E W) (event : H → Finset (Live X A W))
    (v : Sectors H X Y A E W) : ℝ := ∑ h, born (event h) (run (t h) (v h))

open private Deferred.apply_norm Deferred.sectors_norm Deferred.sectors_born from SecurityProofs.Quantum.ExtractObserved

theorem acceptance_prob (t : H → Program X Y A E W) (event : H → Finset (Live X A W))
    (v : Sectors H X Y A E W) (unit : ‖v‖ = 1) :
    0 ≤ acceptance t event v ∧ acceptance t event v ≤ 1 := by
  let w := applySectors (fun h => run (t h)) v
  have hw : ‖w‖ = 1 := (Deferred.apply_norm (fun h a => run_norm (t h) a) v).trans unit
  have eq := Deferred.sectors_born event w
  change acceptMass _ _ = acceptance t event v at eq
  rw [←eq]
  exact ⟨acceptMass_nonneg .., acceptMass_le_one _ _ ((Deferred.sectors_norm _).trans hw)⟩

theorem cost_le_simulationLoss (b : Budget) (ε : ℝ) (cap : ε ≤ (2:ℝ)^(-(b.gamma:ℝ))) :
    ((b.qD*(b.totalQueries + 4*b.qD):ℕ):ℝ)*scale ε ≤ simulationLoss b := by
  have s : Real.sqrt ε ≤ (2:ℝ)^(-(b.gamma:ℝ)/2) := by
    apply (Real.sqrt_le_sqrt cap).trans_eq
    rw [Real.sqrt_eq_rpow, ←Real.rpow_mul (by norm_num : (0:ℝ) ≤ 2)]
    congr 1
    ring
  have r : Real.sqrt 2 ≤ 3/2 := by nlinarith [Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2)]
  have k : 8*Real.sqrt 2 ≤ 12 := by linarith
  have bound := mul_le_mul k s (Real.sqrt_nonneg _) (by norm_num)
  apply (mul_le_mul_of_nonneg_left bound (Nat.cast_nonneg (b.qD*(b.totalQueries+4*b.qD)) : (0:ℝ) ≤ _)).trans_eq
  push_cast
  unfold simulationLoss
  ring

private theorem mean_gap {T : Type} [Fintype T] (μ : PMF T) (f g : T → ℝ) :
    |mean μ f - mean μ g| ≤ mean μ (fun t => |f t-g t|) := by
  unfold mean
  rw [←Finset.sum_sub_distrib]
  calc
    _ ≤ ∑ t, |(μ t).toReal*f t-(μ t).toReal*g t| := Finset.abs_sum_le_sum_abs _ _
    _ = _ := Finset.sum_congr rfl fun i _ => by rw [←mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]

/-- Sample the expansion table once. Initial states, recorded transcripts,
continuations and measured events may all depend on it. The theorem bounds the
actual difference of the two averaged Born probabilities, with a single
exceptional-table charge for the whole schedule. -/
theorem expansion_deferral (p : Profile) (base : Ietf.Primitives) (b : Budget)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (input : X → List Bool)
    (t : Table p → H → Program X (G2Answer p) A E W)
    (targets : ∀ T h, frodoTargets p base T input (t T h))
    (qd : ∀ T h, (records (t T h)).length ≤ b.qD)
    (qr : ∀ T h, reads (t T h) ≤ b.totalQueries+4*b.qD)
    (event : Table p → H → Finset (Live X A W))
    (v : Table p → Sectors H X (G2Answer p) A E W) (unit : ∀ T, ‖v T‖=1) :
    |mean (tableLaw p) (fun T => acceptance (t T) (event T) (v T)) -
      mean (tableLaw p) (fun T => acceptance (fun h => erase (t T h)) (event T) (v T))| ≤
      simulationLoss b + exceptionalBound p := by
  apply (mean_gap _ _ _).trans
  apply average_good p base _ _ (by unfold simulationLoss; positivity)
  · intro T good
    apply (controlled_observed (t T) (seedMass p)
      (fun h => targets_bounded p base T good input (t T h) (targets T h)) _
      (fun h => (crossings_le _).trans (Nat.mul_le_mul (qd T h) (qr T h))) (event T) (v T) (unit T)).trans
    apply cost_le_simulationLoss
    unfold seedMass
    rw [Real.rpow_neg (by norm_num : (0:ℝ) ≤ 2), Real.rpow_natCast, one_div]
    exact inv_anti₀ (by positivity) (pow_le_pow_right₀ (by norm_num) spread)
  · intro T
    obtain ⟨la,ua⟩ := acceptance_prob (t T) (event T) (v T) (unit T)
    obtain ⟨lb,ub⟩ := acceptance_prob (fun h => erase (t T h)) (event T) (v T) (unit T)
    exact abs_le.mpr ⟨by linarith, by linarith⟩

end
end Frodo.Security.QuantumExtract.Deferred
