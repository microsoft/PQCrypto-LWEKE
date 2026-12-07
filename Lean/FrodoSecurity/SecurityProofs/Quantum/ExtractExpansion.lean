import SecurityProofs.Quantum.ExtractAdaptive
import SecurityProofs.Figure5.IdealExpansionCCA

/-! Adaptive compressed-oracle extraction with a single ideal Frodo noise
expansion table. Off the one global exceptional event, every addressed
ciphertext fiber has mass at most the inverse encryption-seed space. -/
namespace Frodo.Security.QuantumExtract
open Frodo Figure5Profile Figure5Expansion Figure5ExpansionAtom Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
set_option maxRecDepth 4000

variable {X Z A E W : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype A] [Fintype E] [Fintype W]

abbrev G2Answer (p : Profile) := Seed p × Field p

/-- The honest re-encryption fiber for a frozen expansion table and
the address represented by one quantum query-register value. -/
def frozenFiber (p : Profile) (base : Ietf.Primitives) (T : Table p) (pk : Pub p)
    (d : Field p) (s : Salt p) (c : Body p) (input : X → List Bool) : X → Finset (G2Answer p) :=
  decapFiber (K:=Field p) (pke p (primitives p base T)) pk c (parseSlice p d s ∘ input)

theorem good_fiber (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬ Bad p base T)
    (pk : Pub p) (d : Field p) (s : Salt p) (c : Body p) (input : X → List Bool) (x : X) :
    (frozenFiber p base T pk d s c input x).card/(Fintype.card (G2Answer p):ℝ) ≤ seedMass p := by
  unfold frozenFiber seedMass
  rw [decap_mass]
  cases h : (parseSlice p d s ∘ input) x with
  | none => positivity
  | some m => exact good_atom p base T good pk m c

/-- A measured transcript selects the operation between checks and which
Frodo instance is checked. Public register values may select different keys,
digests, salts and ciphertexts inside the same round. -/
structure FrodoCheck (p : Profile) (X Z : Type) [LinearOrder X] [Fintype X] [Fintype Z] where
  advance : VerificationWorld X (G2Answer p) Z ≃ₗᵢ[ℂ] VerificationWorld X (G2Answer p) Z
  order : CheckOrder
  publicKey : Z → Pub p
  digest : Z → Field p
  salt : Z → Salt p
  body : Z → Body p

def frozenRound (p : Profile) (base : Ietf.Primitives) (T : Table p) (input : X → List Bool)
    (r : FrodoCheck p X Z) : CheckRound X (G2Answer p) Z where
  advance := r.advance
  order := r.order
  fiber z := frozenFiber p base T (r.publicKey z) (r.digest z) (r.salt z) (r.body z) input

theorem good_transcript (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬ Bad p base T)
    (input : X → List Bool) (plan : List Verdict → FrodoCheck p X Z)
    (n : ℕ) (history : List Verdict) (v : VerificationWorld X (G2Answer p) Z) :
    missedMass (fun h => frozenRound p base T input (plan h)) n history v ≤ n*(2*seedMass p)*‖v‖^2 := by
  apply adaptive_verification (X:=X) (Y:=G2Answer p) (Z:=Z) _ _ (by unfold seedMass; positivity)
  intro h z x
  exact good_fiber p base T good _ _ _ _ _ x

private theorem missed_le_norm {Y : Type} [Fintype Y] [Nonempty Y] (plan : List Verdict → CheckRound X Y Z)
    (n : ℕ) (history : List Verdict) (v : VerificationWorld X Y Z) :
    missedMass plan n history v ≤ ‖v‖^2 := by
  induction n generalizing history v with
  | zero => exact sq_nonneg _
  | succ n ih =>
    let r := plan history
    let w := fun o => measured r.order r.fiber o (r.advance v)
    change ‖w (true,true)‖^2 + _ ≤ _
    have h : (∑ o : Verdict, if o = (true,true) then 0 else missedMass plan n (o::history) (w o)) ≤
        ∑ o : Verdict, if o = (true,true) then 0 else ‖w o‖^2 := by
      apply Finset.sum_le_sum
      intro o _
      split
      · rfl
      · apply ih
    apply (add_le_add_right h _).trans_eq
    have all : ∑ o : Verdict, ‖w o‖^2 = ‖v‖^2 := by
      simpa only [w,LinearIsometryEquiv.norm_map] using measured_total r.order r.fiber (r.advance v)
    rw [←all]
    simp [Fintype.sum_prod_type,Fintype.sum_bool]
    ring

open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA

/-- One exceptional-event charge for any bounded statistic of the entire
experiment, including a strategy and input state depending on the table. -/
theorem average_good (p : Profile) (base : Ietf.Primitives) (f : Table p → ℝ) (a : ℝ) (nonneg : 0 ≤ a)
    (good : ∀ T, ¬Bad p base T → f T ≤ a) (bounded : ∀ T, f T ≤ 1) :
    mean (tableLaw p) f ≤ a + exceptionalBound p := by
  have cell (T : Table p) : f T ≤ (fun _ : Table p => a) T + (if Bad p base T then 1 else 0) := by
    by_cases h : Bad p base T
    · simp only [if_pos h]; linarith [bounded T]
    · simpa only [if_neg h,add_zero] using good T h
  have avg := mean_mono (tableLaw p) (fun T _ => cell T)
  rw [mean_add,const_mean,Figure5Expansion.indicator_mean] at avg
  exact avg.trans (add_le_add_right (bad_bound p base) _)

/-- Total probability of a first accepted input with no database match in
at most n adaptive rounds, drawing a single shared table at the start. -/
theorem expansion_transcript (p : Profile) (base : Ietf.Primitives) (input : X → List Bool)
    (plan : Table p → List Verdict → FrodoCheck p X Z) (n : ℕ) (history : List Verdict)
    (v : Table p → VerificationWorld X (G2Answer p) Z) (unit : ∀ T, ‖v T‖ = 1) :
    mean (tableLaw p) (fun T => missedMass (fun h => frozenRound p base T input (plan T h)) n history (v T)) ≤
      n*(2*seedMass p) + exceptionalBound p := by
  apply average_good p base _ _ (by unfold seedMass; positivity)
  · intro T good
    simpa only [unit,one_pow,mul_one] using good_transcript p base T good input (plan T) n history (v T)
  · intro T
    simpa only [unit,one_pow] using missed_le_norm (fun h => frozenRound p base T input (plan T h)) n history (v T)

theorem good_commutator (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬ Bad p base T)
    (pk : Pub p) (d : Field p) (s : Salt p) (c : Body p) (input : X → List Bool)
    (answer : G2Answer p → Equiv.Perm A) (out : Option X → Equiv.Perm E) (v : World X (G2Answer p) A E W) :
    let S := frozenFiber p base T pk d s c input
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      8*Real.sqrt 2*Real.sqrt (seedMass p)*‖v‖ := by
  intro S
  exact query_extraction_prob S _ (fun x => good_fiber p base T good pk d s c input x) answer out v

private theorem ro_norm {Y : Type} [Fintype Y] [Nonempty Y] (answer : Y → Equiv.Perm A)
    (v : World X Y A E W) : ‖readRO answer v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W)),
    PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W))]
  apply Finset.sum_congr rfl; intro l _
  change ‖D (raw _ (D (v l)))‖^2 = _
  rw [norm_D,norm_raw,norm_D]

private theorem ext_norm {Y : Type} [Fintype Y] [Nonempty Y] (S : X → Finset Y)
    (out : Option X → Equiv.Perm E) (v : World X Y A E W) : ‖readExt S out v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W)),
    PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers A E W))]
  apply Finset.sum_congr rfl; intro l _
  change ‖raw _ (v l)‖^2 = _
  rw [norm_raw]

/-- Averaging half of the commutator norm keeps the exceptional contribution
at one probability charge. Both the target and input state can depend on
the shared table. -/
theorem expansion_commutator (p : Profile) (base : Ietf.Primitives) (pk : Table p → Pub p)
    (d : Table p → Field p) (s : Table p → Salt p) (c : Table p → Body p) (input : X → List Bool)
    (answer : G2Answer p → Equiv.Perm A) (out : Option X → Equiv.Perm E)
    (v : Table p → World X (G2Answer p) A E W) (unit : ∀ T, ‖v T‖ = 1) :
    mean (tableLaw p) (fun T =>
      let S := frozenFiber p base T (pk T) (d T) (s T) (c T) input
      ‖readRO answer (readExt S out (v T)) - readExt S out (readRO answer (v T))‖ / 2) ≤
      4*Real.sqrt 2*Real.sqrt (seedMass p) + exceptionalBound p := by
  apply average_good p base _ _ (by positivity)
  · intro T good
    let S := frozenFiber p base T (pk T) (d T) (s T) (c T) input
    have h := good_commutator p base T good (pk T) (d T) (s T) (c T) input answer out (v T)
    change ‖readRO answer (readExt S out (v T)) - readExt S out (readRO answer (v T))‖ ≤ _ at h
    rw [unit,mul_one] at h
    change ‖readRO answer (readExt S out (v T)) - readExt S out (readRO answer (v T))‖/2 ≤ _
    linarith
  · intro T
    let S := frozenFiber p base T (pk T) (d T) (s T) (c T) input
    have h := norm_sub_le (readRO answer (readExt S out (v T))) (readExt S out (readRO answer (v T)))
    simp only [ro_norm,ext_norm,unit] at h
    change ‖readRO answer (readExt S out (v T)) - readExt S out (readRO answer (v T))‖/2 ≤ _
    linarith

end
end Frodo.Security.QuantumExtract
