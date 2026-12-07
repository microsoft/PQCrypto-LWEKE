import SecurityProofs.Figure5.ExpansionAtomTable
import SecurityProofs.Figure5.ExpansionFailure

/-! Off the single exceptional-table event, the actual seeded FrodoPKE
has exact maximum ciphertext mass equal to the reciprocal seed space. -/
namespace Frodo.Security.Figure5ExpansionAtom
open Frodo Ietf Figure5Expansion Figure5Profile Figure5CipherAtom
open DeferredSampling Games UCCAAverage
open scoped Classical ENNReal BigOperators
noncomputable section
set_option maxHeartbeats 1200000
attribute [local instance] Figure5Profile.finitePub Figure5Profile.finiteSK Figure5Profile.bytesSampler

theorem first_actual (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (pk : Pub p) (m : Field p) (r : Seed p) :
    ((pke p (primitives p base T)).encrypt pk m r).B' = blockAt p base T pk.seedA r := by
  let pr := primitives p base T
  let o := AlgebraicIetf.ops p pr
  change (o.encNoise r).1 * o.gen pk.seedA + (o.encNoise r).2.1 = _
  rw [encNoise_rows p pr r]
  dsimp only
  rw [show o.gen pk.seedA = AlgebraicIetf.ofWords (Gen p base pk.seedA) from congrArg AlgebraicIetf.ofWords (matrix p base T pk.seedA),
    sampled_table p base T]
  rfl

theorem good_injective (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Pub p) (m : Field p) :
    Function.Injective (fun r => (pke p (primitives p base T)).encrypt pk m r) := by
  intro r t h
  by_contra ne
  apply good
  exact ⟨pk.seedA,r,t,ne,(first_actual p base T pk m r).symm.trans
    ((congrArg Algebraic.Body.B' h).trans (first_actual p base T pk m t))⟩

/-- Each attainable body has exactly one encryption seed. -/
theorem good_atom_at (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Pub p) (m : Field p) (r : Seed p) :
    let P := pke p (primitives p base T)
    atom P pk m (P.encrypt pk m r) = 1/(2:ℝ)^(8*p.seedSEBytes) := by
  have inj := good_injective p base T good pk m
  simp only [atom,mean,eqScore,inj.eq_iff,Finset.sum_ite_eq',Finset.mem_univ,if_true,byte_card,Nat.cast_pow,Nat.cast_ofNat]

theorem good_atom (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Pub p) (m : Field p) (c : Body p) :
    atom (pke p (primitives p base T)) pk m c ≤ 1/(2:ℝ)^(8*p.seedSEBytes) := by
  by_cases hit : ∃ r, (pke p (primitives p base T)).encrypt pk m r = c
  · obtain ⟨r,rfl⟩ := hit; exact (good_atom_at p base T good pk m r).le
  · simp only [not_exists] at hit
    simp [atom,mean,eqScore,hit]

/-- Packing the two ciphertext blocks at the byte interface preserves
injectivity on encryption seeds for every supplied public-key byte string. -/
theorem good_packed_injective (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Ietf.Public p) (m : Field p) :
    Function.Injective (SeededEncryption.body (primitives p base T) pk m) := by
  let pr := primitives p base T
  let view := fun (b : Bytes (p.packedBytes 8 p.n) × Bytes (p.packedBytes 8 8)) =>
    AlgebraicIetf.bodyOf p ⟨b.1,b.2⟩
  intro r t eq
  apply good_injective p base T good (AlgebraicIetf.publicOf p pk) m
  have matchBody (x : Seed p) : view (SeededEncryption.body pr pk m x) =
      (pke p pr).encrypt (AlgebraicIetf.publicOf p pk) m x :=
    AlgebraicIetf.encrypt_refines p pr pk m x
  exact (matchBody r).symm.trans ((congrArg view eq).trans (matchBody t))

/-- The maximum in Definition 5 for packed ciphertexts is attained at
every encryption output, and its value is the reciprocal seed space. -/
theorem packed_atom_at (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Ietf.Public p) (m : Field p) (r : Seed p) :
    let pr := primitives p base T
    SeededEncryption.bodyLaw pr pk m (SeededEncryption.body pr pk m r) =
      ((2:ℝ≥0∞)^(8*p.seedSEBytes))⁻¹ := by
  dsimp only
  rw [SeededEncryption.bodyLaw,PMF.map_apply,tsum_eq_single r]
  · simp [SeededEncryption.coins_atom]
  · intro t ne
    exact if_neg (fun h => ne ((good_packed_injective p base T good pk m h).symm))

theorem packed_atom (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Ietf.Public p) (m : Field p) (c) :
    SeededEncryption.bodyLaw (primitives p base T) pk m c ≤ ((2:ℝ≥0∞)^(8*p.seedSEBytes))⁻¹ := by
  let pr := primitives p base T
  by_cases hit : ∃ r, SeededEncryption.body pr pk m r = c
  · obtain ⟨r,rfl⟩ := hit; exact (packed_atom_at p base T good pk m r).le
  · simp only [not_exists] at hit
    change (SeededEncryption.coins _).map (SeededEncryption.body pr pk m) c ≤ _
    rw [PMF.map_apply]
    simp [fun r => Ne.symm (hit r)]

/-- Exact admissible integer spreadness parameters (paper, Definition 5) for
the fixed good ideal expansion table, checked at the packed byte interface. -/
theorem packed_spread_iff (p : KEM.Profile) (base : Primitives) (T : Figure5Expansion.Table p)
    (good : ¬ Bad p base T) (pk : Ietf.Public p) (m : Field p) (γ : ℕ) :
    (∀ c, SeededEncryption.bodyLaw (primitives p base T) pk m c ≤ ((2:ℝ≥0∞)^γ)⁻¹) ↔
      γ ≤ 8*p.seedSEBytes := by
  constructor
  · intro cap
    by_contra! lt
    let r := Vector.replicate p.seedSEBytes (0:UInt8)
    have h := cap (SeededEncryption.body (primitives p base T) pk m r)
    rw [packed_atom_at p base T good pk m r] at h
    have lower : (2:ℝ≥0∞)^(8*p.seedSEBytes) < 2^γ := by
      exact_mod_cast Nat.pow_lt_pow_right (by decide : 1 < 2) lt
    exact (not_le_of_gt (ENNReal.inv_lt_inv.mpr lower)) h
  · intro h c
    apply (packed_atom p base T good pk m c).trans
    exact ENNReal.inv_le_inv.mpr (pow_le_pow_right₀ (by norm_num : (1:ℝ≥0∞) ≤ 2) h)

end
end Frodo.Security.Figure5ExpansionAtom
