import AlgebraicFrodoKEM
import SecurityProofs.AppendixC.SaltCollision
import Mathlib.Probability.ProbabilityMassFunction.Constructions

/-! The relationship between the honest KEM exchange and PKE decryption in §5.
The joint distribution may include coins, salt, keys and randomly sampled tables. -/
namespace Frodo.Security.HonestKEM
open Frodo.Algebraic
open scoped Classical

structure Trial (d n : Nat) (T : Domains) where
  ops : Ops d n T
  fallback : T.Key
  noise : T.NoiseSeed
  master : T.MasterSeed
  msg : T.Message
  salt : T.Salt

def recovered (x : Trial d n T) : T.Message :=
  let (pk, sk) := keygen x.ops x.fallback x.noise x.master
  let (c, _) := encaps x.ops pk x.msg x.salt
  decrypt x.ops sk.S c.body

def agrees (x : Trial d n T) : Prop :=
  let (pk, sk) := keygen x.ops x.fallback x.noise x.master
  let (c, k) := encaps x.ops pk x.msg x.salt
  decaps x.ops sk c = k

/-- Pointwise agreement covers both KEM variants and every choice of fixed hash functions. -/
theorem agree_of_recovered (x : Trial d n T) (h : recovered x = x.msg) : agrees x := by
  unfold recovered at h
  unfold agrees
  dsimp only [keygen, encaps, decaps] at h ⊢
  rw [h]
  simp

/-- Mass of a failure event under a discrete probability law. -/
noncomputable def eventMass (p : PMF Ω) (event : Ω → Prop) : ENNReal := by
  classical exact ∑' x, if event x then p x else 0

/-- Under any joint sampling of honest trials, every failed exchange also has failed
PKE decryption on its actual coins. Passing to a different PKE coin law needs a separate proof. -/
theorem kem_failure_le (p : PMF Ω) (trial : Ω → Trial d n T) :
    eventMass p (fun ω => ¬ agrees (trial ω)) ≤
    eventMass p (fun ω => recovered (trial ω) ≠ (trial ω).msg) := by
  classical
  unfold eventMass
  apply ENNReal.tsum_le_tsum
  intro ω
  by_cases h : recovered (trial ω) = (trial ω).msg
  · simp [h, agree_of_recovered _ h]
  · simp [h]
    split <;> simp


/-- At the ciphertext of one fixed honest exchange, a uniformly random final hash
has an independently uniform value at each possible selected key. -/
noncomputable def errorGivenTable {K : Type} [Fintype K] [Nonempty K] (i j : K) : ℝ := by
  classical
  exact ((Finset.univ.filter fun f : K → K => f i ≠ f j).card : ℝ) / Fintype.card (K → K)

theorem random_hash_error {K : Type} [Fintype K] [Nonempty K] (i j : K) :
    errorGivenTable i j = (if i = j then 0 else 1 - 1 / (Fintype.card K : ℝ)) := by
  classical
  by_cases h : i = j
  · subst j
    simp [errorGivenTable]
  · rw [if_neg h]
    have ha := SaltCollision.equal_entries_count K K i j h
    have hc := Finset.card_filter_add_card_filter_not (s := (Finset.univ : Finset (K → K)))
      (fun f => f i = f j)
    simp only [Finset.card_univ] at hc
    have A : (0:ℝ) < Fintype.card K := by exact_mod_cast Fintype.card_pos
    have B : (0:ℝ) < Fintype.card (K → K) := by exact_mod_cast Fintype.card_pos
    have ha' : (((Finset.univ.filter fun f : K → K => f i = f j).card : ℝ) * Fintype.card K)
        = Fintype.card (K → K) := by exact_mod_cast ha
    have hc' : ((Finset.univ.filter fun f : K → K => f i = f j).card : ℝ) +
        (Finset.univ.filter fun f : K → K => f i ≠ f j).card = Fintype.card (K → K) := by
      exact_mod_cast hc
    unfold errorGivenTable
    have hKpos : (0 : ℝ) < (Fintype.card K : ℝ) := by exact_mod_cast Fintype.card_pos (α := K)
    have hKpow : (0 : ℝ) < (Fintype.card K : ℝ) ^ Fintype.card K := pow_pos hKpos _
    simp only [Fintype.card_fun, Nat.cast_pow] at hc' ha' ⊢
    have hmul : ((Finset.univ.filter fun f : K → K => f i ≠ f j).card : ℝ) * (Fintype.card K : ℝ) =
        ((Fintype.card K : ℝ) - 1) * (Fintype.card K : ℝ) ^ Fintype.card K := by
      nlinarith
    rw [div_eq_iff hKpow.ne', div_eq_mul_inv]
    nlinarith [mul_inv_cancel₀ hKpos.ne']

/-- Choose the pre-key that the recipient supplies to the final hash. -/
def receiverKey (x : Trial d n T) : T.Key :=
  let (pk, sk) := keygen x.ops x.fallback x.noise x.master
  let (ct, _) := encaps x.ops pk x.msg x.salt
  let (r, k) := x.ops.derive sk.digest (recovered x) ct.salt
  if encrypt x.ops sk.pk (recovered x) r = ct.body then k else sk.fallback

def senderKey (x : Trial d n T) : T.Key :=
  let (pk, _) := keygen x.ops x.fallback x.noise x.master
  (x.ops.derive (x.ops.hashPK pk) x.msg x.salt).2

theorem selected_eq_of_recovered (x : Trial d n T) (h : recovered x = x.msg) :
    receiverKey x = senderKey x := by
  simp [receiverKey, senderKey, h, keygen, encaps]

/-- The row of the final oracle at the honest ciphertext suffices for both parties. -/
theorem agrees_iff_hash (x : Trial d n T) : agrees x ↔
    let (pk, _) := keygen x.ops x.fallback x.noise x.master
    let (c, _) := encaps x.ops pk x.msg x.salt
    x.ops.finish c (receiverKey x) = x.ops.finish c (senderKey x) := Iff.rfl

/-- Conditional on the coins and all other oracles, freshly sampling the final
random-oracle row shrinks the upper bound on PKE failure by 1 - 1/|K|. -/
theorem conditional_rom_failure [Fintype T.Key] [Nonempty T.Key] [DecidableEq T.Message]
    (x : Trial d n T) :
    errorGivenTable (receiverKey x) (senderKey x) ≤
      (if recovered x = x.msg then 0 else 1 - 1 / (Fintype.card T.Key : ℝ)) := by
  classical
  rw [random_hash_error]
  by_cases h : recovered x = x.msg
  · simp [h, selected_eq_of_recovered x h]
  · simp only [if_neg h]
    split
    · have hc : (1:ℝ) ≤ Fintype.card T.Key := by exact_mod_cast Fintype.card_pos (α := T.Key)
      have := one_div_le_one_div_of_le (by norm_num : (0:ℝ) < 1) hc
      linarith
    · exact le_rfl


/-- Average over every other coin of the experiment. The final oracle row is
independent of these coins and is sampled uniformly conditional on them. -/
theorem rom_failure_le {Ω : Type} [Fintype Ω] [Fintype T.Key] [Nonempty T.Key]
    [DecidableEq T.Message] (p : PMF Ω) (trial : Ω → Trial d n T) :
    (∑ ω, (p ω).toReal * errorGivenTable (receiverKey (trial ω)) (senderKey (trial ω))) ≤
      (∑ ω, if recovered (trial ω) = (trial ω).msg then 0 else (p ω).toReal) *
        (1 - 1 / (Fintype.card T.Key : ℝ)) := by
  classical
  rw [Finset.sum_mul]
  apply Finset.sum_le_sum
  intro ω _
  have h := mul_le_mul_of_nonneg_left (conditional_rom_failure (trial ω))
    (ENNReal.toReal_nonneg (a := p ω))
  split_ifs at h ⊢ <;> simp_all

end Frodo.Security.HonestKEM
