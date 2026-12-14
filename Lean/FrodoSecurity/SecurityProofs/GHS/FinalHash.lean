import SecurityProofs.AppendixC.UChallenge
import SecurityProofs.AppendixC.STChallenge
import SecurityProofs.Figure5.Wire

/-! A final-hash comparison for a fixed challenge ciphertext and a second
recipient who rejects it. The challenge prekey and the rejection decision
are fixed before the independent fallback and random oracle are sampled.
The experiment compares the returned keys, including accidental output
collisions. It does not charge a hash query to the observer. -/
namespace Frodo.Security.GHS.FinalHash
open Games OracleComp OracleSpec UChallenge DeferredSampling
open scoped Classical ENNReal
noncomputable section

variable {I M : Type} [DecidableEq I]
variable (K : Type) [DecidableEq K] [SelectableType K]

/-- Compare a real or independent challenge key with the reply at the other
recipient's address. Both real hash operations use the same lazy cache. -/
def compareAt (random : Bool) (a b : I) : ProbComp Bool :=
  close (∅ : UChallenge.Cache I K) do
    let challenge ← if random then liftM ($ᵗ K) else read a
    let reply ← read b
    pure (decide (reply = challenge))

variable [Fintype K] [Nonempty K]

private theorem fresh (cache : UChallenge.Cache I K) (b : I) (miss : cache () b = none)
    (challenge : K) :
    (probOutput (close cache (read b >>= fun reply => pure (decide (reply = challenge))))
      true).toReal = 1 / (Fintype.card K : ℝ) := by
  rw [close_miss cache b miss, uniform_then]
  simp [mean, close, StateT.run'_eq, probOutput_pure, apply_ite ENNReal.toReal]

theorem random_agreement (a b : I) :
    (probOutput (compareAt K true a b) true).toReal = 1 / (Fintype.card K : ℝ) := by
  simp only [compareAt, ite_true, close_draw, uniform_then]
  simp only [fresh K ∅ b rfl, mean_const]

theorem real_agreement (a b : I) :
    (probOutput (compareAt K false a b) true).toReal =
      if b = a then 1 else 1 / (Fintype.card K : ℝ) := by
  simp only [compareAt, Bool.false_eq_true, ite_false, close_miss ∅ a rfl, uniform_then]
  rw [← mean_const (X := K) (if b = a then 1 else 1 / (Fintype.card K : ℝ))]
  apply congrArg mean
  funext x
  by_cases eq : b = a
  · subst b
    have hit : ((∅ : UChallenge.Cache I K).cacheQuery () a x) () a = some x := by
      simp
    erw [close_hit _ a x hit]
    simp [close, StateT.run'_eq]
  · rw [ite_eq_right eq]
    apply fresh
    simp [eq]
    rfl

variable [SelectableType M] [Fintype M] [Nonempty M]

/-- Real minus random acceptance probability for the equality test, with
an independently sampled fallback. -/
def excess (a : I) (reject : M → I) : ℝ :=
  let trial (random : Bool) := ($ᵗ M) >>= fun s => compareAt K random a (reject s)
  (probOutput (trial false) true).toReal - (probOutput (trial true) true).toReal

theorem excess_eq (a : I) (reject : M → I) :
    excess K a reject =
      mean (fun s => if reject s = a then 1 - 1 / (Fintype.card K : ℝ) else 0) := by
  unfold excess
  dsimp only
  rw [uniform_then, uniform_then, mean_sub]
  apply congrArg mean
  funext s
  rw [real_agreement, random_agreement]
  split <;> simp

/-- Figure 5. The two suffixes have the same encoding. The fixed prefix
contains the complete ciphertext, including its public salt. -/
theorem figure5 {PK C Msg Salt D : Type} (w : Wire PK C Msg Salt D M M)
    (same : w.fallback = w.key) (inj : Function.Injective w.key)
    (ct : C × Salt) (k : M) :
    excess K (w.ct ct.1 ++ w.salt ct.2 ++ w.key k)
      (fun s => w.ct ct.1 ++ w.salt ct.2 ++ w.fallback s) =
      (1 - 1 / (Fintype.card K : ℝ)) / Fintype.card M := by
  rw [excess_eq]
  simp [mean, same, inj.eq_iff]

/-- Published GHS Figure 7. Distinct recipient public keys force distinct
addresses, even when the fallback is the challenge message. -/
theorem ghs {PK C Salt : Type} (pk₁ pk₂ : PK) (different : pk₁ ≠ pk₂)
    (ct : C × Salt) (m : M) :
    excess K ((pk₁, m), ct) (fun s : M => ((pk₂, s), ct)) = 0 := by
  rw [excess_eq]
  simp [different.symm]

open Frodo.Ietf (Bytes)

local instance bytesSampler (n : ℕ) : SelectableType (Bytes n) :=
  letI := Fintype.ofEquiv _ (SeededEncryption.bytesEquiv n)
  STChallenge.finiteSampler _

/-- Instantiate the test with the profile's serialized body, salt and secret
fields. Both the fallback and the output are `p.secBytes` octets long. -/
theorem figure5_profile (p : Frodo.KEM.Profile)
    (ct : Frodo.Algebraic.Body p.d p.n × Bytes p.saltBytes) (k : Bytes p.secBytes) :
    let w := (Figure5Wire.fields p).toWire
    let size := (256 : ℝ) ^ p.secBytes
    excess (Bytes p.secBytes) (w.ct ct.1 ++ w.salt ct.2 ++ w.key k)
      (fun s : Bytes p.secBytes => w.ct ct.1 ++ w.salt ct.2 ++ w.fallback s) =
      (1 - 1 / size) / size := by
  let := Fintype.ofEquiv _ (SeededEncryption.bytesEquiv p.secBytes)
  have card : (Fintype.card (Bytes p.secBytes) : ℝ) = 256 ^ p.secBytes := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.secBytes)]
    simp
  simpa only [card] using figure5 (Bytes p.secBytes) (M := Bytes p.secBytes)
    (Figure5Wire.fields p).toWire rfl (Figure5Wire.field_inj _) ct k

end
end Frodo.Security.GHS.FinalHash
