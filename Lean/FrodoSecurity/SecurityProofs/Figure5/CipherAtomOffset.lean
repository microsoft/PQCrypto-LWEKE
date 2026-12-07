import SecurityProofs.Figure5.CipherAtom
import SecurityProofs.Figure5.KeyTypes
import SecurityProofs.Figure5.MessageCodec

/-! A base IND tester bounds the ciphertext-atom cap for concrete Frodo
encryption. It samples one candidate encryption seed, subtracts the induced
offset from the second ciphertext block, and decodes a plaintext. -/
namespace Frodo.Security.Figure5CipherAtom
open Frodo Frodo.Ietf Figure5Profile Games OracleComp STChallenge DeferredSampling UCCAAverage
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler Figure5Profile.finiteSK Figure5Profile.finitePub

def offset (p : Profile) (pr : Primitives) (pk : Pub p) (r : Seed p) : Algebraic.Mat p.d 8 8 :=
  let (S',_,E'') := (AlgebraicIetf.ops p pr).encNoise r
  S' * pk.B + E''

def readMessage (p : Profile) (pr : Primitives) (pk : Pub p) (c : Body p) (t : Seed p) : Field p :=
  (AlgebraicIetf.ops p pr).decode (c.C - offset p pr pk t)

private theorem recover_self (p : Profile) (pr : Primitives) (pk : Pub p) (m : Field p) (t : Seed p) :
    readMessage p pr pk ((pke p pr).encrypt pk m t) t = m := by
  let o := AlgebraicIetf.ops p pr
  have eq : ((pke p pr).encrypt pk m t).C - offset p pr pk t = o.encode m := by
    funext i j
    change ((offset p pr pk t) i j + (o.encode m) i j) - (offset p pr pk t) i j = (o.encode m) i j
    exact add_sub_cancel_left _ _
  exact (congrArg o.decode eq).trans (Figure5MessageCodec.decode_encode p pr m)

/-- A collision at one chosen plaintext suffices to recover the actual
unknown plaintext with the sampled seed, irrespective of decryption noise. -/
theorem recover_collision (p : Profile) (pr : Primitives) (pk : Pub p) (m₀ m : Field p) (r t : Seed p)
    (same : (pke p pr).encrypt pk m₀ r = (pke p pr).encrypt pk m₀ t) :
    readMessage p pr pk ((pke p pr).encrypt pk m r) t = m := by
  rw [(profile_coincidence p pr pk m₀ m r t).mp same]
  exact recover_self p pr pk m t

/-- Uses one fresh private encryption seed and the public key. -/
def offsetGuess (p : Profile) (pr : Primitives) : Figure5RevealIND.Attack (Pub p) (Body p) (Field p) :=
  fun pk c => do
    let t ← $ᵗ Seed p
    return readMessage p pr pk c t

def offsetAdv (p : Profile) (pr : Primitives) (dummy : Field p) : ℝ :=
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p pr))) 1 1
    (Figure5RevealIND.adversary dummy (offsetGuess p pr))))
    (Figure5RevealIND.complete _ (Figure5Profile.real_keys p pr) dummy _)

theorem pair_le_recovery (p : Profile) (pr : Primitives) (m₀ : Field p) :
    expect (pke p pr).keygen (fun keys => pair (pke p pr) keys.1 m₀ m₀) ≤
      searchAdvantage (Figure5RevealIND.recover (pke p pr) (offsetGuess p pr)) := by
  unfold searchAdvantage Figure5RevealIND.recover
  rw [bind_mass]
  apply UCandidateAverage.expect_le; intro keys
  rw [uniform_mass]
  apply (mean_const (X:=Field p) _).symm.le.trans
  apply mean_le; intro m
  simp only [offsetGuess,bind_assoc,pure_bind,uniform_then,pair]
  apply mean_le; intro r
  apply mean_le; intro t
  have hrec := recover_collision p pr keys.1 m₀ m r t
  unfold eqScore
  split
  next hit => simp [hrec hit,probOutput_pure]
  · exact ENNReal.toReal_nonneg

/-- The expected point-mass cap on honest public keys is bounded in terms
of one ordinary IND-CPA tester. The only additive term inside the square
root is the uniform plaintext guessing probability. -/
theorem average_cap_offset (p : Profile) (pr : Primitives) (m₀ : Field p) :
    expect (pke p pr).keygen (fun keys => cap (pke p pr) keys.1 m₀) ≤
      Real.sqrt (offsetAdv p pr m₀ + 1/(2:ℝ)^(8*p.secBytes)) := by
  have b := Figure5RevealIND.to_indCPA (pke p pr) (real_keys p pr) m₀ (offsetGuess p pr)
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at b
  apply Real.le_sqrt_of_sq_le
  apply (expect_sq (pke p pr).keygen (real_keys p pr) _).trans
  apply le_trans _ ((pair_le_recovery p pr m₀).trans b)
  apply UCandidateAverage.expect_le; intro k
  apply le_of_eq (Real.sq_sqrt _)
  unfold pair mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro r _
  apply div_nonneg _ (by positivity)
  exact Finset.sum_nonneg fun t _ => by unfold eqScore; split <;> norm_num

end
end Frodo.Security.Figure5CipherAtom
