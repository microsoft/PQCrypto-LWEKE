import SecurityProofs.Figure5.CipherAtomIND
import SecurityProofs.Figure5.KeyTypes
import SecurityProofs.Figure5.CipherAtomOffset
import SecurityProofs.Figure5.FreshAcceptAverage

/-! One explicitly described IND-CPA experiment can upper-bound the
unlisted-ciphertext term for seeded FrodoPKE at every profile. -/
namespace Frodo.Security.Figure5Profile
open Frodo OracleComp Games USimulation Figure5CipherAtom Figure5FreshAccept UCCAAverage
open Frodo.KEM (Profile)
open Figure5Wire (decodeField)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] finitePub finiteSK bytesSampler

def zeroMessage (p : Profile) : Field p := Vector.replicate p.secBytes 0
def secondMessage (p : Profile) : Field p := Vector.replicate p.secBytes 1

theorem zero_ne_second (p : Profile) : zeroMessage p ≠ secondMessage p := by
  have pos : 0 < p.secBytes := by obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide
  intro eq
  have z := congrArg (fun m : Field p => m[0]'pos) eq
  simp [zeroMessage,secondMessage] at z

def seededFailure (p : Profile) (h : Ietf.Primitives) : ℝ :=
  (STSecret.oneKeyFailure (STU.ofFrodo (pke p h)) (real_keys p h)).toReal

def collisionTestAdv (p : Profile) (h : Ietf.Primitives) : ℝ :=
  testAdv (pke p h) (real_keys p h) (zeroMessage p) (secondMessage p)

theorem average_cipher_cap (p : Profile) (h : Ietf.Primitives) :
    expect (pke p h).keygen (fun k => cap (pke p h) k.1 (zeroMessage p)) ≤
      Real.sqrt (collisionTestAdv p h + 2 * seededFailure p h) :=
  average_cap (pke p h) (real_keys p h) _ _ (zero_ne_second p)

theorem unlisted_to_collision_test (p : Profile) (h : Ietf.Primitives) (A : DecapObserver p) (qD : ℕ)
    (bound : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD) :
    (probOutput (game (pke p h) (wire p) (decodeField p.secBytes) A) true).toReal ≤
      (qD:ℝ) * Real.sqrt (collisionTestAdv p h + 2 * seededFailure p h) := by
  apply (average (pke p h) (wire p) (Figure5G2Collision.profile_separated p)
    (decodeField p.secBytes) A qD bound (fun pk => cap (pke p h) pk (zeroMessage p))
    (fun _ => Real.sqrt_nonneg _) (fun pk m c => profile_atom p h pk m _ c)).trans
  exact mul_le_mul_of_nonneg_left (average_cipher_cap p h) (Nat.cast_nonneg _)

/-- The alternative IND tester recovers a uniformly random message by
subtracting an independently sampled encryption mask. -/
theorem unlisted_to_offset_test (p : Profile) (h : Ietf.Primitives) (A : DecapObserver p) (qD : ℕ)
    (bound : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD) :
    (probOutput (game (pke p h) (wire p) (decodeField p.secBytes) A) true).toReal ≤
      (qD:ℝ) * Real.sqrt (offsetAdv p h (zeroMessage p) + 1/(2:ℝ)^(8*p.secBytes)) := by
  apply (average (pke p h) (wire p) (Figure5G2Collision.profile_separated p)
    (decodeField p.secBytes) A qD bound (fun pk => cap (pke p h) pk (zeroMessage p))
    (fun _ => Real.sqrt_nonneg _) (fun pk m c => profile_atom p h pk m _ c)).trans
  exact mul_le_mul_of_nonneg_left (average_cap_offset p h _) (Nat.cast_nonneg _)

end
end Frodo.Security.Figure5Profile
