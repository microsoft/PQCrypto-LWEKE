import SecurityProofs.Figure5.Profile

/-! The 64 little-endian Frodo message symbols embed the full byte
plaintext injectively into its 8 by 8 matrix over the profile ring. -/
namespace Frodo.Security.Figure5MessageCodec
open Frodo Frodo.Ietf
open Frodo.KEM (Profile)

private theorem params (p : Profile) : Encoding.supported p.d p.b := by
  rcases p with ⟨l,v,g⟩
  cases l <;> simp [Encoding.supported,KEM.Profile.d,KEM.Profile.b]

private theorem index (c : Fin 64) : cellIndex (cellRow c) (cellCol c) = c :=
  Fin.ext (Nat.div_add_mod c.val 8)

private theorem chunk (p : Profile) (v : BitVec p.b) : dc p (ec p v) = v := by
  unfold dc ec
  rw [BitVec.toNat_ofNat,Encoding.decode_mod p.d p.b _ (params p),
    Encoding.decode_encode p.d p.b _ (params p) v.isLt]
  simp

theorem ietf_roundtrip (p : Profile) (m : Bytes p.secBytes) : Decode p (Encode p m) = m := by
  unfold Decode Encode
  simp only [index,chunk,messageChunk]
  rw [Encoding.message_roundtrip (params p)]
  apply Vector.ext
  intro i hi
  simp [Vector.get]

theorem decode_encode (p : Profile) (pr : Primitives) (m : Bytes p.secBytes) :
    (AlgebraicIetf.ops p pr).decode ((AlgebraicIetf.ops p pr).encode m) = m :=
  ietf_roundtrip p m

theorem encode_injective (p : Profile) (pr : Primitives) :
    Function.Injective (AlgebraicIetf.ops p pr).encode :=
  Function.LeftInverse.injective (f:=(AlgebraicIetf.ops p pr).encode) (g:=(AlgebraicIetf.ops p pr).decode) (decode_encode p pr)

/-- At fixed public key and encryption seed, a ciphertext is compatible
with at most one message. The offset in the second ciphertext block is
common to all messages. -/
theorem encrypt_injective (p : Profile) (pr : Primitives)
    (pk : Figure5Profile.Pub p) (r : Figure5Profile.Seed p) :
    Function.Injective (fun m => (Figure5Profile.pke p pr).encrypt pk m r) := by
  intro a b h
  apply encode_injective p pr
  funext i j
  have eq := congrArg (fun body : Figure5Profile.Body p => body.C i j) h
  exact add_left_cancel eq

end Frodo.Security.Figure5MessageCodec
