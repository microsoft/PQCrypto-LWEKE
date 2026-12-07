import IetfFrodoKEM
import Proofs.IetfCodecs
import CRef_to_Lean.ReferenceAPI

/-! # The extracted scalar C callers implement the IETF byte algorithms

The public results below compare successful execution of the source-derived
instruction stream with the IETF algorithm on the same random draw and byte
buffers. The arguments are universal: encapsulation admits any byte string
of public-key length, and decapsulation admits independently chosen ciphertext
and secret-key bytes of the required lengths. No validity predicate, recovery
hypothesis, or algebraic correctness assumption is needed. The C artifact's
source-lowering and external-call boundaries are documented separately.
-/
namespace Frodo.CRefIetfRefinement

open KEM KEM.Caller KEM.Caller.Heap

/-- Interpret the IETF's key-generation coins in the randombytes ABI. -/
private def keyCoins {p : Profile} (r : Ietf.KeyCoins p) : KEM.KeyCoins p :=
  ⟨r.s, r.seedSE, r.z⟩

/-- Interpret the IETF's encapsulation coins in the randombytes ABI. -/
private def encCoins {p : Profile} (r : Ietf.EncCoins p) : KEM.EncCoins p :=
  ⟨r.u, r.salt⟩

private def publicView {p : Profile} (x : KEM.Public p) : Ietf.Public p :=
  ⟨x.seedA, x.b⟩

private def secretView {p : Profile} (x : KEM.Secret p) : Ietf.Secret p :=
  ⟨x.s, publicView x.pk, x.st, x.pkh⟩

private def bodyView {p : Profile} (x : KEM.CipherBody p) : Ietf.CipherBody p :=
  ⟨x.c1, x.c2⟩

private def cipherView {p : Profile} (x : KEM.Cipher p) : Ietf.Cipher p :=
  ⟨bodyView x.body, x.salt⟩

private theorem bodyView_eq {p : Profile} (x y : KEM.CipherBody p) :
    bodyView x = bodyView y ↔ x = y := by
  cases x; cases y; simp [bodyView]

private theorem key_bytes (p : Profile) (r : Ietf.KeyCoins p) :
    KEM.keygenBytes p KEM.fipsPrimitives (keyCoins r) = Ietf.KeyGenInternal p Ietf.concrete r.s r.seedSE r.z := by
  rfl

private theorem enc_bytes (p : Profile) (pk : Bytes p.pkBytes) (r : Ietf.EncCoins p) :
    KEM.encapsBytes p KEM.fipsPrimitives pk (encCoins r) = Ietf.Encapsulate p Ietf.concrete pk r := by
  rfl

private theorem dec_fields {p : Profile} (sk : KEM.Secret p) (ct : KEM.Cipher p) :
    KEM.decaps KEM.fipsPrimitives sk ct =
      Ietf.decaps Ietf.concrete (secretView sk) (cipherView ct) := by
  rw [Ietf.decaps_packed]
  let μ := KEM.decrypt sk.st ct.body
  let d := KEM.derive p KEM.fipsPrimitives sk.pkh μ ct.salt
  let expected := KEM.encrypt KEM.fipsPrimitives sk.pk μ d.1
  change KEM.finish KEM.fipsPrimitives ct (if expected = ct.body then d.2 else sk.s) =
    Ietf.finish Ietf.concrete (cipherView ct)
      (if bodyView expected = bodyView ct.body then d.2 else sk.s)
  by_cases h : expected = ct.body
  · rw [if_pos h, if_pos ((bodyView_eq _ _).2 h)]; rfl
  · rw [if_neg h, if_neg (fun h' => h ((bodyView_eq _ _).1 h'))]; rfl

private theorem dec_bytes (p : Profile) (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    KEM.decapsBytes p KEM.fipsPrimitives sk ct = Ietf.Decapsulate p Ietf.concrete ct sk := by
  exact dec_fields (KEM.parseSecret p sk) (KEM.parseCipher p ct)

/-- The extracted keypair caller returns status zero and the IETF public and
secret keys byte for byte when its single entropy draw supplies these coins. -/
theorem keygen {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (r : Ietf.KeyCoins p) :
    let run := execute (sourceProgram p .keygen)
      (referenceHelpers p (fixedDraw ((r.s.append r.seedSE).append r.z) rest)) s v
    let spec := Ietf.KeyGenInternal p Ietf.concrete r.s r.seedSE r.z
    run.status = 0 ∧ run.outputs = [("pk", Ietf.octets spec.1), ("sk", Ietf.octets spec.2)] := by
  have h := reference_keygen p rest s v (keyCoins r)
  dsimp only at h ⊢
  rw [key_bytes] at h
  exact h

/-- The extracted encapsulation caller returns status zero and the IETF
ciphertext and shared secret, for every public-key buffer and coin string. -/
theorem encaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (pk : Bytes p.pkBytes) (r : Ietf.EncCoins p) :
    let run := execute (sourceProgram p .encaps)
      (referenceHelpers p (fixedDraw (r.u.append r.salt) rest)) s (withBytes v "pk" pk)
    let spec := Ietf.Encapsulate p Ietf.concrete pk r
    run.status = 0 ∧ run.outputs = [("ct", Ietf.octets spec.1), ("ss", Ietf.octets spec.2)] := by
  have h := reference_encaps_input p rest s v pk (encCoins r)
  dsimp only at h ⊢
  rw [enc_bytes] at h
  exact h

/-- The extracted decapsulation caller returns the same shared secret as the
IETF algorithm in both the acceptance and implicit-rejection branches. -/
theorem decaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    let inputs := withBytes (withBytes v "sk" sk) "ct" ct
    let run := execute (sourceProgram p .decaps) (referenceHelpers p rest) s inputs
    run.status = 0 ∧ run.outputs = [("ss", Ietf.octets (Ietf.Decapsulate p Ietf.concrete ct sk))] := by
  have h := reference_decaps_inputs p rest s v sk ct
  dsimp only at h ⊢
  rw [dec_bytes] at h
  exact h

end Frodo.CRefIetfRefinement
