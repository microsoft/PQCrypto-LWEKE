import AlgebraicIetfRefinement
import CRefIetfRefinement

/-! # From the extracted scalar program to the algebraic scheme

Only this module needs both refinements. The public statements use the IETF
layer to interpret representations; they do not invoke its KEM algorithms.
Key generation exposes the actual stored bytes: at D=15 the ring-valued secret
alone does not determine the high bit of each 16-bit secret coefficient.
-/

namespace Frodo.EndToEnd
open KEM KEM.Caller KEM.Caller.Heap AlgebraicIetf

/-- The two output buffers from key generation represent the algebraic key pair. -/
theorem keygen {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (r : Ietf.KeyCoins p) :
    let run := execute (sourceProgram p .keygen)
      (referenceHelpers p (fixedDraw ((r.s.append r.seedSE).append r.z) rest)) s v
    run.status = 0 ∧ ∃ (pk : Ietf.Bytes p.pkBytes) (sk : Ietf.Bytes p.skBytes),
      run.outputs = [("pk", Ietf.octets pk), ("sk", Ietf.octets sk)] ∧
      (publicOf p (Ietf.parsePublic p pk), secretOf p (Ietf.parseSecret p sk)) =
        Algebraic.keygen (ops p Ietf.concrete) r.s r.seedSE r.z := by
  obtain ⟨hs, hb⟩ := CRefIetfRefinement.keygen p rest s v r
  exact ⟨hs, (Ietf.KeyGen p Ietf.concrete r).1, (Ietf.KeyGen p Ietf.concrete r).2, hb,
    keygen_refines p Ietf.concrete r⟩

/-- The output ciphertext represents the algebraic ciphertext and the shared secret is exact. -/
theorem encaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (pk : Ietf.Bytes p.pkBytes) (r : Ietf.EncCoins p) :
    let run := execute (sourceProgram p .encaps)
      (referenceHelpers p (fixedDraw (r.u.append r.salt) rest)) s (withBytes v "pk" pk)
    run.status = 0 ∧ ∃ (ct : Ietf.Bytes p.ctBytes) (ss : Ietf.Bytes p.secBytes),
      run.outputs = [("ct", Ietf.octets ct), ("ss", Ietf.octets ss)] ∧
      (cipherOf p (Ietf.parseCipher p ct), ss) =
        Algebraic.encaps (ops p Ietf.concrete) (publicOf p (Ietf.parsePublic p pk)) r.u r.salt := by
  obtain ⟨hs, hb⟩ := CRefIetfRefinement.encaps p rest s v pk r
  exact ⟨hs, (Ietf.Encapsulate p Ietf.concrete pk r).1, (Ietf.Encapsulate p Ietf.concrete pk r).2, hb,
    encaps_refines p Ietf.concrete pk r⟩

/-- For any two input buffers of the prescribed lengths, even independently
chosen ones, the shared secret returned by C is the algebraic result. -/
theorem decaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (sk : Ietf.Bytes p.skBytes) (ct : Ietf.Bytes p.ctBytes) :
    let run := execute (sourceProgram p .decaps) (referenceHelpers p rest) s
      (withBytes (withBytes v "sk" sk) "ct" ct)
    run.status = 0 ∧ run.outputs = [("ss", Ietf.octets
      (Algebraic.decaps (ops p Ietf.concrete) (secretOf p (Ietf.parseSecret p sk))
        (cipherOf p (Ietf.parseCipher p ct))))] := by
  simpa only [decaps_refines p Ietf.concrete sk ct] using CRefIetfRefinement.decaps p rest s v sk ct

end Frodo.EndToEnd
