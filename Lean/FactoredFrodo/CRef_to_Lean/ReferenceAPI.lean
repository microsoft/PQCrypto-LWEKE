import CRef_to_Lean.GeneratorSlots
import CRef_to_Lean.GeneratorRaw
import CRef_to_Lean.ArithmeticSlotsConcrete
import CRef_to_Lean.ScalarSamplesEntropy
import CRef_to_Lean.CallerHeapBounds

/-! Public functional correctness of the extracted scalar reference program.
The external bytes for a successful entropy draw are explicit, as in the
paper's deterministic algorithms parameterized by coins. All internal
caller helper operations are installed in the same byte-level dispatch.
This theorem ranges over extracted C programs; C-to-instruction lowering,
native object layout and external C verification are described separately. -/
namespace Frodo.KEM.Caller.Heap

/-- The fallback may have arbitrary behavior on operations outside the
reached helper ABI. No functional hypothesis about the fallback is needed. -/
abbrev referenceHelpers {σ} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  arithmeticHelpers p (generatorStep p rest)

theorem concrete_generators {σ} (p : Profile) (rest : HelperStep σ) :
    GeneratorDispatch p (referenceHelpers p rest) := by
  constructor
  · intro s st err a sm em seed hs he ha
    exact generator_as_reply p rest s st err a sm em seed hs he ha
  · intro s st err a sm em seed hs he ha
    exact generator_sa_reply p rest s st err a sm em seed hs he ha

theorem concrete_draw {σ} (p : Profile) {n} (coins : Bytes n) (rest : HelperStep σ) :
    ReturnsDraw (referenceHelpers p (fixedDraw coins rest)) coins := by
  intro s
  change (fixedDraw coins rest s "randombytes" [.scalar n] n).2 = coins
  exact fixedDraw_returns coins rest s

theorem reference_keygen {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (k : KeyCoins p) :
    let result := execute (sourceProgram p .keygen) (referenceHelpers p (fixedDraw (keyDraw p k) rest)) s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives k).1),("sk",octets (keygenBytes p fipsPrimitives k).2)] := by
  apply source_keygen_packing
  exact ⟨source_keygen_draw p _ s v k (concrete_draw p _ rest),
    keygen_generator_slot p _ (concrete_generators p _) s v⟩

theorem reference_encaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (e : EncCoins p) :
    let result := execute (sourceProgram p .encaps) (referenceHelpers p (fixedDraw (encDraw p e) rest)) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk e).1),("ss",octets (encapsBytes p fipsPrimitives pk e).2)] := by
  apply source_encaps_packing
  have ops := encaps_arithmetic_slots p _ (concrete_arithmetic_dispatch p (generatorStep p (fixedDraw (encDraw p e) rest))) s v
  exact ⟨source_encaps_draw p _ s v e (concrete_draw p _ rest),
    encaps_generator_slot p _ (concrete_generators p _) s v,ops.multiplyB,ops.encode,ops.add⟩

theorem reference_decaps {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let result := execute (sourceProgram p .decaps) (referenceHelpers p rest) s v
    result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  apply source_decaps_packing
  have ops := decaps_arithmetic_slots p _ (concrete_arithmetic_dispatch p (generatorStep p rest)) s v
  exact ⟨ops.multiplyBS,ops.subtract,ops.decode,decaps_generator_slot p _ (concrete_generators p rest) s v,
    ops.multiplySB,ops.encode,ops.add⟩

theorem reference_failure {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let step := referenceHelpers p rest
    let key := execute (sourceProgram p .keygenFailure) step s v
    let enc := execute (sourceProgram p .encapsFailure) step s v
    (key.status = 1 ∧ key.outputs = []) ∧ (enc.status = 1 ∧ enc.outputs = []) := by
  dsimp only
  rw [source_heap_execution,source_heap_execution]
  exact (source_replay _ s (valuation v) p).entropyFailure

/-- Install any typed byte vector in one caller object, retaining the initial
values of all other objects. -/
def withBytes {n} (v : ByteValuation) (name : String) (data : Bytes n) : ByteValuation :=
  fun key i => if key = name then data[i]?.getD 0 else v key i

theorem argument_withBytes {n} (v : ByteValuation) (name : String) (data : Bytes n)
    (ordinary : name ≠ "$zero") :
    argumentBuffer (valuation (withBytes v name data)) name n = data := by
  apply Vector.ext
  intro i hi
  simp only [argumentBuffer,Vector.getElem_ofFn]
  change (if name = "$zero" then 0 else withBytes v name data name i) = data[i]
  simp [ordinary,withBytes,Vector.getElem?_eq_getElem hi]

/-- Every byte vector of the public-key size is admitted by the caller. -/
theorem reference_encaps_input {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (pk : Bytes p.pkBytes) (e : EncCoins p) :
    let result := execute (sourceProgram p .encaps) (referenceHelpers p (fixedDraw (encDraw p e) rest)) s
      (withBytes v "pk" pk)
    result.status = 0 ∧ result.outputs = [("ct",octets (encapsBytes p fipsPrimitives pk e).1),
      ("ss",octets (encapsBytes p fipsPrimitives pk e).2)] := by
  have h := reference_encaps p rest s (withBytes v "pk" pk) e
  simpa only [argument_withBytes v "pk" pk (by decide)] using h

/-- Any serialized secret key and ciphertext may be supplied independently
of key generation or encapsulation. -/
theorem reference_decaps_inputs {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    let inputs := withBytes (withBytes v "sk" sk) "ct" ct
    let result := execute (sourceProgram p .decaps) (referenceHelpers p rest) s inputs
    result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  let inputs := withBytes (withBytes v "sk" sk) "ct" ct
  have hc : argumentBuffer (valuation inputs) "ct" p.ctBytes = ct :=
    argument_withBytes _ _ _ (by decide)
  have hs : argumentBuffer (valuation inputs) "sk" p.skBytes = sk := by
    apply Vector.ext
    intro i hi
    simp only [argumentBuffer,Vector.getElem_ofFn]
    change ((if "sk" = "$zero" then 0 else withBytes (withBytes v "sk" sk) "ct" ct "sk" i)) = sk[i]
    simp [withBytes,Vector.getElem?_eq_getElem hi]
  have h := reference_decaps p rest s inputs
  simpa only [hs,hc] using h

/-- All public operations of a reference profile. The initial valued byte
objects can hold any public key, secret key and ciphertext of the required
lengths, and any prior contents of the writable buffers. -/
structure ReferenceAgreement {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) : Prop where
  keygen : ∀ k : KeyCoins p,
    let result := execute (sourceProgram p .keygen) (referenceHelpers p (fixedDraw (keyDraw p k) rest)) s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives k).1),("sk",octets (keygenBytes p fipsPrimitives k).2)]
  encaps : ∀ e : EncCoins p,
    let result := execute (sourceProgram p .encaps) (referenceHelpers p (fixedDraw (encDraw p e) rest)) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk e).1),("ss",octets (encapsBytes p fipsPrimitives pk e).2)]
  decaps :
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let result := execute (sourceProgram p .decaps) (referenceHelpers p rest) s v
    result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))]
  failure :
    let step := referenceHelpers p rest
    let key := execute (sourceProgram p .keygenFailure) step s v
    let enc := execute (sourceProgram p .encapsFailure) step s v
    (key.status = 1 ∧ key.outputs = []) ∧ (enc.status = 1 ∧ enc.outputs = [])
  failureBuffers :
    let keep (prog : Program) (name : String) :=
      let initial := objectBytes v prog.objects
      fetch (run (referenceHelpers p rest) initial s prog.code).1 name = fetch initial name
    (keep (sourceProgram p .keygenFailure) "pk" ∧ keep (sourceProgram p .keygenFailure) "sk") ∧
    (keep (sourceProgram p .encapsFailure) "ct" ∧ keep (sourceProgram p .encapsFailure) "ss")
  memory : ∀ (path : SourcePath) (entropy : HelperStep σ),
    let prog := sourceProgram p path
    let mem := objectBytes v prog.objects
    let step := referenceHelpers p entropy
    let result := run step mem s prog.code
    runChecked step mem s prog.code = some result ∧
      ∀ name, (fetch result.1 name).length = (fetch mem name).length

/-- Byte equality with the paper specification, status, output-buffer framing
on entropy failure, and successful dynamic range checking in the source-
derived caller semantics, for each of the twelve profiles. -/
theorem reference_api {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    ReferenceAgreement p rest s v := by
  exact ⟨reference_keygen p rest s v, reference_encaps p rest s v, reference_decaps p rest s v,
    reference_failure p rest s v, failure_preserves_buffers p (referenceHelpers p rest) s v,
    fun path entropy => source_heap_no_fault p path (referenceHelpers p entropy) s v⟩

end Frodo.KEM.Caller.Heap
