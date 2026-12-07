import CRef_to_Lean.CallerHeapPrograms

namespace Frodo.KEM.Caller.Heap

set_option maxRecDepth 8192
set_option maxHeartbeats 16000000

/-- On every profile and every caller path, symbolically executing the
source's actual buffer writes and reads produces the former DAG verbatim. -/
theorem source_heap_certificate (p : Profile) (path : SourcePath) :
    certificate (sourceProgram p path) = sourceTrace p path := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> cases path <;> rfl

/-- All source-derived ranges (including zero-length ones) fit their
declared C objects. Copies have equal lengths and disjoint ranges. -/
theorem source_heap_bounds (p : Profile) (path : SourcePath) :
    bounded (sourceProgram p path) = true := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> cases path <;> rfl

private theorem source_heap_safe (p : Profile) (path : SourcePath) :
    let prog := sourceProgram p path
    initOK prog = true ∧ checked (objectsWire prog.objects) 0 prog.code = true := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> cases path <;> exact ⟨rfl,rfl⟩

/-- Physical caller execution on arbitrary initial bytes, with any stateful
helper, gives exactly the compact trace's output bytes, state and status. -/
theorem source_heap_execution {σ} (p : Profile) (path : SourcePath)
    (helper : HelperStep σ) (s : σ) (v : ByteValuation) :
    execute (sourceProgram p path) helper s v =
      replayTrace helper ⟨s,0,valuation v⟩ (sourceTrace p path) := by
  obtain ⟨hi,hf⟩ := source_heap_safe p path
  rw [execute_eq_replay _ _ _ _ hi hf,source_heap_certificate]

/-- On each entropy failure path the entire caller-supplied output buffers
retain their entry values, even when the caller supplied arbitrary bytes. -/
theorem failure_preserves_buffers {σ} (p : Profile) (helper : HelperStep σ) (s : σ)
    (v : ByteValuation) :
    let keys := sourceProgram p .keygenFailure
    let enc := sourceProgram p .encapsFailure
    let keep (prog : Program) (name : String) :=
      let initial := objectBytes v prog.objects
      fetch (run helper initial s prog.code).1 name = fetch initial name
    (keep keys "pk" ∧ keep keys "sk") ∧ (keep enc "ct" ∧ keep enc "ss") := by
  dsimp only
  refine ⟨⟨frame _ _ _ _ _ ?_,frame _ _ _ _ _ ?_⟩,frame _ _ _ _ _ ?_,frame _ _ _ _ _ ?_⟩
  all_goals
    obtain ⟨l,var,g⟩ := p
    cases l <;> cases var <;> cases g <;> rfl

/-- Key-generation output bytes in actual caller objects under the eight
local helper contracts of the source replay. -/
theorem source_keygen_bytes {σ} (p : Profile) (helper : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : KeyCoins p)
    (calls : KeygenCallContracts p fipsPrimitives coins
      (replayEvents helper ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup) :
    let result := execute (sourceProgram p .keygen) helper s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives coins).1),("sk",octets (keygenBytes p fipsPrimitives coins).2)] := by
  dsimp only
  rw [source_heap_execution]
  exact (source_replay helper s (valuation v) p).keygen coins calls

/-- Encapsulation with the public key read from the input object and the
ciphertext/shared secret read back from their mutated C buffers. -/
theorem source_encaps_bytes {σ} (p : Profile) (helper : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : EncCoins p)
    (hashOK : ShakeContract helper p fipsPrimitives)
    (calls : EncapCallContracts p fipsPrimitives coins
      (replayEvents helper ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    let result := execute (sourceProgram p .encaps) helper s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk coins).1),("ss",octets (encapsBytes p fipsPrimitives pk coins).2)] := by
  dsimp only
  rw [source_heap_execution]
  exact (source_replay helper s (valuation v) p).encaps coins hashOK calls

/-- Decapsulation for arbitrary serialized ciphertexts and secret keys under
the individual helper-reply contracts, including the C fallback branch. -/
theorem source_decaps_bytes {σ} (p : Profile) (helper : HelperStep σ) (s : σ)
    (v : ByteValuation) :
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let f := (replayEvents helper ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let result := execute (sourceProgram p .decaps) helper s v
    DecapPrefix p fipsPrimitives ct sk f → DecapTail p fipsPrimitives ct sk f →
      result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  dsimp only
  rw [source_heap_execution]
  exact (source_replay helper s (valuation v) p).decaps

end Frodo.KEM.Caller.Heap
