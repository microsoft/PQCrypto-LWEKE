import CRef_to_Lean.CallerCertificates
import CRef_to_Lean.EncapContracts
import CRef_to_Lean.DecapRaw

/-! Functional replay of the literal, source-extracted C traces. -/
namespace Frodo.KEM.Caller

private theorem source_status (p : Profile) (path : SourcePath) :
    (sourceTrace p path).status =
      (match path with | .keygenFailure | .encapsFailure => 1 | _ => 0) := by
  obtain ⟨l,v,g⟩ := p
  cases path <;> cases l <;> cases v <;> cases g <;> rfl

private theorem source_failure_output (p : Profile) :
    (sourceTrace p .keygenFailure).outputs = [] ∧ (sourceTrace p .encapsFailure).outputs = [] := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,rfl⟩

private theorem initial_pk (p : Profile) (f : ByteValuation) :
    pkRaw p f = octets (argumentBuffer f "pk" p.pkBytes) := by
  rw [argumentBuffer_bytes f "pk" (by decide)]
  unfold pkRaw
  generalize p.pkBytes = n
  cases n <;> simp [atom,wireBytes,spanBytes]

/-- All observable byte outputs of an actual extracted caller DAG. The
successful paths use the local helper-reply contracts for eight, fifteen,
and twenty-one events. Both entropy-failure paths publish no output writes.
The encapsulation and decapsulation inputs are read from the initial memory.
The state threaded through the raw-byte helper implementation is arbitrary. -/
structure SourceReplayAgreement {σ : Type} (step : HelperStep σ) (oracle : σ)
    (lookup : ByteValuation) (p : Profile) : Prop where
  keygen : ∀ k : KeyCoins p,
    let t := sourceTrace p .keygen
    let initial : ReplayState σ := ⟨oracle,0,lookup⟩
    let result := replayTrace step initial t
    KeygenCallContracts p fipsPrimitives k (replayEvents step initial t.events).lookup →
      result.status = 0 ∧ result.outputs =
        [("pk", octets (keygenBytes p fipsPrimitives k).1), ("sk", octets (keygenBytes p fipsPrimitives k).2)]
  encaps : ∀ e : EncCoins p,
    let t := sourceTrace p .encaps
    let pk := argumentBuffer lookup "pk" p.pkBytes
    let initial : ReplayState σ := ⟨oracle,0,lookup⟩
    let result := replayTrace step initial t
    ShakeContract step p fipsPrimitives →
    EncapCallContracts p fipsPrimitives e (replayEvents step initial (t.events.take 14)).lookup →
      result.status = 0 ∧ result.outputs =
        [("ct", octets (encapsBytes p fipsPrimitives pk e).1), ("ss", octets (encapsBytes p fipsPrimitives pk e).2)]
  decaps :
    let t := sourceTrace p .decaps
    let ct := argumentBuffer lookup "ct" p.ctBytes
    let sk := argumentBuffer lookup "sk" p.skBytes
    let initial : ReplayState σ := ⟨oracle,0,lookup⟩
    let f := (replayEvents step initial t.events).lookup
    let result := replayTrace step initial t
    DecapPrefix p fipsPrimitives ct sk f → DecapTail p fipsPrimitives ct sk f →
      result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))]
  entropyFailure :
    let initial : ReplayState σ := ⟨oracle,0,lookup⟩
    let key := replayTrace step initial (sourceTrace p .keygenFailure)
    let enc := replayTrace step initial (sourceTrace p .encapsFailure)
    (key.status = 1 ∧ key.outputs = []) ∧ (enc.status = 1 ∧ enc.outputs = [])

/-- One statement connecting every C-derived path to the paper's byte API.
Instantiate the three sets of premises using the linked helper implementation. -/
theorem source_replay {σ : Type} (step : HelperStep σ) (oracle : σ)
    (lookup : ByteValuation) (p : Profile) : SourceReplayAgreement step oracle lookup p := by
  constructor
  · intro k t initial result localCalls
    refine ⟨source_status p .keygen, ?_⟩
    have ht := source_keygen p k
    dsimp only [t] at localCalls
    rw [← ht] at localCalls
    change (replayTrace step initial (sourceTrace p .keygen)).outputs = _
    rw [← ht]
    exact keygen_replay_of_call_contracts step initial p fipsPrimitives k localCalls
  · intro e t pk initial result good localCalls
    refine ⟨source_status p .encaps, ?_⟩
    have ht := source_encaps p pk e
    dsimp only [t] at localCalls
    rw [← ht] at localCalls
    change (replayTrace step initial (sourceTrace p .encaps)).outputs = _
    rw [← ht]
    exact encaps_replay_of_call_contracts step oracle lookup p fipsPrimitives pk e good (initial_pk p lookup) localCalls
  · intro t ct sk initial f result pre tail
    refine ⟨source_status p .decaps, ?_⟩
    have ht := source_decaps p ct sk
    dsimp only [f,t] at pre tail
    rw [← ht] at pre tail
    change (replayTrace step initial (sourceTrace p .decaps)).outputs = _
    rw [← ht]
    exact decap_replay_of_call_contracts step initial p fipsPrimitives ct sk pre tail
  · intro initial key enc
    obtain ⟨hk,he⟩ := source_failure_output p
    exact ⟨⟨source_status p .keygenFailure, by simp [key,replayTrace,hk]⟩,
           ⟨source_status p .encapsFailure, by simp [enc,replayTrace,he]⟩⟩

end Frodo.KEM.Caller
