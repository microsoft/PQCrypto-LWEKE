import CRef_to_Lean.CallerHeapEvents
import CRef_to_Lean.CallerHeapTailBytes
import CRef_to_Lean.ShakeBytes

namespace Frodo.KEM.Caller.Heap

abbrev scalarHelpers {σ} (rest : HelperStep σ) : HelperStep σ :=
  withScalarShake (scalarStep rest)

private def ret (slot size : Nat) := Arg.data (atom (symbol slot) 0 size)

private def suffix (p : Profile) : List Event :=
  let k := 8*p.n
  let b := 2*k
  [⟨"frodo_reduce_q",[ret 9 b,.scalar k,.scalar p.d],b⟩,
   ⟨"ct_verify",[ret 0 b,ret 15 b,.scalar k],1⟩,
   ⟨"ct_verify",[ret 1 128,ret 14 128,.scalar 64],1⟩,
   ⟨"mask_or",[ret 16 1, ret 17 1],1⟩,
   ⟨"ct_select",[.data (atom (symbol 5) p.seedSEBytes p.secBytes),.data (atom "sk" 0 p.secBytes),
      .scalar p.secBytes,ret 18 1],p.secBytes⟩,
   ⟨xofName p,[.data (atom "ct" 0 p.ctBytes ++ atom (symbol 19) 0 p.secBytes),.scalar p.secBytes],p.secBytes⟩]

private theorem suffix_shape (p : Profile) :
    (sourceTrace p .decaps).events.drop 15 = suffix p ∧ 15 ≤ (sourceTrace p .decaps).events.length := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,by decide⟩

private theorem wire_cat (f : ByteValuation) (a b : Wire) :
    wireBytes f (a++b) = wireBytes f a ++ wireBytes f b := List.flatMap_append

private theorem arg_ret (f : ByteValuation) (i n : Nat) :
    argValue f (ret i n) = .bytes (resultBytes f i n) := rfl

private theorem public_region {σ} (step : HelperStep σ) (es : List Event) (initial : ReplayState σ)
    (name : String) (away : ∀ n, name ≠ symbol n) (off length : Nat) :
    region (replayEvents step initial es).lookup name off length =
      region initial.lookup name off length := by
  simp [region,spanBytes,source_input step es initial name away]

/-- All six decapsulation suffix contracts follow from operations that are
executed on the actual byte windows. The first fifteen helpers can have
arbitrary behavior. No mathematical premise about their replies is needed
for the local suffix contracts. -/
theorem source_decaps_tail {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let helper := scalarHelpers rest
    let initial : ReplayState σ := ⟨s,0,valuation v⟩
    let ct := argumentBuffer initial.lookup "ct" p.ctBytes
    let sk := argumentBuffer initial.lookup "sk" p.skBytes
    let f := (replayEvents helper initial (sourceTrace p .decaps).events).lookup
    DecapTail p fipsPrimitives ct sk f := by
  intro helper initial ct sk f
  have sh := suffix_shape p
  have rows := equations_drop (source_equations p .decaps helper s v) 15 sh.2
  change Equations helper f 15 ((sourceTrace p .decaps).events.drop 15) at rows
  rw [sh.1] at rows
  rcases rows with ⟨⟨s15,h15⟩,⟨s16,h16⟩,⟨s17,h17⟩,⟨s18,h18⟩,⟨s19,h19⟩,⟨s20,h20⟩,_⟩
  dsimp only [suffix,List.map_cons,List.map_nil] at h15 h16 h17 h18 h19 h20
  simp only [arg_ret,argValue,wire_cat,
    show symbol 15 = "@15" by decide, show symbol 16 = "@16" by decide,
    show symbol 17 = "@17" by decide, show symbol 18 = "@18" by decide,
    show symbol 19 = "@19" by decide, show symbol 20 = "@20" by decide] at h15 h16 h17 h18 h19 h20
  have sk0 (k : Nat) : "sk" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have ct0 (k : Nat) : "ct" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have skRead : wireBytes f (atom "sk" 0 p.secBytes) = (octets sk).take p.secBytes := by
    rw [atom_region,public_region helper _ initial "sk" sk0,argumentBuffer_bytes _ _ (by decide)]
    change region _ "sk" 0 _ = (region _ "sk" 0 _).take _
    rw [region_take]; simp [Profile.skBytes]
  have ctRead : wireBytes f (atom "ct" 0 p.ctBytes) = octets ct := by
    rw [atom_region,public_region helper _ initial "ct" ct0,argumentBuffer_bytes _ _ (by decide)]; rfl
  have suffixRead : wireBytes f (atom (symbol 5) p.seedSEBytes p.secBytes) =
      (resultBytes f 5 (p.seedSEBytes+p.secBytes)).drop p.seedSEBytes := by
    rw [atom_region,result_slice]
  constructor
  · rw [h15]
    exact reduceBuffer_words p _ 8 p.n
  · rw [h16]
    exact scalarStep_verify_bytes rest s16 8 p.n _ _
  · rw [h17]
    exact scalarStep_verify_bytes rest s17 8 8 _ _
  · intro a b ha hb
    change resultBytes f 18 1 = octets (helper s18 "mask_or" [.bytes (resultBytes f 16 1),.bytes (resultBytes f 17 1)] 1).2 at h18
    rw [ha,hb] at h18
    change resultBytes f 18 1 = octets (Vector.replicate 1 (promotedOr _ _)) at h18
    rw [h18,promotedOr_value]
    rfl
  · intro mask hm good
    change resultBytes f 19 p.secBytes = octets (helper s19 "ct_select" [.bytes (wireBytes f (atom (symbol 5) p.seedSEBytes p.secBytes)),.bytes (wireBytes f (atom "sk" 0 p.secBytes)),.scalar p.secBytes,.bytes (resultBytes f 18 1)] p.secBytes).2 at h19
    rw [hm] at h19
    rw [h19]
    change octets ((scalarStep rest s19 "ct_select" _ p.secBytes).2) = _
    rw [scalarStep_select_bytes rest s19 p.secBytes _ _ mask
      (by rw [atom_region,region_length]) (by rw [atom_region,region_length]) good,suffixRead,skRead]
  · simp only [List.map_cons, List.map_nil, argValue, wire_cat] at h20
    rw [h20]
    change octets ((withScalarShake (scalarStep rest) s20 (xofName p)
      [.bytes (_ ++ _),.scalar p.secBytes] p.secBytes).2) = _
    rw [withScalarShake_call,ctRead]; rfl

/-- Public decapsulation on arbitrary serialized keys and ciphertexts.
Only the first fifteen local helper obligations remain. The comparison,
implicit rejection, key selection and final scalar SHAKE are discharged. -/
theorem source_decaps_of_prefix {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let step := scalarHelpers rest
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let result := execute (sourceProgram p .decaps) step s v
    DecapPrefix p fipsPrimitives ct sk f →
      result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  intro step ct sk f result pre
  exact source_decaps_bytes p step s v pre (source_decaps_tail p rest s v)

end Frodo.KEM.Caller.Heap
