import CRef_to_Lean.CallerHeapEvents

namespace Frodo.KEM.Caller.Heap

/-- Byte contracts of a scalar C packing dispatcher. All three row-major
matrix shapes used by the public API have a whole number of output bytes. -/
structure PackingDispatch {σ} (p : Profile) (step : HelperStep σ) : Prop where
  pack : ∀ s {r c} (a : List UInt8) (m : Matrix p.d r c),
    8*p.packedBytes r c = r*c*p.d → matrixBytes a m →
    octets (step s "frodo_pack" [.bytes a,.scalar (r*c),.scalar (p.packedBytes r c),.scalar p.d]
      (p.packedBytes r c)).2 = octets (KEM.pack p m)
  unpack : ∀ s r c (w : Bytes (p.packedBytes r c)),
    matrixBytes (octets (step s "frodo_unpack" [.bytes (octets w),.scalar (p.packedBytes r c),
      .scalar (r*c),.scalar p.d] (2*(r*c))).2) (widenWords (KEM.unpack p r c w))
  unpackReduced : ∀ s r c (w : Bytes (p.packedBytes r c)),
    matrixBytes (octets (step s "frodo_unpack" [.bytes (octets w),.scalar (p.packedBytes r c),
      .scalar (r*c),.scalar p.d] (2*(r*c))).2) (KEM.unpack p r c w)

structure KeygenPackFacts (p : Profile) (f : ByteValuation) : Prop where
  pack : ∀ b : Matrix p.d p.n 8, matrixBytes (resultBytes f 5 (2*(p.n*8))) b →
    resultBytes f 6 (p.packedBytes p.n 8) = octets (KEM.pack p b)

structure EncapPackFacts (p : Profile) (f : ByteValuation) : Prop where
  packB : ∀ b : Matrix p.d 8 p.n, matrixBytes (resultBytes f 6 (2*(8*p.n))) b →
    resultBytes f 7 (p.packedBytes 8 p.n) = octets (KEM.pack p b)
  unpackB : ∀ bytes : Bytes (p.packedBytes p.n 8), (pkRaw p f).drop 16 = octets bytes →
    matrixBytes (resultBytes f 9 (2*(p.n*8))) (KEM.unpack p p.n 8 bytes)
  packC : ∀ c : Matrix p.d 8 8, matrixBytes (resultBytes f 12 128) c →
    resultBytes f 13 (p.packedBytes 8 8) = octets (KEM.pack p c)

structure DecapPackFacts (p : Profile) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes)
    (f : ByteValuation) : Prop where
  unpackFirst : matrixBytes (resultBytes f 0 (2*(8*p.n))) (widenWords (KEM.unpack p 8 p.n (parseCipher p ct).body.c1))
  unpackSecond : matrixBytes (resultBytes f 1 128) (widenWords (KEM.unpack p 8 8 (parseCipher p ct).body.c2))
  unpackB : matrixBytes (resultBytes f 11 (2*(p.n*8))) (KEM.unpack p p.n 8 (parseSecret p sk).pk.b)

private def packing (p : Profile) (r c source : Nat) : Event :=
  ⟨"frodo_pack",[.data (atom (symbol source) 0 (2*(r*c))),.scalar (r*c),.scalar (p.packedBytes r c),
      .scalar p.d],p.packedBytes r c⟩

private def unpacking (p : Profile) (r c : Nat) (w : Wire) : Event :=
  ⟨"frodo_unpack",[.data w,.scalar (p.packedBytes r c),.scalar (r*c),.scalar p.d],2*(r*c)⟩

private def pkMatrix (p : Profile) (w : Wire) : Wire := spanSlice 16 (p.packedBytes p.n 8) w

private def ctFirst (p : Profile) : Wire :=
  spanSlice 0 (p.packedBytes 8 p.n) (atom "ct" 0 p.ctBytes)

private def ctSecond (p : Profile) : Wire :=
  spanSlice (p.packedBytes 8 p.n) (p.packedBytes 8 8) (atom "ct" 0 p.ctBytes)

private def embedded (p : Profile) : Wire :=
  spanSlice p.secBytes p.pkBytes (atom "sk" 0 p.skBytes)

private theorem layouts (p : Profile) :
    let key := (sourceTrace p .keygen).events
    let enc := (sourceTrace p .encaps).events.take 14
    let dec := (sourceTrace p .decaps).events
    key[6]? = some (packing p p.n 8 5) ∧
    enc[7]? = some (packing p 8 p.n 6) ∧
    enc[9]? = some (unpacking p p.n 8 (pkMatrix p (atom "pk" 0 p.pkBytes))) ∧
    enc[13]? = some (packing p 8 8 12) ∧
    dec[0]? = some (unpacking p 8 p.n (ctFirst p)) ∧
    dec[1]? = some (unpacking p 8 8 (ctSecond p)) ∧
    dec[11]? = some (unpacking p p.n 8 (pkMatrix p (embedded p))) := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl,rfl,rfl,rfl,rfl⟩

private theorem alignment (p : Profile) :
    8*p.packedBytes p.n 8 = p.n*8*p.d ∧ 8*p.packedBytes 8 p.n = 8*p.n*p.d ∧
    8*p.packedBytes 8 8 = 8*8*p.d := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

private theorem pack_reply {σ} (p : Profile) {step : HelperStep σ} (hp : PackingDispatch p step)
    {f : ByteValuation} {es : List Event} (eqs : Equations step f 0 es) {i r c src : Nat}
    (slot : es[i]? = some (packing p r c src)) (aligned : 8*p.packedBytes r c = r*c*p.d)
    (m : Matrix p.d r c) (repr : matrixBytes (resultBytes f src (2*(r*c))) m) :
    resultBytes f i (p.packedBytes r c) = octets (KEM.pack p m) := by
  obtain ⟨s,h⟩ := equation_at eqs slot
  change resultBytes f (0+i) (p.packedBytes r c) = octets (step s "frodo_pack"
    [.bytes (resultBytes f src (2*(r*c))),.scalar (r*c),.scalar (p.packedBytes r c),.scalar p.d]
    (p.packedBytes r c)).2 at h
  rw [Nat.zero_add] at h
  exact h.trans (hp.pack s _ m aligned repr)

private theorem unpack_reply {σ} (p : Profile) {step : HelperStep σ} (hp : PackingDispatch p step)
    {f : ByteValuation} {es : List Event} (eqs : Equations step f 0 es) {i r c : Nat} {w : Wire}
    (slot : es[i]? = some (unpacking p r c w)) (x : Bytes (p.packedBytes r c)) (read : wireBytes f w = octets x) :
    matrixBytes (resultBytes f i (2*(r*c))) (widenWords (KEM.unpack p r c x)) ∧
    matrixBytes (resultBytes f i (2*(r*c))) (KEM.unpack p r c x) := by
  obtain ⟨s,h⟩ := equation_at eqs slot
  change resultBytes f (0+i) (2*(r*c)) = octets (step s "frodo_unpack" [.bytes (wireBytes f w),
      .scalar (p.packedBytes r c),.scalar (r*c),.scalar p.d] (2*(r*c))).2 at h
  rw [Nat.zero_add,read] at h
  rw [h]
  exact ⟨hp.unpack s r c x,hp.unpackReduced s r c x⟩

theorem keygen_packing_slots {σ} (p : Profile) (step : HelperStep σ) (hp : PackingDispatch p step)
    (s : σ) (v : ByteValuation) :
    KeygenPackFacts p (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup := by
  exact ⟨pack_reply p hp (source_equations p .keygen step s v) (layouts p).1 (alignment p).1⟩

theorem encaps_packing_slots {σ} (p : Profile) (step : HelperStep σ) (hp : PackingDispatch p step)
    (s : σ) (v : ByteValuation) :
    EncapPackFacts p (replayEvents step ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup := by
  let f := (replayEvents step ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup
  obtain ⟨_,slot7,slot9,slot13,_⟩ := layouts p
  have eqs := source_encaps_prefix_equations p step s v
  refine ⟨pack_reply p hp eqs slot7 (alignment p).2.1, ?_, pack_reply p hp eqs slot13 (alignment p).2.2⟩
  intro x given
  apply (unpack_reply p hp eqs slot9 x ?_).2
  rw [pkMatrix,spanSlice_bytes]
  change ((pkRaw p f).drop 16).take (p.packedBytes p.n 8) = octets x
  change (pkRaw p f).drop 16 = octets x at given
  rw [given,List.take_of_length_le (by simp)]

theorem public_arg {σ} (step : HelperStep σ) (es : List Event) (initial : ReplayState σ)
    (name : String) (normal : name ≠ "#") (away : ∀ k, name ≠ symbol k) (len : Nat) :
    wireBytes (replayEvents step initial es).lookup (atom name 0 len) =
      octets (argumentBuffer initial.lookup name len) := by
  rw [atom_region,argumentBuffer_bytes _ _ normal]
  simp [region,spanBytes,source_input step es initial name away]

theorem decaps_packing_slots {σ} (p : Profile) (step : HelperStep σ) (hp : PackingDispatch p step)
    (s : σ) (v : ByteValuation) :
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    DecapPackFacts p ct sk (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup := by
  intro ct sk
  let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
  obtain ⟨_,_,_,_,slot0,slot1,slot11⟩ := layouts p
  have eqs := source_equations p .decaps step s v
  have ct0 (k : Nat) : "ct" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have sk0 (k : Nat) : "sk" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have cbytes : wireBytes f (atom "ct" 0 p.ctBytes) = octets ct := public_arg step _ _ _ (by decide) ct0 _
  have sbytes : wireBytes f (atom "sk" 0 p.skBytes) = octets sk := public_arg step _ _ _ (by decide) sk0 _
  constructor
  · apply (unpack_reply p hp eqs slot0 _ ?_).1
    rw [ctFirst,spanSlice_bytes,cbytes,List.drop_zero,(raw_cipher p ct).1]
  · apply (unpack_reply p hp eqs slot1 _ ?_).1
    rw [ctSecond,spanSlice_bytes,cbytes,(raw_cipher p ct).2.1]
  · apply (unpack_reply p hp eqs slot11 _ ?_).2
    rw [pkMatrix,spanSlice_bytes,embedded,spanSlice_bytes,sbytes,(raw_secret p sk).2.1]
    have h := (raw_public p (publicBytes (parseSecret p sk).pk)).2
    rw [parsePublic_publicBytes] at h
    rw [h,List.take_of_length_le (by simp)]

end Frodo.KEM.Caller.Heap
