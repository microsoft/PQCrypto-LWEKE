import CRef_to_Lean.PackingSlots

namespace Frodo.KEM.Caller.Heap

/-- Correctness at the six C helper interfaces, on their physical input buffers. -/
structure ArithmeticDispatch {σ} (p : Profile) (step : HelperStep σ) : Prop where
  mulSB : ∀ s b sp e (B : Matrix p.d p.n 8) (S : Matrix p.d 8 p.n) (E : Matrix p.d 8 8),
    matrixBytes b B → matrixBytes sp S → matrixBytes e E →
    matrixBytes (octets (step s "frodo_mul_add_sb_plus_e" [.bytes b,.bytes sp,.bytes e] 128).2)
      (KEM.add (mul S B) E)
  mulBS : ∀ s bp (sk : Bytes p.skBytes) (B : Matrix p.d 8 p.n),
    matrixBytes bp (widenWords B) →
    let field := ((octets sk).drop (p.secBytes+p.pkBytes)).take (2*(8*p.n))
    matrixBytes (octets (step s "frodo_mul_bs" [.bytes bp,.bytes field] 128).2)
      (mul B (reduceSecret p (parseSecret p sk).st))
  encode : ∀ s (msg : Bytes p.secBytes),
    matrixBytes (octets (step s "frodo_key_encode" [.bytes (octets msg)] 128).2) (KEM.encode p msg)
  decode : ∀ s data (m : Matrix p.d 8 8), matrixBytes data m →
    octets (step s "frodo_key_decode" [.bytes data] p.secBytes).2 = octets (KEM.decode p m)
  add : ∀ s a b (x y : Matrix p.d 8 8), matrixBytes a x → matrixBytes b y →
    matrixBytes (octets (step s "frodo_add" [.bytes a,.bytes b] 128).2) (KEM.add x y)
  addCanonical : ∀ s a b (x y : Matrix p.d 8 8), matrixBytes a x → matrixBytes b y →
    matrixBytes (octets (step s "frodo_add" [.bytes a,.bytes b] 128).2) (widenWords (KEM.add x y))
  sub : ∀ s a b (x y : Matrix p.d 8 8), matrixBytes a (widenWords x) → matrixBytes b y →
    matrixBytes (octets (step s "frodo_sub" [.bytes a,.bytes b] 128).2) (KEM.sub x y)

structure EncapArithmeticFacts (p : Profile) (f : ByteValuation) : Prop where
  multiplyB : ∀ (b : Matrix p.d p.n 8) (s : Matrix p.d 8 p.n) (e'' : Matrix p.d 8 8),
    matrixBytes (resultBytes f 9 (2*(p.n*8))) b → matrixBytes (resultBytes f 4 (2*(8*p.n))) s →
    matrixBytes (resultBytes f 8 128) e'' → matrixBytes (resultBytes f 10 128) (add (mul s b) e'')
  encode : ∀ msg : Bytes p.secBytes, (resultBytes f 1 (p.secBytes+p.saltBytes)).take p.secBytes = octets msg →
    matrixBytes (resultBytes f 11 128) (KEM.encode p msg)
  add : ∀ v m : Matrix p.d 8 8, matrixBytes (resultBytes f 10 128) v →
    matrixBytes (resultBytes f 11 128) m → matrixBytes (resultBytes f 12 128) (KEM.add v m)

structure DecapArithmeticFacts (p : Profile) (sk : Bytes p.skBytes) (f : ByteValuation) : Prop where
  multiplyBS : ∀ (b : Matrix p.d 8 p.n), matrixBytes (resultBytes f 0 (2*(8*p.n))) (widenWords b) →
    matrixBytes (resultBytes f 2 128) (mul b (reduceSecret p (parseSecret p sk).st))
  subtract : ∀ (c bs : Matrix p.d 8 8), matrixBytes (resultBytes f 1 128) (widenWords c) →
    matrixBytes (resultBytes f 2 128) bs → matrixBytes (resultBytes f 3 128) (sub c bs)
  decode : ∀ (v : Matrix p.d 8 8), matrixBytes (resultBytes f 3 128) v →
    resultBytes f 4 p.secBytes = octets (KEM.decode p v)
  multiplySB : ∀ (b : Matrix p.d p.n 8) (sp : Matrix p.d 8 p.n) (e : Matrix p.d 8 8),
    matrixBytes (resultBytes f 11 (2*(p.n*8))) b → matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 10 128) e → matrixBytes (resultBytes f 12 128) (add (mul sp b) e)
  encode : ∀ (msg : Bytes p.secBytes), resultBytes f 4 p.secBytes = octets msg →
    matrixBytes (resultBytes f 13 128) (KEM.encode p msg)
  add : ∀ (v e : Matrix p.d 8 8), matrixBytes (resultBytes f 12 128) v →
    matrixBytes (resultBytes f 13 128) e → matrixBytes (resultBytes f 14 128) (widenWords (KEM.add v e))

private def reply (i n : Nat) : Wire := atom (symbol i) 0 n

private def op (name : String) (ws : List Wire) (size : Nat) : Event :=
  ⟨name, ws.map Arg.data, size⟩

private def sField (p : Profile) : Wire :=
  spanSlice (p.secBytes+p.pkBytes) (2*(8*p.n)) (atom "sk" 0 p.skBytes)

private def msgPrefix (p : Profile) : Wire :=
  spanSlice 0 p.secBytes (reply 1 (p.secBytes+p.saltBytes))

private theorem layouts (p : Profile) :
    let enc := (sourceTrace p .encaps).events.take 14
    let dec := (sourceTrace p .decaps).events
    let sb (b sp e : Nat) := op "frodo_mul_add_sb_plus_e"
      [reply b (2*(p.n*8)),reply sp (2*(8*p.n)),reply e 128] 128
    enc[10]? = some (sb 9 4 8) ∧
    enc[11]? = some (op "frodo_key_encode" [msgPrefix p] 128) ∧
    enc[12]? = some (op "frodo_add" [reply 10 128,reply 11 128] 128) ∧
    dec[2]? = some (op "frodo_mul_bs" [reply 0 (2*(8*p.n)),sField p] 128) ∧
    dec[3]? = some (op "frodo_sub" [reply 1 128,reply 2 128] 128) ∧
    dec[4]? = some (op "frodo_key_decode" [reply 3 128] p.secBytes) ∧
    dec[12]? = some (sb 11 7 10) ∧
    dec[13]? = some (op "frodo_key_encode" [reply 4 p.secBytes] 128) ∧
    dec[14]? = some (op "frodo_add" [reply 12 128,reply 13 128] 128) := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl⟩

private theorem opReply {σ} {step : HelperStep σ} {f : ByteValuation} {es : List Event}
    (eqs : Equations step f 0 es) {i : Nat} {name : String} {ws : List Wire} {size : Nat}
    (slot : es[i]? = some (op name ws size)) :
    ∃ st, resultBytes f i size =
      octets (step st name (ws.map fun w => ArgValue.bytes (wireBytes f w)) size).2 := by
  obtain ⟨st,eq⟩ := equation_at eqs slot
  exact ⟨st, by simpa [op, List.map_map, Function.comp_def, argValue] using eq⟩

private theorem reply_bytes (f : ByteValuation) (i n : Nat) :
    wireBytes f (reply i n) = resultBytes f i n := rfl

theorem encaps_arithmetic_slots {σ} (p : Profile) (step : HelperStep σ) (hp : ArithmeticDispatch p step)
    (s : σ) (v : ByteValuation) :
    EncapArithmeticFacts p (replayEvents step ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup := by
  let f := (replayEvents step ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup
  obtain ⟨slot10,slot11,slot12,_⟩ := layouts p
  have eqs := source_encaps_prefix_equations p step s v
  obtain ⟨s10,h10⟩ := opReply eqs slot10
  obtain ⟨s11,h11⟩ := opReply eqs slot11
  obtain ⟨s12,h12⟩ := opReply eqs slot12
  simp only [List.map_cons,List.map_nil,reply_bytes,msgPrefix,spanSlice_bytes,List.drop_zero] at h10 h11 h12
  constructor
  · intro b sp e hb hs he
    rw [h10]
    exact hp.mulSB s10 _ _ _ b sp e hb hs he
  · intro msg hm
    rw [h11,hm]
    exact hp.encode s11 msg
  · intro a b ha hb
    rw [h12]
    exact hp.add s12 _ _ a b ha hb

theorem decaps_arithmetic_slots {σ} (p : Profile) (step : HelperStep σ) (hp : ArithmeticDispatch p step)
    (s : σ) (v : ByteValuation) :
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    DecapArithmeticFacts p sk (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup := by
  intro sk
  let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
  obtain ⟨_,_,_,slot2,slot3,slot4,slot12,slot13,slot14⟩ := layouts p
  have eqs := source_equations p .decaps step s v
  obtain ⟨s2,h2⟩ := opReply eqs slot2
  obtain ⟨s3,h3⟩ := opReply eqs slot3
  obtain ⟨s4,h4⟩ := opReply eqs slot4
  obtain ⟨s12,h12⟩ := opReply eqs slot12
  obtain ⟨s13,h13⟩ := opReply eqs slot13
  obtain ⟨s14,h14⟩ := opReply eqs slot14
  simp only [List.map_cons,List.map_nil,reply_bytes,sField,spanSlice_bytes] at h2 h3 h4 h12 h13 h14
  have sk0 (k : Nat) : "sk" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have sbytes : wireBytes f (atom "sk" 0 p.skBytes) = octets sk :=
    public_arg step _ _ _ (by decide) sk0 _
  constructor
  · intro b hb
    rw [h2,sbytes]
    exact hp.mulBS s2 _ _ b hb
  · intro c b hc hb
    rw [h3]
    exact hp.sub s3 _ _ c b hc hb
  · intro m hm
    rw [h4]
    exact hp.decode s4 _ m hm
  · intro b sp e hb hs he
    rw [h12]
    exact hp.mulSB s12 _ _ _ b sp e hb hs he
  · intro msg hm
    rw [h13,hm]
    exact hp.encode s13 msg
  · intro a b ha hb
    rw [h14]
    exact hp.addCanonical s14 _ _ a b ha hb

end Frodo.KEM.Caller.Heap
