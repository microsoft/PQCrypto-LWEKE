import CRef_to_Lean.SourceReplay
import CRef_to_Lean.WordRepresentation

/-! Operational interpretation of the public callers' byte-object instructions.
Pointer offsets, byte counts, helper destinations and copies are present in
the instruction stream. The symbolic interpreter computes the old DAG as a
consequence of executing those instructions. -/
namespace Frodo.KEM.Caller.Heap

structure Range where
  object : String
  off : Nat
  size : Nat
  deriving DecidableEq, Repr

inductive Operand where
  | data (r : Range)
  | scalar (n : Nat)
  deriving DecidableEq, Repr

inductive Instr where
  | copy (dst src : Range)
  | zero (dst : Range)
  | byte (dst : Range) (value : UInt8)
  | call (dst : Range) (name : String) (inputs : List Operand)
  deriving DecidableEq, Repr

structure Obj where
  name : String
  size : Nat
  zeroInit : Bool
  deriving DecidableEq, Repr

structure Program where
  objects : List Obj
  code : List Instr
  outputs : List Range
  status : Nat
  deriving DecidableEq, Repr

abbrev Mem (α : Type) := List (String × α)

def fetch {α} [EmptyCollection α] (m : Mem α) (name : String) : α :=
  match m with
  | [] => ∅
  | (n,v)::rest => if name = n then v else fetch rest name

def readBytes (m : Mem (List UInt8)) (r : Range) : List UInt8 :=
  ((fetch m r.object).drop r.off).take r.size

def writeBytes (m : Mem (List UInt8)) (r : Range) (value : List UInt8) : Mem (List UInt8) :=
  let old := fetch m r.object
  (r.object, old.take r.off ++ value ++ old.drop (r.off+r.size)) :: m

def operandBytes (m : Mem (List UInt8)) : Operand → ArgValue
  | .scalar n => .scalar n
  | .data r => .bytes (readBytes m r)

def objectBytes (v : ByteValuation) (objects : List Obj) : Mem (List UInt8) :=
  objects.map fun o => (o.name, if o.zeroInit then List.replicate o.size 0 else
    (List.range o.size).map (v o.name))

/-- Each helper is called on bytes freshly read at the listed C addresses.
The result overwrites the actual destination window, which may be an input. -/
def run {σ} (helper : HelperStep σ) (m : Mem (List UInt8)) (s : σ) :
    List Instr → Mem (List UInt8) × σ
  | [] => (m,s)
  | (.copy d a)::rest => run helper (writeBytes m d (readBytes m a)) s rest
  | (.zero d)::rest => run helper (writeBytes m d (List.replicate d.size 0)) s rest
  | (.byte d b)::rest => run helper (writeBytes m d [b]) s rest
  | (.call d name args)::rest =>
    let (s',value) := helper s name (args.map (operandBytes m)) d.size
    run helper (writeBytes m d (octets value)) s' rest

def observe (m : Mem (List UInt8)) (outs : List Range) : List (String × List UInt8) :=
  outs.map fun r => (r.object,readBytes m r)

def execute {σ} (p : Program) (helper : HelperStep σ) (s : σ) (v : ByteValuation) :
    ReplayResult σ :=
  let (m,s') := run helper (objectBytes v p.objects) s p.code
  ⟨s',observe m p.outputs,p.status⟩

private def zeroTag : String := "$zero"

def valuation (v : ByteValuation) : ByteValuation :=
  fun n i => if n = zeroTag then 0 else v n i

def objectsWire (os : List Obj) : Mem Wire :=
  os.map fun o => (o.name,atom (if o.zeroInit then zeroTag else o.name) 0 o.size)

def readWire (m : Mem Wire) (r : Range) : Wire :=
  normalWire (spanSlice r.off r.size (fetch m r.object))

def wireSize (w : Wire) : Nat := (w.map Span.len).sum

def writeWire (m : Mem Wire) (r : Range) (value : Wire) : Mem Wire :=
  let old := fetch m r.object
  (r.object, normalWire (spanSlice 0 r.off old ++ value ++
    spanSlice (r.off+r.size) (wireSize old) old)) :: m

def operandWire (m : Mem Wire) : Operand → Arg
  | .scalar n => .scalar n
  | .data r => .data (readWire m r)

def symbol (n : Nat) := "@" ++ toString n

def event (m : Mem Wire) (d : Range) (name : String) (args : List Operand) : Event :=
  ⟨name,args.map (operandWire m),d.size⟩

def symStep (m : Mem Wire) (n : Nat) : Instr → Mem Wire × Nat × List Event
  | .copy d a => (writeWire m d (readWire m a),n,[])
  | .zero d => (writeWire m d (atom zeroTag 0 d.size),n,[])
  | .byte d b => (writeWire m d (atom "#" b.toNat 1),n,[])
  | .call d name args =>
    (writeWire m d (atom (symbol n) 0 d.size), n+1, [event m d name args])

def symbolic (m : Mem Wire) (n : Nat) : List Instr → Mem Wire × List Event
  | [] => (m,[])
  | i::rest =>
    let (m',n',es) := symStep m n i
    let (m'',tail) := symbolic m' n' rest
    (m'',es ++ tail)

def certificate (p : Program) : Trace :=
  let (m,es) := symbolic (objectsWire p.objects) 0 p.code
  ⟨es,p.outputs.map (fun r => (r.object, readWire m r)),p.status⟩

/-- At a call, the new output label is fresh throughout current and shadowed
objects. Each program has a closed proof of this computable condition. -/
def fresh (m : Mem Wire) (label : String) : Bool :=
  m.all (fun (_,w) => w.all (fun a => a.src != label))

def checked (m : Mem Wire) (n : Nat) : List Instr → Bool
  | [] => true
  | i::rest =>
    let (m',n',_) := symStep m n i
    (match i with | .call .. => fresh m (symbol n) | _ => true) && checked m' n' rest

def initOK (p : Program) : Bool :=
  p.objects.all (fun o => o.name != zeroTag && o.name != "#")

def Related (v : ByteValuation) (s : Mem Wire) (m : Mem (List UInt8)) : Prop :=
  ∀ k, wireBytes v (fetch s k) = fetch m k

private theorem atomValue (v : ByteValuation) (name : String) (off n : Nat) :
    wireBytes v (atom name off n) = spanBytes v ⟨name,off,n⟩ := by
  cases n <;> simp [atom,wireBytes,spanBytes]

private theorem lengthWire (v : ByteValuation) (w : Wire) :
    (wireBytes v w).length = wireSize w := by
  induction w with
  | nil => rfl
  | cons x xs ih =>
    change (spanBytes v x ++ wireBytes v xs).length = _
    simp [wireSize,spanBytes,ih]

private theorem zeroValue (v : ByteValuation) (z : ∀ i, v zeroTag i = 0) (n : Nat) :
    wireBytes v (atom zeroTag 0 n) = List.replicate n 0 := by
  rw [atomValue]
  simp [spanBytes,List.map_const',zeroTag,z, show ∀ i, v "$zero" i = 0 from z]

private theorem initRel (v : ByteValuation) (os : List Obj)
    (ok : os.all (fun o => o.name != zeroTag && o.name != "#") = true) :
    Related (valuation v) (objectsWire os) (objectBytes v os) := by
  induction os with
  | nil => intro k; rfl
  | cons o os ih =>
    simp only [List.all_cons,Bool.and_eq_true,bne_iff_ne] at ok
    intro k
    by_cases hk : k = o.name
    · subst k
      simp only [objectsWire,objectBytes,List.map_cons,fetch,if_pos rfl]
      cases hz : o.zeroInit with
      | true => exact zeroValue _ (by intro i; simp [valuation]) _
      | false =>
        change wireBytes (valuation v) (atom o.name 0 o.size) = _
        simp [atomValue,spanBytes,ok.1.2,valuation,ok.1.1,← List.range_eq_range']
    · simpa [objectsWire,objectBytes,fetch,hk] using ih ok.2 k

private theorem readRel {v s m} (rel : Related v s m) (r : Range) :
    wireBytes v (readWire s r) = readBytes m r := by
  simp only [readWire, readBytes,normalWire_bytes,spanSlice_bytes,rel r.object]

private theorem writeRel {v s m} (rel : Related v s m) (r : Range)
    (w : Wire) (val : List UInt8) (h : wireBytes v w = val) :
    Related v (writeWire s r w) (writeBytes m r val) := by
  intro k
  by_cases hk : k = r.object
  · subst k
    have cat (x y : Wire) : wireBytes v (x++y) = wireBytes v x ++ wireBytes v y :=
      List.flatMap_append
    have hn := lengthWire v (fetch s r.object)
    rw [rel r.object] at hn
    simp [writeWire,writeBytes,fetch,normalWire_bytes,cat,spanSlice_bytes,rel r.object,h,← hn,
      List.take_of_length_le]
  · simpa [writeWire,writeBytes,fetch,hk] using rel k

private theorem operandsRel {v s m} (rel : Related v s m) (args : List Operand) :
    (args.map (operandWire s)).map (argValue v) = args.map (operandBytes m) := by
  rw [List.map_map]
  apply List.map_congr_left
  intro arg _
  cases arg with
  | scalar n => rfl
  | data r => exact congrArg ArgValue.bytes (readRel rel r)

private theorem unequalLookup {σ} (helper : HelperStep σ) (state : ReplayState σ) (e : Event)
    (name : String) (h : name ≠ symbol state.next) (i : Nat) :
    (applyEvent helper state e).lookup name i = state.lookup name i := by
  simp [applyEvent,symbol] at h ⊢
  simp [h]

private theorem freshRel {σ} {helper : HelperStep σ} {state : ReplayState σ} {s m}
    (rel : Related state.lookup s m) (e : Event) (fr : fresh s (symbol state.next) = true) :
    Related (applyEvent helper state e).lookup s m := by
  intro k
  rw [← rel k]
  have each : ∀ a ∈ fetch s k, a.src ≠ symbol state.next := by
    clear rel
    induction s with
    | nil => simp [fetch]
    | cons kv rest ih =>
      obtain ⟨name,w⟩ := kv
      simp only [fresh,List.all_cons,Bool.and_eq_true,List.all_eq_true,bne_iff_ne] at fr
      by_cases hk : k = name
      · simpa [fetch,hk] using fr.1
      · simpa [fetch,hk] using ih (by simpa [fresh,List.all_eq_true] using fr.2)
  generalize hw : fetch s k = w at each ⊢
  clear hw
  induction w with
  | nil => rfl
  | cons a w ih =>
    have head := each a (by simp)
    have tail := ih (fun b hb => each b (by simp [hb]))
    change spanBytes _ a ++ wireBytes _ w = spanBytes _ a ++ wireBytes _ w
    simp [tail,spanBytes,unequalLookup helper state e a.src head]

theorem replyValue {σ} (helper : HelperStep σ) (state : ReplayState σ) (e : Event) :
    wireBytes (applyEvent helper state e).lookup (atom (symbol state.next) 0 e.bytes) =
    octets (helper state.oracle e.op (e.args.map (argValue state.lookup)) e.bytes).2 := by
  rw [atomValue]
  apply List.ext_getElem
  · simp [spanBytes,octets]
  · intro i h _
    have hi : i < e.bytes := by simpa [spanBytes] using h
    have notConst : "@" ++ state.next.repr ≠ "#" := by
      intro h; have := congrArg (fun s => s.toList.head?) h; simp [String.toList_append] at this
    simp [spanBytes,octets,applyEvent,notConst,symbol,hi,Vector.get]

private theorem zeroFresh (n : Nat) : zeroTag ≠ symbol n := by
  intro h; have := congrArg (fun s => s.toList.head?) h; simp [zeroTag, symbol, String.toList_append] at this

/-- Forward simulation, for any stateful helper, arbitrary concrete heaps
represented by the current wire memory, and any sequence of instructions. -/
theorem simulate {σ} (helper : HelperStep σ) (code : List Instr) (state : ReplayState σ)
    (s : Mem Wire) (m : Mem (List UInt8)) (rel : Related state.lookup s m)
    (hz : ∀ i, state.lookup zeroTag i = 0) (ok : checked s state.next code = true) :
    let actual := run helper m state.oracle code
    let sy := symbolic s state.next code
    let seen := replayEvents helper state sy.2
    actual.2 = seen.oracle ∧ Related seen.lookup sy.1 actual.1 := by
  induction code generalizing state s m with
  | nil => exact ⟨rfl,rel⟩
  | cons i rest ih =>
    cases i with
    | copy d a =>
      exact ih state _ _ (writeRel rel d _ _ (readRel rel a)) hz (by simpa [checked,symStep] using ok)
    | zero d =>
      exact ih state _ _ (writeRel rel d _ _ (zeroValue _ hz _)) hz (by simpa [checked,symStep] using ok)
    | byte d b =>
      have h : wireBytes state.lookup (atom "#" b.toNat 1) = [b] := by
        simp [atomValue,spanBytes,List.range']
      exact ih state _ _ (writeRel rel d _ _ h) hz (by simpa [checked,symStep] using ok)
    | call d name args =>
      let e := event s d name args
      let next := applyEvent helper state e
      have ar := operandsRel rel args
      have he : (e.args.map (argValue state.lookup)) = args.map (operandBytes m) := ar
      have stateEq : next.oracle = (helper state.oracle name (args.map (operandBytes m)) d.size).1 := by
        change (helper state.oracle name (e.args.map _) d.size).1 = _; rw [he]
      have wr := replyValue helper state e
      change wireBytes next.lookup (atom (symbol state.next) 0 d.size) =
        octets (helper state.oracle name (e.args.map _) d.size).2 at wr
      rw [he] at wr
      simp only [checked,symStep,Bool.and_eq_true] at ok
      have hn := ih next _ _ (writeRel (freshRel rel e ok.1) d _ _ wr)
        (fun j => (unequalLookup helper state e _ (zeroFresh _) j).trans (hz j)) ok.2
      dsimp only at hn ⊢
      rw [stateEq] at hn
      exact hn

/-- The mutable heap's public buffers and the stateful helper's final state
are precisely those observed by the compact replay. -/
theorem execute_eq_replay {σ} (p : Program) (helper : HelperStep σ) (s : σ) (v : ByteValuation)
    (hi : initOK p = true) (hf : checked (objectsWire p.objects) 0 p.code = true) :
    execute p helper s v = replayTrace helper ⟨s,0,valuation v⟩ (certificate p) := by
  obtain ⟨ho,hr⟩ := simulate helper p.code ⟨s,0,valuation v⟩ _ _ (initRel v p.objects hi)
    (by intro i; simp [valuation]) hf
  unfold execute replayTrace certificate
  dsimp only at ho hr ⊢
  rw [ho]
  congr 1
  simp only [observe,List.map_map]
  apply List.map_congr_left
  intro r _
  exact congrArg (Prod.mk r.object) (readRel hr r).symm

def validRange (os : List Obj) (r : Range) : Bool :=
  os.any (fun o => o.name == r.object && r.off + r.size ≤ o.size)

def disjoint (a b : Range) : Bool :=
  a.object != b.object || a.off+a.size ≤ b.off || b.off+b.size ≤ a.off || a.size == 0 || b.size == 0

def bounded (p : Program) : Bool :=
  (p.objects.map Obj.name).eraseDups.length == p.objects.length &&
  p.outputs.all (validRange p.objects) &&
  p.code.all (fun
    | .copy d a => validRange p.objects d && validRange p.objects a && d.size == a.size && disjoint d a
    | .zero d => validRange p.objects d
    | .byte d _ => validRange p.objects d && d.size == 1
    | .call d _ args => validRange p.objects d && args.all (fun
      | .scalar _ => true | .data a => validRange p.objects a))

def destination : Instr → Range
  | .copy d _ | .zero d | .byte d _ | .call d _ _ => d

/-- Instructions whose destination is another C object leave every byte of
this object untouched, for any byte-wise result of any called helper. -/
theorem frame {σ} (helper : HelperStep σ) (code : List Instr) (m : Mem (List UInt8))
    (s : σ) (name : String) (keep : code.all (fun i => (destination i).object != name) = true) :
    fetch (run helper m s code).1 name = fetch m name := by
  induction code generalizing m s with
  | nil => rfl
  | cons i rest ih =>
    simp only [List.all_cons,Bool.and_eq_true,bne_iff_ne] at keep
    cases i <;> simp only [destination] at keep
    all_goals
      change fetch (run helper (writeBytes m _ _) _ rest).1 name = _
      rw [ih _ _ keep.2]
      simp [writeBytes,fetch,Ne.symm keep.1]

/-- On the little-endian C target, the widened OR/shift word load followed
by a native halfword store preserves both serialized input bytes. -/
theorem assembled_storage (lo hi : UInt8) :
    (c_load16 lo hi).setWidth 8 = lo.toBitVec ∧
      ((c_load16 lo hi) >>> 8).setWidth 8 = hi.toBitVec := by
  have hlo := lo.toNat_lt
  have hhi := hi.toNat_lt
  rw [c_load16_value]
  constructor <;> apply BitVec.eq_of_toNat_eq <;>
    simp only [BitVec.toNat_setWidth,BitVec.toNat_ofNat,BitVec.toNat_ushiftRight,
      UInt8.toNat_toBitVec,Nat.shiftRight_eq_div_pow] <;> omega

end Frodo.KEM.Caller.Heap
