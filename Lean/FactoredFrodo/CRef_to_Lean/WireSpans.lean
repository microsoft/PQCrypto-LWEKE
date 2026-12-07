import CRef_to_Lean.CallerProof

/-! Byte interpretation of the compact source/offset windows in caller certificates.
Every named source may contain arbitrary bytes. The reserved name `#` denotes
the literal byte at the recorded offset. -/
namespace Frodo.KEM.Caller

abbrev ByteValuation := String → Nat → UInt8

def spanBytes (lookup : ByteValuation) (s : Span) : List UInt8 :=
  (List.range' s.off s.len).map (fun i => if s.src = "#" then UInt8.ofNat i else lookup s.src i)

def wireBytes (lookup : ByteValuation) (w : Wire) : List UInt8 := w.flatMap (spanBytes lookup)

inductive ArgValue where
  | scalar (value : Nat)
  | bytes (value : List UInt8)
  deriving DecidableEq

def argValue (lookup : ByteValuation) : Arg → ArgValue
  | .scalar n => .scalar n
  | .data w => .bytes (wireBytes lookup w)

private theorem joinSpan_bytes (f : ByteValuation) (x : Span) (w : Wire) :
    wireBytes f (joinSpan x w) = spanBytes f x ++ wireBytes f w := by
  cases w with
  | nil => simp [joinSpan, wireBytes]
  | cons y ys =>
    simp only [joinSpan]
    split
    next h =>
      simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at h
      obtain ⟨⟨hs, _⟩, ho⟩ := h
      simp only [wireBytes, List.flatMap_cons, spanBytes, ← List.append_assoc]
      congr 1
      rw [← hs, ← ho, ← List.map_append, List.range'_append_1]
    next => simp [wireBytes]

/-- A compacted argument has exactly the same bytes for every assignment to
the public inputs and the previously observed helper results. -/
theorem normalWire_bytes (f : ByteValuation) (w : Wire) :
    wireBytes f (normalWire w) = wireBytes f w := by
  induction w with
  | nil => rfl
  | cons x xs ih =>
    change wireBytes f (joinSpan x (normalWire xs)) = _
    rw [joinSpan_bytes, ih]
    rfl

theorem normalArg_value (f : ByteValuation) (a : Arg) :
    argValue f (normalArg a) = argValue f a := by
  cases a <;> simp [normalArg, argValue, normalWire_bytes]

private theorem bytes_atom (f : ByteValuation) (src : String) (base n : Nat) :
    wireBytes f (atom src base n) = spanBytes f ⟨src,base,n⟩ := by
  cases n <;> simp [atom, wireBytes, spanBytes]

private theorem takeRange (o k n : Nat) :
    (List.range' o n).take k = List.range' o (min k n) := by
  induction k generalizing o n with
  | zero => simp
  | succ k ih =>
    cases n with
    | zero => simp
    | succ n => simp [List.range', ih, Nat.succ_min_succ]

private theorem dropRange (o k n : Nat) :
    (List.range' o n).drop k = List.range' (o+k) (n-k) := by
  induction k generalizing o n with
  | zero => simp
  | succ k ih =>
    cases n with
    | zero => simp
    | succ n =>
      simp [List.range', ih, Nat.succ_sub_succ_eq_sub, Nat.add_assoc, Nat.add_comm 1 k]

private theorem sliceSpan (f : ByteValuation) (x : Span) (off len : Nat) :
    spanBytes f ⟨x.src,x.off+off,min len (x.len-off)⟩ =
      ((spanBytes f x).drop off).take len := by
  simp only [spanBytes, ← List.map_drop, ← List.map_take, dropRange, takeRange]

/-- Arbitrary windows, including empty and overlong ones, clip exactly as byte
list slicing does. This covers windows crossing concatenated source spans. -/
theorem spanSlice_bytes (f : ByteValuation) (off len : Nat) (w : Wire) :
    wireBytes f (spanSlice off len w) = ((wireBytes f w).drop off).take len := by
  induction w generalizing off len with
  | nil => simp [wireBytes, spanSlice]
  | cons x xs ih =>
    rw [spanSlice]
    change (atom x.src (x.off+off) (min len (x.len-off)) ++ _).flatMap _ = _
    rw [List.flatMap_append]
    change wireBytes f (atom _ _ _) ++ wireBytes f (spanSlice _ _ xs) =
      ((spanBytes f x ++ wireBytes f xs).drop off).take len
    rw [bytes_atom, sliceSpan, ih, List.drop_append, List.take_append]
    simp only [List.length_drop, spanBytes, List.length_map, List.length_range']
    congr 2
    omega

/-- A helper reads concrete byte arguments and emits exactly the requested
number of bytes. The auxiliary state can model RNG draws and other sequential
dependencies. Failure paths in the certificates use the recorded status. -/
abbrev HelperStep (σ : Type) :=
  σ → String → List ArgValue → (size : Nat) → σ × Bytes size

structure ReplayState (σ : Type) where
  oracle : σ
  next : Nat
  lookup : ByteValuation

/-- Source extraction checks the bounds of every read. Extend the valuation
only over the bytes actually produced by this event. -/
def applyEvent {σ : Type} (helper : HelperStep σ) (m : ReplayState σ)
    (e : Event) : ReplayState σ :=
  let step := helper m.oracle e.op (e.args.map (argValue m.lookup)) e.bytes
  let label := "@" ++ toString m.next
  ⟨step.1, m.next + 1, fun name i =>
    if name = label then
      if hi : i < e.bytes then step.2.get ⟨i,hi⟩ else m.lookup name i
    else m.lookup name i⟩

def replayEvents {σ : Type} (helper : HelperStep σ) (m : ReplayState σ)
    (es : List Event) : ReplayState σ := es.foldl (applyEvent helper) m

def compactEvent (e : Event) : Event := {e with args := e.args.map normalArg}

theorem apply_compactEvent {σ : Type} (helper : HelperStep σ) (m : ReplayState σ) (e : Event) :
    applyEvent helper m (compactEvent e) = applyEvent helper m e := by
  simp [applyEvent, compactEvent, List.map_map, Function.comp_def, normalArg_value]

theorem replay_compactEvents {σ : Type} (helper : HelperStep σ) (m : ReplayState σ) (es : List Event) :
    replayEvents helper m (es.map compactEvent) = replayEvents helper m es := by
  induction es generalizing m with
  | nil => rfl
  | cons e es ih =>
    change replayEvents helper (applyEvent helper m (compactEvent e)) (es.map compactEvent) = _
    rw [apply_compactEvent, ih]
    rfl

structure ReplayResult (σ : Type) where
  oracle : σ
  outputs : List (String × List UInt8)
  status : Nat

def replayTrace {σ : Type} (helper : HelperStep σ) (m : ReplayState σ)
    (t : Trace) : ReplayResult σ :=
  let done := replayEvents helper m t.events
  ⟨done.oracle, t.outputs.map (fun (key,w) => (key,wireBytes done.lookup w)), t.status⟩

/-- Replaying an extracted, compact certificate agrees with replaying the
builder's raw events and output spans, for every initial byte assignment
and every stateful deterministic interpretation of the helpers. -/
theorem replay_builderTrace {σ α : Type} (helper : HelperStep σ) (oracle : σ)
    (lookup : ByteValuation) (b : Builder α) (outs : α → List (String × Wire)) (status : Nat) :
    replayTrace helper ⟨oracle,0,lookup⟩ (trace b outs status) =
      let (v,(_,es)) := b.run (0,[])
      replayTrace helper ⟨oracle,0,lookup⟩ ⟨es,outs v,status⟩ := by
  unfold trace
  generalize b.run (0, []) = result
  obtain ⟨v,n,es⟩ := result
  simp only [replayTrace]
  change ReplayResult.mk (replayEvents helper _ (es.map compactEvent)).oracle _ _ = _
  rw [replay_compactEvents]
  congr 1
  simp only [List.map_map, Function.comp_def]
  apply List.map_congr_left
  intro ⟨name,w⟩ _
  change (_, wireBytes (replayEvents helper _ (es.map compactEvent)).lookup (normalWire w)) = _
  rw [replay_compactEvents, normalWire_bytes]

end Frodo.KEM.Caller
