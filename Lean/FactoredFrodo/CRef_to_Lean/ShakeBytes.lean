import CRef_to_Lean.ShakeBytesSource
import CRef_to_Lean.CallerReplay

set_option Elab.async false

/-! Refinement of the portable C SHAKE128 and SHAKE256 byte operations. -/

namespace Frodo.Primitives.ShakeBytes

private theorem shiftleft (x : UInt8) (i : Nat) (h : i < 64) :
    (x.toUInt64 <<< i.toUInt64).toBitVec = x.toBitVec.setWidth 64 <<< i := by
  rw [UInt64.toBitVec_shiftLeft, UInt8.toBitVec_toUInt64, BitVec.shiftLeft_eq']
  apply congrArg (fun j : Nat => x.toBitVec.setWidth 64 <<< j)
  change ((i % 2^64) % 64) = i
  rw [Nat.mod_eq_of_lt (show i < 2^64 by omega), Nat.mod_eq_of_lt h]

private theorem shiftright (x : UInt64) (i : Nat) (h : i < 64) :
    (x >>> i.toUInt64).toBitVec = x.toBitVec >>> i := by
  rw [UInt64.toBitVec_shiftRight, BitVec.ushiftRight_eq']
  apply congrArg (fun j : Nat => x.toBitVec >>> j)
  change ((i % 2^64) % 64) = i
  rw [Nat.mod_eq_of_lt (show i < 2^64 by omega), Nat.mod_eq_of_lt h]

theorem load_xor (b : Nat → UInt8) (w : UInt64) :
    (List.range 8).foldl (fun r i => r ^^^ ((b i).toUInt64 <<< (8*i).toUInt64)) w =
      w ^^^ cLoad b := by
    rw [cLoad, show List.range 8 = [0,1,2,3,4,5,6,7] by decide]
    simp only [List.foldl_cons, List.foldl_nil, Nat.reduceMul]
    apply UInt64.toBitVec_inj.1
    simp (disch := decide) only [UInt64.toBitVec_xor, UInt64.toBitVec_or, shiftleft]
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have : i < 8 ∨ (8 ≤ i ∧ i < 16) ∨ (16 ≤ i ∧ i < 24) ∨ (24 ≤ i ∧ i < 32) ∨
        (32 ≤ i ∧ i < 40) ∨ (40 ≤ i ∧ i < 48) ∨ (48 ≤ i ∧ i < 56) ∨ (56 ≤ i ∧ i < 64) := by omega
    rcases this with h|h|h|h|h|h|h|h <;>
      simp (disch := omega) [hi, decide_eq_true, decide_eq_false, show ∀ (x : BitVec 8) k, 8 ≤ k → x.getLsbD k = false from fun x k h => BitVec.getLsbD_of_ge x k h]


private theorem tailBits (u : UInt64) (j : Nat) :
    (cTail j u).toBitVec = u.toBitVec >>> (8*j) := by
  induction j generalizing u with
  | zero => simp [cTail]
  | succ j ih =>
    rw [cTail, ih]
    rw [show (u >>> 8).toBitVec = u.toBitVec >>> (8 : Nat) from rfl]
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    simp only [BitVec.getLsbD_ushiftRight]
    congr 1
    omega

theorem store_octet (u : UInt64) (j : Nat) (hj : j < 8) :
    cStore u j = (u >>> (8*j).toUInt64).toUInt8 := by
  apply UInt8.toBitVec_inj.1
  rw [cStore, UInt64.toBitVec_toUInt8, UInt64.toBitVec_toUInt8, tailBits, shiftright _ _ (by omega)]

end Frodo.Primitives.ShakeBytes

namespace Frodo.Primitives.ShakeBytes

open Scheduler

/-- A consecutive sequence of byte assignments in a C buffer, expressed on
its readable contents. The frame theorem also covers every outside address. -/
def writeBytes (dst : Nat → UInt8) (base : Nat) (src : Nat → UInt8) : Nat → Nat → UInt8
  | 0 => dst
  | n+1 => fun j => if j = base+n then src n else writeBytes dst base src n j

theorem writeBytes_at (dst : Nat → UInt8) (base : Nat) (src : Nat → UInt8) (n j : Nat) :
    writeBytes dst base src n j =
      if base ≤ j ∧ j < base+n then src (j-base) else dst j := by
  induction n with
  | zero => simp [writeBytes, show ¬(base ≤ j ∧ j < base) by omega]
  | succ n ih =>
    simp only [writeBytes, ih]
    by_cases he : j = base+n
    · subst j; simp [show base+n-base = n by omega]
    · have hi : (base ≤ j ∧ j < base+(n+1)) ↔ (base ≤ j ∧ j < base+n) := by omega
      simp [he, hi]

/-- C's 200-byte temporary is initially arbitrary. The C absorption code
initializes the rate prefix, copies the tail and makes its two padding edits. -/
def cPadAt (r : Nat) (msg : Array UInt8) (start rem : Nat) (scratch : Nat → UInt8) (j : Nat) : UInt8 :=
  let zero := writeBytes scratch 0 (fun _ => 0) r
  let copy := writeBytes zero 0 (fun k => msg[start+k]!) rem
  let mark := fun k => if k = rem then (0x1f : UInt8) else copy k
  if j = r-1 then mark (r-1) ||| 0x80 else mark j

def cPad (r : Nat) (msg : Array UInt8) :=
  cPadAt r msg ((msg.size/r)*r) (msg.size%r)

theorem cPad_at (r : Nat) (hr : r > 0) (msg : Array UInt8) (scratch : Nat → UInt8)
    (j : Nat) (hj : j < r) : cPad r msg scratch j = residualByte r msg j := by
  have hm := Nat.mod_lt msg.size hr
  simp only [cPad, cPadAt, residualByte, writeBytes_at, Nat.zero_le, true_and, Nat.zero_add, Nat.sub_zero]
  by_cases h : j = r-1
  · simp only [if_pos h, if_pos (show j+1 = r by omega), ← h]
    by_cases e : j = msg.size%r <;> by_cases l : j < msg.size%r <;> simp_all
  · simp only [if_neg h, if_neg (show j+1 ≠ r by omega)]
    by_cases e : j = msg.size%r <;> by_cases l : j < msg.size%r <;> simp_all

def cLane (b : Nat → UInt8) (s : State) (i : Nat) : State :=
  s.set! i (s[i]! ^^^ cLoad (fun j => b (8*i+j)))

def cLanes (b : Nat → UInt8) (s : State) (n : Nat) : State :=
  (List.range' 0 n).foldl (cLane b) s

private theorem sameLane (s : State) (i : Nat) (b : Nat → UInt8) :
    (List.range' (8*i) 8).foldl (fun a j => absorbByte a j (b j)) s = cLane b s i := by
  rw [List.range'_eq_map_range, List.foldl_map]
  let f := fun (w : UInt64) (j : Nat) => w ^^^ ((b (8*i+j)).toUInt64 <<< (8*j).toUInt64)
  have getSet (v : State) (k : Nat) (x : UInt64) (h : k < v.size) :
      (v.set! k x)[k]! = x := by
    rw [getElem!_pos _ k (by simpa using h)]
    simp
  by_cases h : i < s.size
  · have hfold (n : Nat) (hn : n ≤ 8) :
        (List.range n).foldl (fun a j => absorbByte a (8*i+j) (b (8*i+j))) s =
          s.set! i ((List.range n).foldl f s[i]!) := by
      induction n with
      | zero =>
        simp only [List.range_zero, List.foldl_nil, Array.set!_eq_setIfInBounds, getElem!_pos s i h]
        simp [Array.setIfInBounds, h]
      | succ n ih =>
        rw [List.range_succ, List.foldl_append, ih (by omega), List.foldl_append]
        simp only [List.foldl_cons, List.foldl_nil, absorbByte, f]
        rw [show (8*i+n)/8 = i by omega, show (8*i+n)%8 = n by omega, getSet _ _ _ h]
        simp
    rw [hfold 8 (by decide)]
    exact congrArg (s.set! i) (load_xor (fun j => b (8*i+j)) s[i]!)
  · have go (n : Nat) (hn : n ≤ 8) :
        (List.range n).foldl (fun a j => absorbByte a (8*i+j) (b (8*i+j))) s = s := by
      induction n with
      | zero => rfl
      | succ n ih =>
        rw [List.range_succ, List.foldl_append, ih (by omega)]
        simp [absorbByte, show (8*i+n)/8 = i by omega, Array.setIfInBounds, h]
    rw [go 8 (by decide)]
    simp [cLane, Array.setIfInBounds, h]

theorem cLanes_eq (b : Nat → UInt8) (s : State) (n : Nat) :
    cLanes b s n = (List.range' 0 (8*n)).foldl (fun a j => absorbByte a j (b j)) s := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [cLanes, List.range'_1_concat, List.foldl_append, Nat.mul_succ,
      ← List.range'_append_1 (s := 0) (m := 8*n), List.foldl_append, ← ih]
    simp only [Nat.zero_add, List.foldl_cons, List.foldl_nil]
    exact (sameLane _ _ _).symm


/-- Every source lane calls store64, which assigns its eight destination
bytes. An arbitrary initial buffer makes the outside frame observable. -/
def cStoreBlock (a : State) (initial : Nat → UInt8) : Nat → Nat → UInt8
  | 0 => initial
  | n+1 => writeBytes (cStoreBlock a initial n) (8*n) (cStore a[n]!) 8

theorem cStoreBlock_at (a : State) (initial : Nat → UInt8) (n j : Nat) :
    cStoreBlock a initial n j =
      if j < 8*n then (a[j/8]! >>> (8*(j%8)).toUInt64).toUInt8 else initial j := by
  induction n with
  | zero => simp [cStoreBlock]
  | succ n ih =>
    rw [cStoreBlock, writeBytes_at, ih, Nat.mul_succ]
    by_cases lo : j < 8*n
    · simp [lo, show ¬8*n ≤ j by omega, show j < 8*n+8 by omega]
    · by_cases hi : j < 8*n+8
      · simp only [show 8*n ≤ j by omega, hi, true_and, if_true]
        rw [store_octet _ _ (by omega), show j/8 = n by omega, show j%8 = j-8*n by omega]
      · simp [lo, hi]

private theorem fold_eq_on {α β : Type} (xs : List α) (f g : β → α → β) (a : β)
    (h : ∀ i ∈ xs, ∀ s, f s i = g s i) : xs.foldl f a = xs.foldl g a := by
  induction xs generalizing a with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.foldl_cons]
    rw [h x (by simp)]
    exact ih _ (fun i hi => h i (by simp [hi]))

theorem cLast_eq (n : Nat) (hr : 8*n > 0) (msg : Array UInt8)
    (scratch : Nat → UInt8) (s : State) :
    cLanes (cPad (8*n) msg scratch) s n = absorbFinal (8*n) msg s := by
  rw [cLanes_eq]
  apply fold_eq_on
  intro j hj a
  obtain ⟨i,hi,rfl⟩ := List.mem_range'.mp hj
  simp only [Nat.one_mul, Nat.zero_add]
  rw [cPad_at _ hr _ _ _ hi]

end Frodo.Primitives.ShakeBytes

namespace Frodo.Primitives.ShakeBytes

open Scheduler

abbrev Buffer := Nat → UInt8

def octet (a : State) (j : Nat) : UInt8 :=
  (a[j/8]! >>> (8*(j%8)).toUInt64).toUInt8

/-- The complete sequence of post-permutation states serves as the
observation in the specification. The C output loop keeps one state. -/
def history (p : State → State) (a : State) : Nat → State × Array State
  | 0 => (a, #[])
  | k+1 =>
    let h := history p a k
    let next := p h.1
    (next, h.2.push next)

@[simp] theorem history_length (p : State → State) (a : State) (k : Nat) :
    (history p a k).2.size = k := by
  induction k <;> simp [history, *]

private theorem old (xs : Array State) (a : State) (j : Nat) (h : j < xs.size) :
    (xs.push a)[j]! = xs[j]! := by
  rw [getElem!_pos _ j (by simp; omega), getElem!_pos xs j h, Array.getElem_push_lt h]

private theorem newLast (xs : Array State) (a : State) (j : Nat) (h : j = xs.size) :
    (xs.push a)[j]! = a := by
  subst j
  rw [getElem!_pos _ _ (by simp), Array.getElem_push_eq]

/-- Execute k complete squeeze iterations. Each iteration first permutes the
state, then stores the current block at the advanced output address. -/
def squeeze (n : Nat) (p : State → State) (a : State) (out : Buffer) :
    Nat → MProd State Buffer
  | 0 => ⟨a,out⟩
  | k+1 =>
    let q := squeeze n p a out k
    let next := p q.1
    let block := cStoreBlock next (fun j => q.2 (k*(8*n)+j)) n
    ⟨next,writeBytes q.2 (k*(8*n)) block (8*n)⟩

theorem squeeze_contents (n : Nat) (hr : 0 < 8*n) (p : State → State)
    (a : State) (out : Buffer) (k : Nat) :
    (squeeze n p a out k).1 = (history p a k).1 ∧
    ∀ j, (squeeze n p a out k).2 j = if j < k*(8*n)
      then octet (history p a k).2[j/(8*n)]! (j%(8*n)) else out j := by
  induction k with
  | zero => simp [squeeze, history]
  | succ k ih =>
    refine ⟨congrArg p ih.1, ?_⟩
    intro j
    let r := 8*n
    simp only [squeeze, writeBytes_at, cStoreBlock_at, ih.1, history, Nat.succ_mul k (8*n)]
    change (if k*r ≤ j ∧ j < k*r+r then
      (if j-k*r < r then octet _ (j-k*r) else _) else _) =
      if j < k*r+r then octet _ (j%r) else _
    by_cases left : j < k*r
    · have hj : j/r < (history p a k).2.size := by
        rw [history_length]; exact (Nat.div_lt_iff_lt_mul hr).2 left
      simp only [show ¬(k*r ≤ j ∧ j < k*r+r) by omega, if_false, ih.2, if_pos left,
        if_pos (show j < k*r+r by omega), old _ _ _ hj]
      rw [if_pos left,old _ _ _ hj]
    · by_cases inside : j < k*r+r
      · have div : j/r = k := Nat.div_eq_of_lt_le (by omega) (by simpa [Nat.succ_mul] using inside)
        have remn : j%r = j-k*r := by rw [Nat.mod_eq_sub_mul_div, div, Nat.mul_comm]
        rw [if_pos (by omega), if_pos (by omega), if_pos inside, div, remn,
          newLast _ _ _ (history_length _ _ _).symm]
      · simp only [if_neg (show ¬(k*r ≤ j ∧ j < k*r+r) by omega), if_neg inside, ih.2, if_neg left]
        rw [if_neg left]



/-- A C squeeze iteration reads the current output pointer, permutes,
writes a complete rate block at the pointer and advances it. -/
def emitAt (n : Nat) (p : State → State) (q : State × Nat × Buffer) : State × Nat × Buffer :=
  let next := p q.1
  let off := q.2.1
  let old := q.2.2
  let block := cStoreBlock next (fun j => old (off+j)) n
  (next,off+8*n,writeBytes old off block (8*n))

/-- C's squeeze loop counts down from nblocks. -/
def drain {S : Type} (step : S → S) : Nat → S → S
  | 0,s => s
  | k+1,s => drain step k (step s)

private theorem drain_succ {S : Type} (step : S → S) (k : Nat) (s : S) :
    drain step (k+1) s = step (drain step k s) := by
  induction k generalizing s with
  | zero => rfl
  | succ k ih => exact ih (step s)

theorem drain_squeeze (n : Nat) (p : State → State) (a : State) (out : Buffer) (k : Nat) :
    drain (emitAt n p) k (a,0,out) =
      ((squeeze n p a out k).1,k*(8*n),(squeeze n p a out k).2) := by
  induction k with
  | zero => simp [drain, squeeze]
  | succ k ih =>
    rw [drain_succ,ih, Nat.succ_mul k (8*n)]
    rfl


/-- C sends complete blocks to the caller's destination. If it has a final
partial block, it squeezes into a distinct stack buffer first, then copies
exactly the requested number of bytes from that buffer. -/
private def finishByCount (n : Nat) (p : State → State) (a : State) (out tmp : Buffer) (len j : Nat) : UInt8 :=
  let r := 8*n
  let k := len/r
  let q := squeeze n p a out k
  let rem := len-k*r
  if rem = 0 then q.2 j
  else
    let t := squeeze n p q.1 tmp 1
    writeBytes q.2 (k*r) t.2 rem j

private theorem count_contents (n : Nat) (hr : 0 < 8*n) (p : State → State)
    (a : State) (out tmp : Buffer) (len j : Nat) :
    let r := 8*n
    let k := len/r
    let m := k + (if len%r = 0 then 0 else 1)
    finishByCount n p a out tmp len j =
      if j < len then octet (history p a m).2[j/r]! (j%r) else out j := by
  let r := 8*n
  let k := len/r
  have rem : len-k*r = len%r := by rw [Nat.mod_eq_sub_mul_div]; simp [k, Nat.mul_comm]
  have decomp : k*r + len%r = len := by simp [k,Nat.mul_comm,Nat.div_add_mod]
  have hc := squeeze_contents n hr p a out k
  have mlt : len%r < r := Nat.mod_lt len hr
  change (if len-k*r = 0 then (squeeze n p a out k).2 j
    else writeBytes (squeeze n p a out k).2 (k*r)
      (squeeze n p (squeeze n p a out k).1 tmp 1).2 (len-k*r) j) =
    if j < len then octet (history p a (k + if len%r = 0 then 0 else 1)).2[j/r]! (j%r)
    else out j
  rw [rem]
  by_cases exactLen : len%r = 0
  · have he : k*r = len := by omega
    rw [if_pos exactLen, if_pos exactLen, Nat.add_zero, hc.2]
    rw [show k*(8*n) = len from he]
  · rw [if_neg exactLen, if_neg exactLen, writeBytes_at]
    rw [hc.1, decomp]
    by_cases before : j < k*r
    · have hj : j/r < (history p a k).2.size := by
        rw [history_length]; exact (Nat.div_lt_iff_lt_mul hr).2 before
      rw [if_neg (show ¬(k*r ≤ j ∧ j < len) by omega), hc.2, if_pos before,
        if_pos (show j < len by omega), history, old _ _ _ hj]
    · by_cases inside : j < len
      · have hj : j-k*r < r := by omega
        have div : j/r = k := Nat.div_eq_of_lt_le (by omega) (by rw [Nat.succ_mul]; omega)
        have remj : j%r = j-k*r := by rw [Nat.mod_eq_sub_mul_div,div,Nat.mul_comm]
        rw [if_pos (by omega), if_pos inside, div, remj, (squeeze_contents n hr _ _ tmp 1).2]
        simp only [Nat.one_mul, if_pos hj, Nat.div_eq_of_lt hj, Nat.mod_eq_of_lt hj,
          history, newLast _ _ _ (history_length _ _ _).symm]
        rw [if_pos hj, Nat.div_eq_of_lt hj, Nat.mod_eq_of_lt hj]
        rfl
      · rw [if_neg (show ¬(k*r ≤ j ∧ j < len) by omega), hc.2, if_neg before, if_neg inside]

/-- One-shot C wrapper with its post-loop output pointer and actual temporary
copy for a partial block. The state passed to the second squeeze is exactly
the state returned by the complete-block call. -/
def finish (n : Nat) (p : State → State) (a : State) (out tmp : Buffer) (len j : Nat) : UInt8 :=
  let k := len/(8*n)
  let q := drain (emitAt n p) k (a,0,out)
  let off := q.2.1
  let rem := len-off
  if rem = 0 then q.2.2 j
  else
    let t := drain (emitAt n p) 1 (q.1,0,tmp)
    writeBytes q.2.2 off t.2.2 rem j

theorem finish_contents (n : Nat) (hr : 0 < 8*n) (p : State → State)
    (a : State) (out tmp : Buffer) (len j : Nat) :
    let r := 8*n
    let k := len/r
    let m := k + (if len%r = 0 then 0 else 1)
    finish n p a out tmp len j =
      if j < len then octet (history p a m).2[j/r]! (j%r) else out j := by
  rw [show finish n p a out tmp len j = finishByCount n p a out tmp len j by
      simp only [finish, finishByCount,drain_squeeze]]
  exact count_contents n hr p a out tmp len j

end Frodo.Primitives.ShakeBytes

namespace Frodo.Primitives.ShakeBytes

open Scheduler

private theorem source_permutation : KeccakSource.permutation = keccakF := by
  funext s
  have left : KeccakSource.first = keccakRound := funext fun a => funext (KeccakSource.first_binding a)
  have right : KeccakSource.second = keccakRound := funext fun a => funext (KeccakSource.second_binding a)
  rw [KeccakSource.permutation, left, right]
  exact KeccakSource.cLoop_binding keccakRound s

private theorem history_schedule (a : State) (k : Nat) :
    history keccakF a k = (List.replicate k ()).foldl (fun s _ => emitBlock s) (a, #[]) := by
  induction k with
  | zero => rfl
  | succ k ih =>
    rw [List.replicate_succ', List.foldl_append, ← ih]
    rfl

/-- Execute the input while loop with its C remaining-byte counter and
byte-pointer advances. The returned triple exposes the final pointer and count. -/
def consume {S : Type} (r : Nat) (step : S → Nat → S) (s : S) (off rem : Nat) : S × Nat × Nat :=
  if 0 < r ∧ r ≤ rem then consume r step (step s off) (off+r) (rem-r)
  else (s,off,rem)
termination_by rem
decreasing_by omega

theorem consume_fold {S : Type} (r : Nat) (hr : 0 < r) (step : S → Nat → S) (s : S) (off rem : Nat) :
    consume r step s off rem =
      ((List.range' off (rem/r) r).foldl step s,off+(rem/r)*r,rem%r) := by
  induction rem using Nat.strongRecOn generalizing s off with
  | ind rem ih =>
    rw [consume]
    by_cases large : r ≤ rem
    · rw [if_pos ⟨hr,large⟩, ih (rem-r) (by omega), Nat.div_eq_sub_div hr large,
          Nat.mod_eq_sub_mod large, List.range'_succ, List.foldl_cons, Nat.succ_mul]
      congr 2 <;> omega
    · rw [if_neg (by omega), Nat.div_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
      simp

theorem offsets (r n : Nat) :
    List.range' 0 n r = (List.range' 0 n).map (fun i => i*r) := by
  apply List.ext_getElem <;> simp [Nat.mul_comm]

/-- Execution of the two C rate instances uses the extracted register
permutation and word operations throughout. Output contents before the
call and the two local scratch buffers may be arbitrary. -/
def run (n : Nat) (msg : Array UInt8) (out padTmp squeezeTmp : Buffer)
    (len j : Nat) : UInt8 :=
  let rate := 8*n
  let q := consume rate (fun a off =>
    KeccakSource.permutation (cLanes (fun k => msg[off+k]!) a n)) (Array.replicate 25 0) 0 msg.size
  let last := cLanes (cPadAt rate msg q.2.1 q.2.2 padTmp) q.1 n
  finish n KeccakSource.permutation last out squeezeTmp len j

/-- The loop cost and both padding branches are independent of the byte
values. The identity includes the unmodified suffix of the destination. -/
theorem run_contents (n : Nat) (hr : 0 < 8*n) (msg : Array UInt8)
    (out padTmp squeezeTmp : Buffer) (len j : Nat) :
    run n msg out padTmp squeezeTmp len j =
      if hj : j < len then (cSchedule (8*n) msg len)[j] else out j := by
  simp only [run, consume_fold _ hr, Nat.zero_add, source_permutation]
  rw [offsets (8*n) (msg.size/(8*n)),List.foldl_map]
  rw [show cPadAt (8*n) msg (msg.size/(8*n)*(8*n)) (msg.size%(8*n)) = cPad (8*n) msg from rfl,
    cLast_eq n hr]
  simp only [cLanes_eq]
  rw [finish_contents n hr]
  by_cases hj : j < len
  · rw [if_pos hj, dif_pos hj, history_schedule]
    simp only [cSchedule, absorb, readOut, Vector.getElem_ofFn, octet]
  · rw [if_neg hj, dif_neg hj]

def result (n : Nat) (msg : Array UInt8) (len : Nat) : Vector UInt8 len :=
  Vector.ofFn fun j => run n msg (fun _ => 0) (fun _ => 0) (fun _ => 0) len j

theorem result128 (msg : Array UInt8) (len : Nat) : result 21 msg len = shake128 msg len := by
  rw [← schedule128]
  apply Vector.ext
  intro i hi
  simp only [result, Vector.getElem_ofFn, run_contents 21 (by decide), dif_pos hi]

theorem result256 (msg : Array UInt8) (len : Nat) : result 17 msg len = shake256 msg len := by
  rw [← schedule256]
  apply Vector.ext
  intro i hi
  simp only [result, Vector.getElem_ofFn, run_contents 17 (by decide), dif_pos hi]

end Frodo.Primitives.ShakeBytes

namespace Frodo.KEM.Caller

open Frodo.Primitives.ShakeBytes

/-- Install the verified scalar C SHAKE operations in an otherwise arbitrary
helper dispatch. The caller's size indexes the returned byte vector. -/
def withScalarShake {σ : Type} (rest : HelperStep σ) : HelperStep σ :=
  fun s op args size =>
    match op, args with
    | "shake128", [.bytes data, .scalar m] =>
      if m = size then (s,result 21 data.toArray size) else rest s op args size
    | "shake256", [.bytes data, .scalar m] =>
      if m = size then (s,result 17 data.toArray size) else rest s op args size
    | _, _ => rest s op args size

theorem withScalarShake_call {σ : Type} (rest : HelperStep σ) (s : σ) (p : Profile)
    (data : List UInt8) (size : Nat) :
    (withScalarShake rest s (xofName p) [.bytes data,.scalar size] size) =
      (s,fipsPrimitives.shake p.xof data size) := by
  unfold xofName
  cases p.xof <;> simp only [withScalarShake, fipsPrimitives, result128, result256, if_pos rfl, if_true]

theorem withScalarShake_contract {σ : Type} (rest : HelperStep σ) (p : Profile) :
    ShakeContract (withScalarShake rest) p fipsPrimitives :=
  fun s data => congrArg Prod.snd (withScalarShake_call rest s p data p.secBytes)

end Frodo.KEM.Caller

