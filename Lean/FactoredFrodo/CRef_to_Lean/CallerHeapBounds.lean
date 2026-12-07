import CRef_to_Lean.CallerHeapProof

namespace Frodo.KEM.Caller.Heap

private def cap (os : List Obj) (name : String) : Nat :=
  match os with
  | [] => 0
  | o::os => if o.name = name then o.size else cap os name

private def fits (sizes : String → Nat) (r : Range) : Bool :=
  r.off+r.size ≤ sizes r.object

private def checkInstr (sizes : String → Nat) : Instr → Bool
  | .copy d a => fits sizes d && fits sizes a && d.size == a.size && disjoint d a
  | .zero d => fits sizes d
  | .byte d _ => fits sizes d && d.size == 1
  | .call d _ args => fits sizes d && args.all (fun
      | .scalar _ => true | .data a => fits sizes a)

private def sizes (m : Mem (List UInt8)) (obj : String) := (fetch m obj).length

/-- Stop with a fault for an out-of-bounds operand or destination, mismatched
copy widths, or an overlapping memcpy. Bounds are read from the current
actual heap at each instruction. -/
def runChecked {σ} (helper : HelperStep σ) (m : Mem (List UInt8)) (s : σ) :
    List Instr → Option (Mem (List UInt8) × σ)
  | [] => some (m,s)
  | i::is =>
    if checkInstr (sizes m) i then
      let (m',s') := run helper m s [i]
      runChecked helper m' s' is
    else none

private theorem initial_sizes (os : List Obj) (v : ByteValuation) :
    sizes (objectBytes v os) = cap os := by
  funext k
  induction os with
  | nil => rfl
  | cons o os ih =>
    by_cases h : k = o.name
    · subst k; cases hz : o.zeroInit <;> simp [sizes,objectBytes,fetch,cap,hz]
    · simpa [sizes,objectBytes,fetch,cap,h,Ne.symm h] using ih

private theorem read_size (m : Mem (List UInt8)) (r : Range) (ok : fits (sizes m) r = true) :
    (readBytes m r).length = r.size := by
  have hok : r.off + r.size ≤ (fetch m r.object).length := by
    unfold fits sizes at ok; exact of_decide_eq_true ok
  simp [readBytes,List.length_take,List.length_drop,Nat.min_eq_left (by omega : r.size ≤ (fetch m r.object).length - r.off)]

private theorem write_size (m : Mem (List UInt8)) (r : Range) (val : List UInt8)
    (ok : fits (sizes m) r = true) (len : val.length = r.size) :
    sizes (writeBytes m r val) = sizes m := by
  funext k
  by_cases hk : k = r.object
  · subst k
    have hok : r.off + r.size ≤ (fetch m r.object).length := by
      unfold fits sizes at ok; exact of_decide_eq_true ok
    simp [sizes,writeBytes,fetch,List.length_take,List.length_drop,len,
      Nat.min_eq_left (by omega : r.off ≤ (fetch m r.object).length)]
    omega
  · simp [sizes,writeBytes,fetch,hk]

private theorem single_size {σ} (helper : HelperStep σ) (i : Instr) (m : Mem (List UInt8))
    (s : σ) (ok : checkInstr (sizes m) i = true) :
    sizes (run helper m s [i]).1 = sizes m := by
  cases i with
  | copy d a =>
    simp only [checkInstr,Bool.and_eq_true,beq_iff_eq] at ok
    apply write_size _ _ _ ok.1.1.1
    exact (read_size m a ok.1.1.2).trans ok.1.2.symm
  | zero d => exact write_size _ _ _ ok (by simp)
  | byte d b =>
    simp only [checkInstr,Bool.and_eq_true,beq_iff_eq] at ok
    exact write_size _ _ _ ok.1 (by simpa using ok.2.symm)
  | call d name args =>
    simp only [checkInstr,Bool.and_eq_true] at ok
    exact write_size _ _ _ ok.1 (octets_size _)

private theorem run_checked {σ} (helper : HelperStep σ) (is : List Instr) (m : Mem (List UInt8))
    (s : σ) (safe : is.all (checkInstr (sizes m)) = true) :
    runChecked helper m s is = some (run helper m s is) ∧ sizes (run helper m s is).1 = sizes m := by
  induction is generalizing m s with
  | nil => exact ⟨rfl,rfl⟩
  | cons i is ih =>
    simp only [List.all_cons,Bool.and_eq_true] at safe
    have eq := single_size helper i m s safe.1
    have sub := ih (run helper m s [i]).1 (run helper m s [i]).2 (by rw [eq]; exact safe.2)
    rw [runChecked,if_pos safe.1]
    have run_cons : run helper m s (i::is) =
        run helper (run helper m s [i]).1 (run helper m s [i]).2 is := by cases i <;> rfl
    rw [run_cons]
    exact ⟨sub.1,sub.2.trans eq⟩

/-- On all 60 extracted paths, dynamic memory checking succeeds and every
object keeps its declared size, for arbitrary starting bytes and stateful
helper output values. -/
theorem source_heap_no_fault {σ} (p : Profile) (path : SourcePath) (helper : HelperStep σ)
    (s : σ) (v : ByteValuation) :
    let prog := sourceProgram p path
    let m := objectBytes v prog.objects
    let result := run helper m s prog.code
    runChecked helper m s prog.code = some result ∧
      ∀ name, (fetch result.1 name).length = (fetch m name).length := by
  intro prog m result
  have static : prog.code.all (checkInstr (cap prog.objects)) = true := by
    obtain ⟨l,var,g⟩ := p
    cases l <;> cases var <;> cases g <;> cases path <;> rfl
  obtain ⟨exec,shape⟩ := run_checked helper prog.code m s (by simpa [m,initial_sizes] using static)
  exact ⟨exec,congrFun shape⟩

/-- An in-bounds mutation moves the secret-key fallback copy from the
entropy prefix to the next sixteen bytes. The trace equality detects it. -/
theorem moved_fallback_fails :
    let p : Profile := ⟨.l640,.standard,.aes⟩
    let prog := sourceProgram p .keygen
    let bad := { prog with code := prog.code.set 9 (.copy ⟨"sk",0,16⟩ ⟨"randomness",16,16⟩) }
    bounded bad = true ∧ certificate bad ≠ sourceTrace p .keygen := by decide

end Frodo.KEM.Caller.Heap
