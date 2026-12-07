import CRef_to_Lean.LinkedNoiseRaw

/- Generated from the two noise.c syntax trees by linked-noise-c/bind.py.
The target has 32-bit int and 16-bit uint16_t. -/
namespace Frodo.KEM.NoiseC.Source

private abbrev promote (x : BitVec 16) : BitVec 32 := x.setWidth 32
private abbrev narrow16 (x : BitVec 32) : BitVec 16 := x.setWidth 16

def inputPart (w : BitVec 16) : BitVec 16 :=
  narrow16 ((promote w).sshiftRight 1)

def inputSign (w : BitVec 16) : BitVec 16 :=
  narrow16 (promote w &&& (1 : BitVec 32))

def step (prnd sample t : BitVec 16) : BitVec 16 :=
  narrow16 (promote sample + ((promote (narrow16 (promote t - promote prnd))).sshiftRight 15))

def write (sign sample : BitVec 16) : BitVec 16 :=
  narrow16 (((-(promote sign)) ^^^ promote sample) + promote sign)

/-- The original table initializers and CDF_TABLE_LEN from the three
profile wrappers. The scalar loop has the bound CDF_TABLE_LEN - 1. -/
def table : Level → List Nat × Nat
  | .l640 => ([4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767], 13)
  | .l976 => ([5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767], 11)
  | .l1344 => ([9142, 23462, 30338, 32361, 32725, 32765, 32767], 7)

def activeThresholds (p : Profile) : List Nat :=
  let (values, size) := table p.level
  values.take (size - 1)

theorem activeThresholds_eq (p : Profile) : activeThresholds p = p.thresholds := by
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> rfl

def word (p : Profile) (w : BitVec 16) : BitVec 16 :=
  write (inputSign w) ((activeThresholds p).foldl (fun a t => step (inputPart w) a (BitVec.ofNat 16 t)) 0)

/-- Positive promoted words make the signed right shifts logical. -/
private theorem promotedShift (x : BitVec 16) (k : Nat) :
    ((promote x).sshiftRight k).setWidth 16 = x >>> k := by
  have hm : (promote x).msb = false := by
    rw [promote, BitVec.msb_setWidth]
    simp [BitVec.getLsbD_of_ge x 31 (by decide)]
  rw [BitVec.sshiftRight_eq_of_msb_false hm]
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [narrow16,promote,BitVec.getLsbD_setWidth,hi,decide_true,Bool.true_and,
    BitVec.getLsbD_ushiftRight]
  by_cases h : k+i < 32
  · simp [h]
  · have z := BitVec.getLsbD_of_ge x (k+i) (by omega)
    simp [h,z]

private theorem truncSub (x y : BitVec 16) :
    (promote x - promote y).setWidth 16 = x-y := by
  apply BitVec.eq_of_toNat_eq
  have hx := x.isLt
  have hy := y.isLt
  simp [promote,narrow16,BitVec.toNat_setWidth,BitVec.toNat_sub,Nat.reducePow]
  omega

private theorem truncNeg (x : BitVec 16) :
    (-(promote x)).setWidth 16 = -x := by
  apply BitVec.eq_of_toNat_eq
  have hx := x.isLt
  simp [promote,narrow16,BitVec.toNat_setWidth,BitVec.toNat_neg,Nat.reducePow]

private theorem unpromote (x : BitVec 16) : (promote x).setWidth 16 = x := by
  simp [narrow16,promote]

private theorem unsignedSign (x : BitVec 16) : inputSign x = x &&& 1 := by
  unfold inputSign
  change (promote x &&& (1 : BitVec 32)).setWidth 16 = _
  rw [BitVec.setWidth_and]
  rw [show (promote x).setWidth 16 = x from unpromote x]
  rfl

private theorem step_eq (w a : BitVec 16) (t : Nat) :
    step (inputPart w) a (BitVec.ofNat 16 t) = a + cHit w t := by
  unfold step inputPart cHit narrow16
  rw [BitVec.setWidth_add _ _ (by decide), unpromote, promotedShift, truncSub, promotedShift]

private theorem write_eq (w a : BitVec 16) :
    write (inputSign w) a = (-(w &&& 1) ^^^ a) + (w &&& 1) := by
  unfold write narrow16
  rw [BitVec.setWidth_add _ _ (by decide), BitVec.setWidth_xor, truncNeg,unpromote,unpromote,
    unsignedSign]

theorem source_word_eq (p : Profile) (w : BitVec 16) : word p w = cWord p w := by
  simp only [word, activeThresholds_eq, cWord, step_eq, write_eq]

theorem source_word_spec (p : Profile) (w : BitVec 16) :
    word p w = BitVec.ofInt 16 (sample p w) := (source_word_eq _ _).trans (cWord_correct _ _)

end Frodo.KEM.NoiseC.Source
