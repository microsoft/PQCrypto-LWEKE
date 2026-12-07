import CRef_to_Lean.GeneratorKernels
import CRef_to_Lean.ShakeBytes
import CRef_to_Lean.WordRepresentation

namespace Frodo.GeneratorSource
open Frodo.KEM Frodo.DotProduct

private theorem width (p : Profile) : p.d ≤ 16 := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp [Profile.d]

/-- The C counter begins with two little-endian halfwords in an otherwise
zero-filled 16-byte AES block. The second word is the starting column. -/
def counter (row col : Nat) : Bytes 16 := Vector.ofFn fun i =>
  match i.val with
  | 0 => UInt8.ofNat row
  | 1 => UInt8.ofNat (row >>> 8)
  | 2 => UInt8.ofNat col
  | 3 => UInt8.ofNat (col >>> 8)
  | _ => 0

private theorem counter_eq (i j : Nat) : counter i j = aesCounter i j := by
  apply Vector.ext
  intro j hj
  simp only [counter,aesCounter,Vector.getElem_ofFn,Nat.shiftRight_eq_div_pow,Nat.reducePow]
  cases j with
  | zero => rfl
  | succ j => cases j with
    | zero => rfl
    | succ j => cases j with
      | zero => rfl
      | succ j => cases j <;> rfl

/-- One word of C's generated A object, before reduction modulo q. Matrix
rows always use SHAKE128. The AES operation denotes the scalar single-block
contract checked by the separate source circuit and ECB traversal proofs. -/
def aWord (p : Profile) (seed : Bytes 16) (i j : Fin p.n) : BitVec 16 :=
  match p.generator with
  | .shake =>
    let input := [UInt8.ofNat i.val, UInt8.ofNat (i.val >>> 8)] ++ octets seed
    let row := Frodo.Primitives.ShakeBytes.result 21 input.toArray (2*p.n)
    BitVec.ofNat 16 (read16 row j.val)
  | .aes =>
    let block := Frodo.Primitives.aes128 seed (counter i.val (8*(j.val/8)))
    BitVec.ofNat 16 (read16 block (j.val%8))

theorem aWord_narrow (p : Profile) (seed : Bytes 16) :
    narrow p.d (aWord p seed) = gen p fipsPrimitives seed := by
  funext i j
  cases hg : p.generator with
  | shake =>
    rw [gen_shake_entry _ _ _ _ _ hg]
    simp only [narrow,aWord,hg,Frodo.Primitives.ShakeBytes.result128,
      Nat.shiftRight_eq_div_pow,le16,fipsPrimitives,BitVec.setWidth_ofNat_of_le (width p)]
  | aes =>
    rw [gen_aes_entry _ _ _ _ _ hg]
    simp only [narrow,aWord,hg,counter_eq,fipsPrimitives,BitVec.setWidth_ofNat_of_le (width p)]

private theorem zero_width (d : Nat) : (0 : BitVec 16).setWidth d = 0 := by
  apply BitVec.eq_of_toNat_eq
  simp

private theorem add_zero_left (d : Nat) (a : BitVec d) : (0 : BitVec d) + a = a := BitVec.zero_add a

theorem as_narrow (p : Profile) (seed : Bytes 16) (st : Matrix 16 8 p.n) (e : Matrix 16 p.n 8) :
    narrow p.d (asWords (aWord p seed) st e) =
      add (mul (gen p fipsPrimitives seed) (reduceSecret p st)) (narrow p.d e) := by
  rw [← aWord_narrow]
  funext i k
  simp only [narrow,asWords,BitVec.setWidth_add _ _ (width p),reducedFold (width p),
    zero_width,add_zero_left,add,mul,reduceSecret,transpose,BitVec.ofNat_toNat]
  rw [BitVec.add_comm]
  congr 1
  apply congrArg (fun f => Fin.foldl p.n f (0 : BitVec p.d))
  funext v j
  rw [BitVec.mul_comm]

theorem sa_narrow (p : Profile) (seed : Bytes 16) (s e : Matrix 16 8 p.n) :
    narrow p.d (saWords (aWord p seed) s e) =
      add (mul (narrow p.d s) (gen p fipsPrimitives seed)) (narrow p.d e) := by
  rw [← aWord_narrow]
  funext k i
  simp only [narrow,saWords,BitVec.setWidth_add _ _ (width p),reducedFold (width p),
    zero_width,add_zero_left,add,mul]
  apply BitVec.add_comm

end Frodo.GeneratorSource
