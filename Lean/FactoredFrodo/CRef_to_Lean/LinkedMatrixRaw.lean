import CRef_to_Lean.LinkedMatrix
import CRef_to_Lean.CallerHeapInline

/-! Concrete execution of the two small-output matrix products on caller byte
buffers. `physicalWords` uses the little-endian object representation of
uint16_t. `wordFold` applies the promoted multiply and uint16_t writeback on
each inner iteration. The matching source-body contracts are checked by WP. -/
namespace Frodo.KEM.Caller.Heap
open Frodo.DotProduct Frodo.Selection
set_option maxHeartbeats 1000000

private theorem word_width (p : Profile) : p.d ≤ 16 := by
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> simp [Profile.d]

private def flatWord {r c : Nat} (m : Matrix 16 r c) (k : Nat) : BitVec 16 :=
  if hr : k/c < r then
    if hc : k%c < c then m ⟨_,hr⟩ ⟨_,hc⟩ else 0
  else 0

/-- Write a row-major array of native halfwords in little-endian order. -/
def matrixWordBuffer {r c : Nat} (m : Matrix 16 r c) : Bytes (2*(r*c)) :=
  Vector.ofFn fun i => storePart (flatWord m (i.val/2)) i.val

theorem matrixWordBuffer_rep {r c : Nat} (m : Matrix 16 r c) :
    matrixBytes (octets (matrixWordBuffer m)) m := by
  refine ⟨by simp [octets],?_⟩
  intro i j
  let k := i.val*c+j.val
  have hlast := Nat.mul_le_mul_right c i.isLt
  rw [Nat.succ_mul] at hlast
  have hc := j.isLt
  have hp : 0<c := by omega
  have hk : k < r*c := by dsimp [k]; omega
  have lo : 2*k < 2*(r*c) := by omega
  have hi : 2*k+1 < 2*(r*c) := by omega
  have hr : k/c=i.val := by simp [k,Nat.add_comm _ j.val,Nat.add_mul_div_right _ _ hp,Nat.div_eq_of_lt hc]
  have hj : k%c=j.val := by simp [k,Nat.mod_eq_of_lt hc]
  have flat : flatWord m k = m i j := by simp [flatWord,hr,hj,i.isLt,j.isLt]
  have atByte (ix : Nat) (h : ix<2*(r*c)) :
      (octets (matrixWordBuffer m))[ix]?.getD 0 = storePart (flatWord m (ix/2)) ix := by
    simp [octets,matrixWordBuffer,Vector.getElem?_eq_getElem h,h]
  change BitVec.ofNat 16 (((octets (matrixWordBuffer m))[2*k]?.getD 0).toNat +
    256*((octets (matrixWordBuffer m))[2*k+1]?.getD 0).toNat) = _
  rw [atByte _ lo,atByte _ hi]
  have ie : (2*k)/2=k := by omega
  have io : (2*k+1)/2=k := by omega
  have pe : (2*k)%2=0 := by omega
  have po : (2*k+1)%2=1 := by omega
  rw [ie,io,flat]
  have bound := (m i j).isLt
  apply BitVec.eq_of_toNat_eq
  simp [storePart,pe,po,UInt8.toNat_ofNat,BitVec.toNat_ofNat]
  omega

abbrev words128 (m : Matrix 16 8 8) : Bytes 128 := matrixWordBuffer m

theorem words128_rep (m : Matrix 16 8 8) : matrixBytes (octets (words128 m)) m :=
  matrixWordBuffer_rep m

theorem physical_represented (p : Profile) {r c : Nat} {data : List UInt8}
    {m : Matrix p.d r c} (h : matrixBytes data m) :
    narrow p.d (physicalWords r c data) = m := by
  funext i j
  unfold narrow physicalWords
  rw [BitVec.setWidth_ofNat_of_le (word_width p)]
  exact h.2 i j

theorem matrixBytes_narrow (p : Profile) {r c : Nat} {data : List UInt8}
    {m : Matrix 16 r c} (h : matrixBytes data m) :
    matrixBytes data (narrow p.d m) := by
  refine ⟨h.1,?_⟩
  intro i j
  have e := congrArg (BitVec.setWidth p.d) (h.2 i j)
  simpa only [narrow,BitVec.setWidth_ofNat_of_le (word_width p)] using e

/-- C `frodo_mul_bs`. Both the ciphertext rows and the secret columns are
contiguous arrays of n physical halfwords. -/
def mulBSBuffer (p : Profile) (bp s : List UInt8) : Bytes 128 :=
  let b := physicalWords 8 p.n bp
  let st := physicalWords 8 p.n s
  words128 fun r c => wordFold (b r) (st c) 0 &&& referenceMask p

/-- C `frodo_mul_add_sb_plus_e`. The initial accumulator is E[r,c]. The
public operand advances by eight halfwords on each inner iteration. -/
def mulSBBuffer (p : Profile) (b sp e : List UInt8) : Bytes 128 :=
  let pub := physicalWords p.n 8 b
  let secret := physicalWords 8 p.n sp
  let noise := physicalWords 8 8 e
  words128 fun r c => wordFold (fun k => pub k c) (secret r) (noise r c) &&& referenceMask p

/-- The caller's argument order is (B′,Sᵀ) for BS and (B,S′,E″) for SB. -/
def matrixStep {σ : Type} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  fun state name args size => match name,args,size with
  | "frodo_mul_bs", [.bytes bp,.bytes st], 128 => (state,mulBSBuffer p bp st)
  | "frodo_mul_add_sb_plus_e", [.bytes b,.bytes sp,.bytes e], 128 =>
    (state,mulSBBuffer p b sp e)
  | name,args,n => rest state name args n

theorem mulBS_physical (p : Profile) (bp s : List UInt8) :
    matrixBytes (octets (mulBSBuffer p bp s))
      (widenWords (mul (narrow p.d (physicalWords 8 p.n bp))
        (reduceSecret p (physicalWords 8 p.n s)))) := by
  unfold mulBSBuffer
  let raw : Matrix 16 8 8 := fun r c => wordFold ((physicalWords 8 p.n bp) r)
    ((physicalWords 8 p.n s) c) 0 &&& referenceMask p
  have eq : raw = widenWords (mul (narrow p.d (physicalWords 8 p.n bp))
      (reduceSecret p (physicalWords 8 p.n s))) := by
    funext r c
    change _ &&& BitVec.ofNat 16 (2^p.d-1) = BitVec.setWidth 16 (_ : BitVec p.d)
    rw [←canonical_word_mask]
    apply congrArg (BitVec.setWidth 16)
    have h := mul_bs (word_width p) (physicalWords 8 p.n bp)
      (transpose (physicalWords 8 p.n s)) r c
    have columns : narrow p.d (transpose (physicalWords 8 p.n s)) =
        reduceSecret p (physicalWords 8 p.n s) := by
      funext i j
      apply BitVec.eq_of_toNat_eq
      simp [narrow,transpose,reduceSecret]
    rw [columns] at h
    exact h
  exact eq ▸ words128_rep raw

theorem mulSB_physical (p : Profile) (b sp e : List UInt8) :
    matrixBytes (octets (mulSBBuffer p b sp e)) (widenWords (add
      (mul (narrow p.d (physicalWords 8 p.n sp)) (narrow p.d (physicalWords p.n 8 b)))
      (narrow p.d (physicalWords 8 8 e)))) := by
  unfold mulSBBuffer
  let raw : Matrix 16 8 8 := fun r c => wordFold
    (fun k => physicalWords p.n 8 b k c) ((physicalWords 8 p.n sp) r)
    (physicalWords 8 8 e r c) &&& referenceMask p
  have eq : raw = widenWords (add
      (mul (narrow p.d (physicalWords 8 p.n sp)) (narrow p.d (physicalWords p.n 8 b)))
      (narrow p.d (physicalWords 8 8 e))) := by
    funext r c
    change _ &&& BitVec.ofNat 16 (2^p.d-1) = BitVec.setWidth 16 (_ : BitVec p.d)
    rw [←canonical_word_mask]
    exact congrArg (BitVec.setWidth 16) (mul_add_sb_plus_e (word_width p) _ _ _ r c)
  exact eq ▸ words128_rep raw

private theorem narrowWiden (p : Profile) {r c : Nat} (m : Matrix p.d r c) :
    narrow p.d (widenWords m) = m := Frodo.LinkedMatrix.narrow_widen p m

theorem mulBS_reply (p : Profile) {bp s : List UInt8} {b : Matrix p.d 8 p.n}
    (hb : matrixBytes bp (widenWords b)) :
    matrixBytes (octets (mulBSBuffer p bp s)) (mul b (reduceSecret p (physicalWords 8 p.n s))) := by
  have beq : physicalWords 8 p.n bp = widenWords b := funext fun i => funext fun j => hb.2 i j
  have h := matrixBytes_narrow p (mulBS_physical p bp s)
  simpa only [narrowWiden,beq] using h

theorem mulSB_reply (p : Profile) {b sp e : List UInt8} {B : Matrix p.d p.n 8}
    {S : Matrix p.d 8 p.n} {E : Matrix p.d 8 8}
    (hb : matrixBytes b B) (hs : matrixBytes sp S) (he : matrixBytes e E) :
    matrixBytes (octets (mulSBBuffer p b sp e)) (add (mul S B) E) := by
  have h := matrixBytes_narrow p (mulSB_physical p b sp e)
  simpa only [narrowWiden,physical_represented p hb,physical_represented p hs,
    physical_represented p he] using h

/-- The exact byte slice passed to mul_bs in decapsulation recovers the
secret matrix even for keys outside the image of key generation. -/
theorem secret_slice_words (p : Profile) (sk : Bytes p.skBytes) :
    physicalWords 8 p.n (((octets sk).drop (p.secBytes+p.pkBytes)).take (2*(8*p.n))) =
      (parseSecret p sk).st := by
  funext i j
  let k := i.val*p.n+j.val
  have bound := Nat.mul_le_mul_right p.n i.isLt
  rw [Nat.succ_mul] at bound
  have hj := j.isLt
  have hk : k<8*p.n := by dsimp [k]; omega
  have lo : 2*k<2*(8*p.n) := by omega
  have hi : 2*k+1<2*(8*p.n) := by omega
  rw [decap_sk_word_at p sk i j]
  unfold physicalWords
  let field := ((octets sk).drop (p.secBytes+p.pkBytes)).take (2*(8*p.n))
  change BitVec.ofNat 16 ((field[2*k]?.getD 0).toNat + 256*(field[2*k+1]?.getD 0).toNat) = _
  simp only [field,List.getElem?_take_of_lt lo,List.getElem?_take_of_lt hi,List.getElem?_drop]
  simp [octets,k,Nat.add_assoc]

@[simp] theorem matrixStep_bs {σ : Type} (p : Profile) (rest : HelperStep σ)
    (state : σ) (b st : List UInt8) :
    matrixStep p rest state "frodo_mul_bs" [.bytes b,.bytes st] 128 =
      (state,mulBSBuffer p b st) := rfl

@[simp] theorem matrixStep_sb {σ : Type} (p : Profile) (rest : HelperStep σ)
    (state : σ) (b sp e : List UInt8) :
    matrixStep p rest state "frodo_mul_add_sb_plus_e" [.bytes b,.bytes sp,.bytes e] 128 =
      (state,mulSBBuffer p b sp e) := rfl

end Frodo.KEM.Caller.Heap
