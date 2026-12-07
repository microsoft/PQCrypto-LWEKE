import CRef_to_Lean.GeneratorWords
import CRef_to_Lean.LinkedMatrixRaw

namespace Frodo.KEM.Caller.Heap
open Frodo.GeneratorSource Frodo.DotProduct

private def sized (data : List UInt8) (n : Nat) : Bytes n :=
  Vector.ofFn fun i => data[i.val]?.getD 0

private theorem sized_octets {n : Nat} (v : Bytes n) : sized (octets v) n = v := by
  apply Vector.ext
  intro i hi
  simp [sized,octets,Vector.getElem?_eq_getElem hi,hi]

private def asBuffer (p : Profile) (st e seed : List UInt8) : Bytes (2*(p.n*8)) :=
  matrixWordBuffer (asWords (aWord p (sized seed 16)) (physicalWords 8 p.n st) (physicalWords p.n 8 e))

private def saBuffer (p : Profile) (s e seed : List UInt8) : Bytes (2*(8*p.n)) :=
  matrixWordBuffer (saWords (aWord p (sized seed 16)) (physicalWords 8 p.n s) (physicalWords 8 p.n e))

/-- Run the generated C multiplication folds on physical halfwords and write the
unmasked 16-bit output. The reached callers always supply the full output size. -/
def generatorStep {σ : Type} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  fun s name args n => match name,args with
  | "frodo_mul_add_as_plus_e",[.bytes st,.bytes e,.bytes seed] =>
    (s,sized (octets (asBuffer p st e seed)) n)
  | "frodo_mul_add_sa_plus_e",[.bytes st,.bytes e,.bytes seed] =>
    (s,sized (octets (saBuffer p st e seed)) n)
  | _,_ => rest s name args n

theorem generator_as_reply {σ : Type} (p : Profile) (rest : HelperStep σ) (state : σ)
    (stBytes eBytes seedBytes : List UInt8) (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (seed : Bytes 16)
    (hs : stBytes = octets (storedST p st)) (he : matrixBytes eBytes e) (ha : seedBytes = octets seed) :
    matrixBytes (octets ((generatorStep p rest) state "frodo_mul_add_as_plus_e"
      [.bytes stBytes,.bytes eBytes,.bytes seedBytes] (2*(p.n*8))).2)
      (add (mul (gen p fipsPrimitives seed) (reduceSecret p st)) e) := by
  have store : storedST p st = matrixWordBuffer st := rfl
  have phys : physicalWords 8 p.n stBytes = st := by
    rw [hs,store]
    funext i j
    exact (matrixWordBuffer_rep st).2 i j
  simp only [generatorStep,sized_octets,asBuffer,ha,phys]
  have h := matrixBytes_narrow p (matrixWordBuffer_rep
    (asWords (aWord p seed) st (physicalWords p.n 8 eBytes)))
  rw [as_narrow,physical_represented p he] at h
  exact h

theorem generator_sa_reply {σ : Type} (p : Profile) (rest : HelperStep σ) (state : σ)
    (stBytes eBytes seedBytes : List UInt8) (st e : Matrix p.d 8 p.n) (seed : Bytes 16)
    (hs : matrixBytes stBytes st) (he : matrixBytes eBytes e) (ha : seedBytes = octets seed) :
    matrixBytes (octets ((generatorStep p rest) state "frodo_mul_add_sa_plus_e"
      [.bytes stBytes,.bytes eBytes,.bytes seedBytes] (2*(8*p.n))).2)
      (add (mul st (gen p fipsPrimitives seed)) e) := by
  simp only [generatorStep,sized_octets,saBuffer,ha]
  have h := matrixBytes_narrow p (matrixWordBuffer_rep
    (saWords (aWord p seed) (physicalWords 8 p.n stBytes) (physicalWords 8 p.n eBytes)))
  rw [sa_narrow,physical_represented p hs,physical_represented p he] at h
  exact h

end Frodo.KEM.Caller.Heap
