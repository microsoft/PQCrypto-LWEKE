import SecurityProofs.Quantum.SparseHadamard
import Mathlib.Logic.Equiv.Fin.Basic
import Mathlib.Data.Fin.Tuple.Basic

/-! Concrete bit coordinates for the Frodo G₂ cell. Each octet is split by
successive quotient and remainder operations at powers of two. -/
namespace Frodo.Security.QuantumSparseHadamard
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumExtract
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

def finWord : (n : ℕ) → Fin (2^n) ≃ Word n
  | 0 => show Fin 1 ≃ Unit from Equiv.ofUnique _ _
  | n+1 =>
    (finCongr (by rw [pow_succ,Nat.mul_comm] : 2^(n+1)=2*2^n)).trans
      ((@finProdFinEquiv 2 (2^n)).symm.trans (finTwoEquiv.prodCongr (finWord n)))

def appendWord : (m n : ℕ) → Word m × Word n ≃ Word (m+n)
  | 0,n => (Equiv.punitProd _).trans (Equiv.cast (congrArg Word (Nat.zero_add n).symm))
  | m+1,n => ((Equiv.prodAssoc Bool (Word m) (Word n)).trans ((Equiv.refl Bool).prodCongr (appendWord m n))).trans
      (Equiv.cast (show Word ((m+n)+1)=Word ((m+1)+n) from congrArg Word (Nat.succ_add m n).symm))

def bytesBits : (n : ℕ) → (Fin n → Fin 256) ≃ Word (8*n)
  | 0 => show (Fin 0 → Fin 256) ≃ Unit from Equiv.ofUnique _ _
  | n+1 =>
    (((Fin.consEquiv (fun _ : Fin (n+1) => Fin 256)).symm.trans ((finWord 8).prodCongr (bytesBits n))).trans
      (appendWord 8 (8*n))).trans (Equiv.cast (congrArg Word (by omega : 8+(8*n)=8*(n+1))))

def pairBits (p : Profile) : Pair p ≃ Word (width p) :=
  (((((SeededEncryption.bytesEquiv p.seedSEBytes).symm.trans (bytesBits p.seedSEBytes)).prodCongr
    ((SeededEncryption.bytesEquiv p.secBytes).symm.trans (bytesBits p.secBytes))).trans
      (appendWord (8*p.seedSEBytes) (8*p.secBytes))).trans
        (Equiv.cast (congrArg Word (Nat.mul_add 8 p.seedSEBytes p.secBytes).symm)))

private theorem axisInner {Y : Type} [Fintype Y] [Nonempty Y] (x : Cell Y) :
    inner (𝕜:=ℂ) (axis Y) x=x none-(((Real.sqrt (Fintype.card Y:ℝ))⁻¹:ℝ):ℂ)*∑j,x (some j) := by
  rw [PiLp.inner_apply,Fintype.sum_option]
  have stored (j : Y) : axis Y (some j) = -(((Real.sqrt (Fintype.card Y:ℝ))⁻¹:ℝ):ℂ) := by simp [axis,empty,flat]
  have blank : axis Y none=1 := by simp [axis,empty,flat]
  simp only [stored,blank,RCLike.inner_apply,map_one,mul_one,map_neg,Complex.conj_ofReal,mul_neg,
    Finset.sum_neg_distrib,←Finset.sum_mul];ring

/-- The bit-word circuit at these concrete pair coordinates acts exactly as
the reference decompression matrix in the Frodo game. -/
theorem profile_cell (p : Profile) (x : Cell (Pair p)) (i : Option (Pair p)) :
    let e := pairBits p
    cellCircuit (width p) (fun t => x (t.map e.symm)) (i.map e) = decompress (Pair p) x i := by
  intro e
  have sum : (∑ j : Word (width p), x (some (e.symm j)))=∑ j : Pair p,x (some j) :=
    e.symm.sum_comp (fun y => x (some y))
  have factor : w (width p)=(((Real.sqrt (Fintype.card (Pair p):ℝ))⁻¹:ℝ):ℂ) := by rw [coeff,Fintype.card_congr e.symm]
  rw [decompress_apply,axisInner]
  cases i with
  | none =>
    change cellCircuit (width p) _ none=_
    rw [circuit_blank]
    change w _ * (∑ j,x (some (e.symm j)))=_
    rw [sum,factor]
    change _=x none-(_)*(axis _ none)
    simp [axis,empty,flat]
  | some j =>
    change cellCircuit (width p) _ (some (e j))=_
    rw [circuit_present]
    change x (some (e.symm (e j)))+w _*(x none-w _*(∑ j,x (some (e.symm j))))=_
    rw [sum,factor,Equiv.symm_apply_apply]
    change _=x (some j)-(_)*(axis _ (some j))
    simp [axis,empty,flat];ring
end
end Frodo.Security.QuantumSparseHadamard
