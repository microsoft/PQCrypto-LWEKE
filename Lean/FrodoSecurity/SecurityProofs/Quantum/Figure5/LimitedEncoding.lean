import SecurityProofs.Quantum.LimitedTables
import SecurityProofs.Quantum.Figure5.QuantumXOF
import Mathlib.FieldTheory.Finite.GaloisField

/-! A binary coordinate representation for the limited-independent public
hash sampler. Input coordinates are the actual serialized Frodo address,
followed by a one and zero padding. Output coordinates are grouped into bytes. -/
namespace Frodo.Security.Figure5LimitedEncoding
open Frodo Figure5Profile Figure5QuantumCPA SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
open private Figure5QuantumCPA.pk_len Figure5QuantumCPA.finish_len from SecurityProofs.Quantum.Figure5.QuantumXOF

abbrev Domain (p : Profile) := Sum (Pub p) (Final p)
def wireBits (p : Profile) (a : Domain p) := serialized p (a.elim Sum.inl (Sum.inr ∘ Sum.inr))
def extra (p : Profile) :=
  max (8*p.pkBytes) (8*(p.packedBytes 8 p.n+p.packedBytes 8 8)+8*p.saltBytes+8*p.secBytes)+1
def bits (p : Profile) := extra p+p.secBytes*8
abbrev Elem (p : Profile) := GaloisField 2 (bits p)
noncomputable instance elemFinite (p : Profile) : Fintype (Elem p) := Fintype.ofFinite _

private theorem wire_len (p : Profile) (a : Domain p) : (wireBits p a).length<bits p := by
  cases a with
  | inl pk =>
    change (serialized p (.inl pk)).length<_
    rw [Figure5QuantumCPA.pk_len];unfold bits extra;omega
  | inr x =>
    change (serialized p (.inr (.inr x))).length<_
    rw [Figure5QuantumCPA.finish_len];unfold bits extra;omega

private theorem wire_inj (p : Profile) : Function.Injective (wireBits p) := by
  intro a b eq
  have h := serialized_injective p eq
  cases a <;> cases b <;> simp_all

def basis (p : Profile) : Module.Basis (Fin (bits p)) (ZMod 2) (Elem p) :=
  Module.finBasisOfFinrankEq (ZMod 2) (Elem p) (GaloisField.finrank 2 (by unfold bits extra;omega))

def pad (xs : List Bool) (i : ℕ) : Bool := if h : i<xs.length then xs[i] else decide (i=xs.length)

private theorem pad_injective {xs ys : List Bool} (n : ℕ) (a : xs.length<n) (b : ys.length<n)
    (eq : ∀i : Fin n,pad xs i=pad ys i) : xs=ys := by
  have len : xs.length=ys.length := by
    apply le_antisymm
    · by_contra! h
      have e := eq ⟨xs.length,a⟩
      simp [pad,show ¬xs.length<ys.length by omega,show xs.length≠ys.length by omega] at e
    · by_contra! h
      have e := eq ⟨ys.length,b⟩
      simp [pad,show ¬ys.length<xs.length by omega,show ys.length≠xs.length by omega] at e
  apply List.ext_getElem len
  intro i hi hj;have e := eq ⟨i,hi.trans a⟩
  simpa [pad,hi,hj] using e

def bit : Bool ≃ ZMod 2 := finTwoEquiv.symm.trans (ZMod.finEquiv 2).toEquiv

def code (p : Profile) : Domain p ↪ Elem p where
  toFun a := (basis p).equivFun.symm fun i => bit (pad (wireBits p a) i)
  inj' := by
    intro a b h
    apply wire_inj p
    apply pad_injective (bits p) (wire_len p a) (wire_len p b)
    intro i
    exact bit.injective (congrFun ((basis p).equivFun.symm.injective h) i)

private def byte : (Fin 8 → ZMod 2) ≃ Fin 256 :=
  (Equiv.piCongrRight (fun _ => (ZMod.finEquiv 2).symm.toEquiv)).trans finFunctionFinEquiv

private def outputBytes (p : Profile) : (Fin (p.secBytes*8) → ZMod 2) ≃ Field p :=
  ((finProdFinEquiv.symm.arrowCongr (Equiv.refl _)).trans (Equiv.curry _ _ _)).trans
    ((Equiv.piCongrRight fun _ => byte).trans (SeededEncryption.bytesEquiv _))

private def parts (p : Profile) : Elem p ≃ (Fin (extra p)→ZMod 2) × Field p :=
  (basis p).equivFun.toEquiv.trans ((finSumFinEquiv.symm.arrowCongr (Equiv.refl _)).trans
    ((Equiv.sumArrowEquivProdArrow _ _ _).trans (Equiv.prodCongr (Equiv.refl _) (outputBytes p))))

def decode (p : Profile) (u : Elem p) : Field p := (parts p u).2
open private SHAKEMatrix.flat_snd from SecurityProofs.Shared.SHAKEMatrix
theorem balanced (p : Profile) : (flat (Elem p)).map (decode p)=flat (Field p) := by
  change (flat (Elem p)).map (Prod.snd ∘ parts p)=_
  rw [←PMF.map_comp,flat_equiv,SHAKEMatrix.flat_snd]

end
end Frodo.Security.Figure5LimitedEncoding
