import SecurityProofs.Quantum.Figure5.ExtractReplyExact

/-! One compiled block starting with fresh ancillary wires agrees
amplitude by amplitude with the recorded-instrument simulator step. -/
namespace Frodo.Security.Figure5ExtractReply
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates QROM QuantumPuncture
open Figure5ExtractQuery (Database)
open Figure5ExtractBasis (unfolded)
open QuantumDecapInstrument
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqInstrument (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 500000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Figure5ExtractBasis.coincide from SecurityProofs.Quantum.Figure5.ExtractBasis
open private Sequence.xor_self Sequence.xor_zero_left from SecurityProofs.Quantum.DecapXorReply

abbrev Input (p : Profile) (Z : Type) [Fintype Z] := Sequence.Ket (Derive p) (Pair p) Z

def load (pk : Pub p) (v : Input p Z) : Ket p Z := (WithLp.equiv 2 _).symm fun ⟨⟨a,w,⟨z,en,t,k⟩,b⟩,db⟩ =>
  if a=.inl pk ∧ w=clear p ∧ en=false ∧ t=none ∧ k=clear p ∧ b=false then Sequence.compress v db z else 0

theorem key_inj (p : Profile) : Function.Injective (Sequence.keyWord p) := by
  intro u v eq
  apply Figure5Wire.field_inj _
  apply List.ext_getElem (by simp)
  intro i h j
  have sz : i < width p := by
    simp only [Figure5Wire.field_length] at h
    unfold width; omega
  have e := congrFun eq ⟨i,sz⟩
  simpa [Sequence.keyWord,pad,List.getElem?_eq_getElem h,List.getElem?_eq_getElem j] using e

private theorem zero_row (xs : List (Derive p)) (db : Database p) (z : Z) :
    QuantumExtract.basisChange xs (fun _ _ => (0:ℂ)) db z = 0 := by
  induction xs generalizing db with
  | nil => rfl
  | cons i is ih => simp [QuantumExtract.basisChange,QuantumExtract.switch,ih]

private theorem recording (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (d fb : Field p) (F₀ : List Bool → Field p) (ch : Cipher p) (target : Z → Cipher p) (v : Input p Z)
    (db : Database p) (z : Z) (legal : target z ≠ ch) (t : Option (Derive p)) (w : KeyWord p) :
    let S := fun z x => targetFiber pr (wireRequest p pk sk d fb (target z) F₀) x
    unfolded (extractGate pr pk d ch (record target) (load pk v)) db (clean pk z t w) =
      if w=clear p then decompressed S (Sequence.compress v) t db z else 0 := by
  intro S
  by_cases hw : w=clear p
  · rw [if_pos hw]; subst w
    unfold unfolded decompressed
    rw [show Figure5ExtractBasis.deriveEq p = (fun a b : Derive p => LinearOrder.toDecidableEq a b) from Subsingleton.elim ..]
    refine @Figure5ExtractBasis.coincide (Derive p) (Pair p) _ _ (fun a b => LinearOrder.toDecidableEq a b) _ _ _ _ _ _ _ ?_ db
    intro h
    simp only [clean,record_at,load,WithLp.equiv_symm_apply,PiLp.toLp_apply,recordBranch]
    have sf : S z = fiber pr pk d (target z) := funext (wire_fiber pr pk sk d fb (target z) F₀)
    simp only [sf,selected,if_neg legal,true_and,and_true]
    have eq (r : Option (Derive p)) : Equiv.swap none r t = none ↔ r=t := by
      rw [Equiv.apply_eq_iff_eq_symm_apply,Equiv.symm_swap,Equiv.swap_apply_left,eq_comm]
    simp only [eq]
  · rw [if_neg hw]
    apply Eq.trans _ (zero_row (Z:=Z) Finset.univ.toList db z)
    apply Figure5ExtractBasis.coincide
    intro h
    simp only [clean,record_at,load,WithLp.equiv_symm_apply,PiLp.toLp_apply,hw,and_false,false_and,if_false]

/-- The coherent, three-query, refuse-aware circuit realizes the previous
recorded decapsulation semantics, including all amplitudes on ordinary-basis
missing cells and an arbitrary superposition of legal targets. -/
theorem step_at (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (F₀ : List Bool → Field p) (fb : Field p) (ch : Cipher p) (target : Z → Cipher p)
    (v : Input p Z) (db : Database p) (z : Z) (legal : target z ≠ ch) (t : Option (Derive p)) (k : Field p) :
    let req := fun z => wireRequest p pk sk (g pk) fb (target z) F₀
    unfolded (block pr pk g (typedF p F₀) fb ch target (load pk v)) db (clean pk z t (Sequence.keyWord p k)) =
      Sequence.step true pr req v ((z,t,k),db) := by
  intro req
  rw [coherent_wire pr pk sk g F₀ fb ch target _ db z legal,recording pr pk sk (g pk) fb F₀ ch target v db z legal]
  let j := simulatedReply pr (req z) t db
  have same : wordXor (Sequence.keyWord p k) (Sequence.keyWord p j) = clear p ↔ k=j := by
    constructor
    · intro h
      have back := congrArg (fun w => wordXor w (Sequence.keyWord p j)) h
      exact key_inj p ((wordXor_cancel _ _).symm.trans (back.trans (Sequence.xor_zero_left _)))
    · rintro rfl; exact Sequence.xor_self _
  let S := fun z => targetFiber pr (req z)
  have src : Sequence.step true pr req v ((z,t,k),db) =
      @ite ℂ (k=j) (Classical.propDecidable _) (decompressed S (Sequence.compress v) t db z) 0 := rfl
  rw [src]
  by_cases h : k=j
  · rw [if_pos h,if_pos (same.mpr h)]
  · rw [if_neg h,if_neg (fun eq => h (same.mp eq))]

/-- Embedding of the old typed output into the hardware registers. -/
def encode (pk : Pub p) : (Z × Option (Derive p) × Field p) → Reg p Z :=
  fun ⟨z,t,k⟩ => clean pk z t (Sequence.keyWord p k)

theorem encode_inj (pk : Pub p) : Function.Injective (encode (Z:=Z) pk) := by
  rintro ⟨z,t,k⟩ ⟨z',t',k'⟩ eq
  have cz := congrArg (fun b : Reg p Z => b.2.2.1.1) eq
  have ct := congrArg (fun b : Reg p Z => b.2.2.1.2.2.1) eq
  have ck := congrArg (fun b : Reg p Z => b.2.2.1.2.2.2) eq
  exact Prod.ext cz (Prod.ext ct (key_inj p ck))

def output (pk : Pub p) (u : Sequence.Ket (Derive p) (Pair p) (Sequence.Next (Derive p) Z (Field p)))
    (db : Database p) (b : Reg p Z) : ℂ :=
  if h : ∃ i, encode pk i=b then u (h.choose,db) else 0

private theorem out_at (pk : Pub p) (u : Sequence.Ket (Derive p) (Pair p) (Sequence.Next (Derive p) Z (Field p)))
    (db : Database p) (i : Z × Option (Derive p) × Field p) :
    output pk u db (encode pk i) = u (i,db) := by
  have h : ∃ j, encode pk j=encode pk i := ⟨i,rfl⟩
  rw [output,dif_pos h,(encode_inj pk h.choose_spec)]

private theorem dirty_record (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Input p Z) (db : Database p) (i : Reg p Z)
    (dirty : ¬ ∃ z t k, clean pk z t k=i) :
    unfolded (extractGate pr pk d ch (record target) (load pk v)) db i = 0 := by
  apply Eq.trans _ (zero_row (Z:=Unit) Finset.univ.toList db ())
  apply Figure5ExtractBasis.coincide
  intro h
  rcases i with ⟨a,r,⟨z,en,t,k⟩,b⟩
  simp only [record_at,load,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  apply if_neg
  rintro ⟨rfl,rfl,rfl,_,_,rfl⟩
  exact dirty ⟨z,t,k,rfl⟩

/-- All hardware amplitudes agree with the output isometry of the old
recorded game. This also rules out leaked flag, selector, and answer scratch
and noncanonical shared-key encodings. -/
theorem step_full (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (F₀ : List Bool → Field p) (fb : Field p) (ch : Cipher p) (target : Z → Cipher p)
    (legal : ∀ z, target z ≠ ch) (v : Input p Z) (db : Database p) (i : Reg p Z) :
    let req := fun z => wireRequest p pk sk (g pk) fb (target z) F₀
    unfolded (block pr pk g (typedF p F₀) fb ch target (load pk v)) db i =
      output pk (Sequence.step true pr req v) db i := by
  intro req
  by_cases hx : ∃ j, encode pk j=i
  · obtain ⟨⟨z,t,k⟩,rfl⟩ := hx
    rw [out_at]
    exact step_at pr pk sk g F₀ fb ch target v db z (legal z) t k
  rw [output,dif_neg hx]
  by_cases hc : ∃ z t w, clean pk z t w=i
  · obtain ⟨z,t,w,rfl⟩ := hc
    rw [coherent_wire pr pk sk g F₀ fb ch target _ db z (legal z),recording pr pk sk (g pk) fb F₀ ch target v db z (legal z)]
    apply if_neg
    let j := simulatedReply pr (req z) t db
    intro eq
    have back := congrArg (fun u => wordXor u (Sequence.keyWord p j)) eq
    have kw : w=Sequence.keyWord p j := (wordXor_cancel _ _).symm.trans (back.trans (Sequence.xor_zero_left _))
    exact hx ⟨(z,t,j),congrArg (clean pk z t) kw.symm⟩
  · rw [amplitude]
    apply dirty_record
    rintro ⟨z,t,w,eq⟩
    have visible := congrArg (plainRun pr pk g (typedF p F₀) fb ch target db) eq
    rw [plain_clean,Equiv.apply_symm_apply] at visible
    exact hc ⟨z,t,_,visible⟩

end
end Frodo.Security.Figure5ExtractReply
