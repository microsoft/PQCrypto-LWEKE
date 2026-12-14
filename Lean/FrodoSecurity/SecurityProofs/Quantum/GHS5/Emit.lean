import SecurityProofs.Quantum.GHS5.Registers

/-! Copy one classical outcome into a fresh transcript cell. Only issued
replies are accessible. An extraction reads the compressed database
coherently and is disabled on every previously issued public target. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K] [NeZero c]

variable (enc : PK → M → R → C) (pk : Slot u c → PK)

/-- Read the reply after extending the history by the current request.
The same rule restricts controls on unreachable inputs as on live ones. -/
def token (l : Log (Slot u c)) (node : CPA u c PK M R C S K Z)
    (a : Online.Tape (Slot u c) S K C) (z : Z) (d : DB (PK × M × S) R) :
    Token Z PK M S C K :=
  match node with
  | .observe f _ => obs (f z)
  | .challenge j _ =>
    if j ∈ slots l then reply ((a j).2.2,(a j).1,(a j).2.1) else none
  | .extract j ct s _ =>
    if (ct,pk (j,0),s) ∉ (slots l).map (labels pk a)
    then hit (QuantumExtract.extraction (fibers enc (pk (j,0)) ct s) d) else none
  | _ => none

private theorem token_local (l : Log (Slot u c)) (node : CPA u c PK M R C S K Z)
    (a b : Online.Tape (Slot u c) S K C) (z : Z) (d : DB (PK × M × S) R)
    (agree : ∀ j ∈ slots l, a j = b j) :
    token enc pk l node a z d = token enc pk l node b z d := by
  cases node with
  | challenge j _ =>
    by_cases mem : j ∈ slots l
    · simp only [token,if_pos mem,agree j mem]
    · simp only [token,if_neg mem]
  | extract j ct s _ =>
    have eq : (slots l).map (labels pk a) = (slots l).map (labels pk b) := by
      apply List.map_congr_left
      intro k mem
      simp only [labels,agree k mem]
    simp only [token,eq]
  | _ => rfl

private theorem token_frame (l : Log (Slot u c)) (node : CPA u c PK M R C S K Z)
    (a : Online.Tape (Slot u c) S K C) (z : Z) (d : DB (PK × M × S) R)
    (x : Slot u c → PK × M × S) (r : Slot u c → R)
    (tags : ∀ j, Frame.tag enc (x j) (r j) = labels pk a j) :
    token enc pk l node a z (Frame.swaps x r (slots l) d) = token enc pk l node a z d := by
  cases node with
  | extract j ct s _ =>
    simp only [token]
    split
    next ok =>
      have permit : Frame.allowed enc x r (slots l) (ct,pk (j,0),s) := by
        unfold Frame.allowed
        rwa [show (fun k => Frame.tag enc (x k) (r k)) = labels pk a from funext tags]
      exact congrArg hit (Frame.extraction_swaps enc x r _ _ permit d)
    · rfl
  | _ => rfl

variable (i : Fin n) (h : Mem n Z PK M S C K → Log (Slot u c))
  (t : Mem n Z PK M S C K → CPA u c PK M R C S K Z)
  (fh : Free i h) (ft : Free i t)

-- Use the same enumeration of database addresses as the generic Ket.
local instance (priority := 2000) emitAddrDec : DecidableEq (PK × M × S) :=
  Classical.typeDecidableEq _

private def write (a : Online.Tape (Slot u c) S K C) (m : Mem n Z PK M S C K)
    (z : Z) (d : DB (PK × M × S) R) : Mem n Z PK M S C K :=
  Function.update m i (Equiv.swap none (token enc pk (h m) (t m) a z d) (m i))

include fh ft in
private theorem write_twice (a : Online.Tape (Slot u c) S K C) (m : Mem n Z PK M S C K)
    (z : Z) (d : DB (PK × M × S) R) :
    write enc pk i h t a (write enc pk i h t a m z d) z d = m := by
  unfold Free at fh ft
  simp only [write,fh,ft,Function.update_self,Equiv.swap_apply_self,
    Function.update_idem,Function.update_eq_self]

private def perm (fh : Free i h) (ft : Free i t) (a : Online.Tape (Slot u c) S K C) :
    Equiv.Perm ((Mem n Z PK M S C K × Z) × DB (PK × M × S) R) where
  toFun := fun ⟨⟨m,z⟩,d⟩ => ((write enc pk i h t a m z d,z),d)
  invFun := fun ⟨⟨m,z⟩,d⟩ => ((write enc pk i h t a m z d,z),d)
  left_inv := by rintro ⟨⟨m,z⟩,d⟩; simp only [write_twice enc pk i h t fh ft]
  right_inv := by rintro ⟨⟨m,z⟩,d⟩; simp only [write_twice enc pk i h t fh ft]

section
attribute [local instance 2000] Classical.typeDecidableEq
private def liftPerm {H X Y : Type} [Fintype H] [Fintype X] [Fintype Y]
    (p : Equiv.Perm (H × DB X Y)) : Ket X Y H ≃ₗᵢ[ℂ] Ket X Y H :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ p
end

private theorem emit_at (fh : Free i h) (ft : Free i t) (a : Online.Tape (Slot u c) S K C)
    (v : Ket (PK × M × S) R (Mem n Z PK M S C K × Z))
    (m : Mem n Z PK M S C K) (z : Z) (d : DB (PK × M × S) R) :
    liftPerm (perm enc pk i h t fh ft a) v ((m,z),d) =
      v ((write enc pk i h t a m z d,z),d) := rfl

def emit (fh : Free i h) (ft : Free i t) :
    Online.Control (S:=S) (Mem n Z PK M S C K × Z) K enc pk (fun w => h w.1) where
  apply a := liftPerm (perm enc pk i h t fh ft a)
  local_data := by
    intro a b l v onLog same
    have fhEq := fh
    unfold Free at fhEq
    ext ⟨⟨m,z⟩,d⟩
    rw [emit_at,emit_at]
    by_cases eq : h m = l
    · unfold write
      rw [token_local enc pk (h m) (t m) a b z d (by rwa [eq])]
    · have off (a : Online.Tape (Slot u c) S K C) :
          h (write enc pk i h t a m z d) ≠ l := by rwa [write,fhEq]
      exact (onLog (_,z) d (off a)).trans (onLog (_,z) d (off b)).symm
  stable := by
    intro a p j same v
    ext ⟨⟨m,z⟩,d⟩
    have keep : p (write enc pk i h t a m z d,z) = p (m,z) := same _ _ (fh m _)
    simp only [emit_at,project,part_apply,keep]
    by_cases e : p (m,z) = j <;> simp [e]
  sparse := by
    intro a D q v support d w big
    obtain ⟨m,z⟩ := w
    rw [emit_at]
    exact support d _ big
  frame := by
    intro a x r tags v
    have fhEq := fh
    unfold Free at fhEq
    ext ⟨⟨m,z⟩,d⟩
    simp only [Frame.undo_at,emit_at,issued,write]
    rw [fhEq,token_frame enc pk _ _ a z d x r tags]

theorem emit_keeps (fh : Free i h) (ft : Free i t) (a : Online.Tape (Slot u c) S K C)
    (j : Fin n) (diff : j ≠ i) :
    Keeps j ((emit enc pk i h t fh ft).apply a) := by
  intro y v
  ext ⟨⟨m,z⟩,d⟩
  change part (fun w => filterCell j w.1) y v ((write enc pk i h t a m z d,z),d) = _
  simp only [part_apply,filterCell,write,Function.update_of_ne diff]
  split_ifs <;> rfl

theorem emit_part (fh : Free i h) (ft : Free i t) (a : Online.Tape (Slot u c) S K C)
    (m : Mem n Z PK M S C K) (blank : m i = none)
    (v : Ket (PK × M × S) R Z) (y : Token Z PK M S C K) :
    part (fun w => filterCell i w.1) y ((emit enc pk i h t fh ft).apply a (put m v)) =
      put (Function.update m i y)
        (part (fun w => token enc pk (h m) (t m) a w.1 w.2) y v) := by
  ext ⟨⟨b,z⟩,d⟩
  have eq : write enc pk i h t a b z d = m ↔
      b = Function.update m i (token enc pk (h m) (t m) a z d) := by
    have inv : write enc pk i h t a b z d = m ↔ b = write enc pk i h t a m z d := by
      constructor
      · intro e
        rw [← e,write_twice enc pk i h t fh ft]
      · intro e
        rw [e,write_twice enc pk i h t fh ft]
    rw [inv]
    unfold write
    rw [blank,Equiv.swap_apply_left]
  simp only [emit,emit_at,part_apply,filterCell,put_at,eq]
  by_cases hy : token enc pk (h m) (t m) a z d = y
  · rw [hy, if_pos rfl]
    by_cases hby : b = Function.update m i y
    · subst b
      simp
    · simp only [if_neg hby,ite_self]
  · rw [if_neg hy,ite_self]
    by_cases hb : b = Function.update m i (token enc pk (h m) (t m) a z d)
    · subst b
      simp only [Function.update_self,if_neg hy]
    · simp only [if_neg hb,ite_self]

/-- Summing over the entire transcript alphabet gives the source
measurement law. Labels outside the constructor image have zero mass. -/
theorem regroup {I U L : Type} [Fintype I] [Fintype U] [Fintype L]
    (f : I → L) (hf : Function.Injective f) (p : U → I) (v : State U)
    (F : L → State U → ℝ) (zero : ∀ y, F y 0 = 0) :
    (∑ y, F y (part (fun x => f (p x)) y v)) = ∑ x, F (f x) (part p x v) := by
  calc
    _ = ∑ y ∈ Finset.univ.image f, F y (part (fun x => f (p x)) y v) := by
      symm
      apply Finset.sum_subset (Finset.subset_univ _)
      intro y _ off
      have vanish : part (fun x => f (p x)) y v = 0 := by
        ext x
        have ne : f (p x) ≠ y := fun eq =>
          off (Finset.mem_image.mpr ⟨p x,Finset.mem_univ _,eq⟩)
        simp [ne]
      rw [vanish,zero]
    _ = _ := by
      rw [Finset.sum_image hf.injOn]
      refine Finset.sum_congr rfl fun x _ => congrArg (F (f x)) ?_
      ext a
      simp only [part_apply,hf.eq_iff]

theorem regroup_const {U L : Type} [Fintype U] [Fintype L]
    (y : L) (v : State U) (F : L → State U → ℝ) (zero : ∀ a, F a 0 = 0) :
    (∑ a, F a (part (fun _ => y) a v)) = F y v := by
  rw [Finset.sum_eq_single y]
  · rw [part_id (fun _ : U => y) y v (fun _ ne => (ne rfl).elim)]
  · intro a _ ne
    have vanish : part (fun _ => y) a v = 0 := by
      ext x
      simp [Ne.symm ne]
    rw [vanish,zero]
  · simp

end
end Frodo.Security.GHS5.Compile
