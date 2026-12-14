import SecurityProofs.Quantum.GHS5.Registers

/-! The two public ports of a padded query phase. The choice of port is
frozen by the old transcript. A classical key read places its answer in a
fresh transcript cell. Both ports act as identities on inactive branches. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open Figure5MeasuredCompiler (compressedRead compressedRead_sum change_twice_ket)
open private QuantumDecapInstrument.Sequence.update from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK] [Nonempty PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Nonempty C] [Fintype K] [Nonempty S] [Nonempty K]

private def idle {X Y : Type} (x : X) : Port X Y Z where
  address _ := x
  write _ := Equiv.refl _
  fixed _ _ := rfl

private theorem idle_g {X : Type} [Fintype X] [LinearOrder X] (x : X) (v : Ket X R Z) :
    Frame.gRead (idle x) v = v := by
  have same (w : Ket X R Z) : MeasNoRecord.applyPort (idle x) w = w := by
    ext ⟨z,d⟩
    change w (((QuantumDecapInstrument.Sequence.update (idle x) (d x)).symm z),d) = w (z,d)
    cases d x <;> rfl
  rw [Frame.gRead_apply, compressedRead, same, change_twice_ket]

private def branchG {H X : Type} (ports : H → Port X R Z) : Port X R (H × Z) where
  address a := (ports a.1).address a.2
  write y :=
    { toFun := fun a => (a.1,(ports a.1).write y a.2)
      invFun := fun a => (a.1,((ports a.1).write y).symm a.2)
      left_inv := by rintro ⟨h,z⟩; simp
      right_inv := by rintro ⟨h,z⟩; simp }
  fixed y a := (ports a.1).fixed y a.2

private theorem branchG_put {H X : Type} [Fintype H] [Fintype X] [LinearOrder X]
    (ports : H → Port X R Z) (m : H) (v : Ket X R Z) :
    Frame.gRead (branchG ports) (put m v) = put m (Frame.gRead (ports m) v) := by
  ext ⟨⟨a,z⟩,d⟩
  have step (r : Option R) :
      (QuantumDecapInstrument.Sequence.update (branchG ports) r).symm (a,z) =
        (a,(QuantumDecapInstrument.Sequence.update (ports a) r).symm z) := by cases r <;> rfl
  rw [Frame.gRead_apply,compressedRead_sum,put_at,Frame.gRead_apply,compressedRead_sum]
  by_cases eq : a = m
  · subst m
    rw [if_pos rfl]
    refine Finset.sum_congr rfl fun i _ => congrArg (_ * ·) ?_
    refine Finset.sum_congr rfl fun j _ => congrArg (_ * ·) ?_
    rw [step,put_at,if_pos rfl]
    rfl
  · rw [if_neg eq]
    refine Finset.sum_eq_zero fun i _ => ?_
    rw [step]
    simp only [put_at,if_neg eq,mul_zero,Finset.sum_const_zero]

private def gNode : CPA u c PK M R C S K Z → Port (PK × M × S) R Z
  | .readG p _ => p
  | _ => idle (Classical.arbitrary _)

private def hNode : CPA u c PK M R C S K Z → Port (PK × M × C × S) K Z
  | .readH p _ => p
  | .readKey x _ => idle x
  | _ => idle (Classical.arbitrary _)

private def saveKey : CPA u c PK M R C S K Z → K → Token Z PK M S C K
  | .readKey .., y => key y
  | _, _ => none

private def toggle {L : Type} (i : Fin n) (a : Option L) :
    Equiv.Perm (Fin n → Option L) where
  toFun m := Function.update m i (Equiv.swap none a (m i))
  invFun m := Function.update m i (Equiv.swap none a (m i))
  left_inv m := by simp only [Function.update_self,Equiv.swap_apply_self,
    Function.update_idem,Function.update_eq_self]
  right_inv m := by simp only [Function.update_self,Equiv.swap_apply_self,
    Function.update_idem,Function.update_eq_self]

private theorem toggle_free {L V : Type} {i : Fin n} {f : (Fin n → Option L) → V}
    (hf : Free i f) (a : Option L) (m : Fin n → Option L) :
    f (toggle i a m) = f m := hf m _

private theorem toggle_blank {L : Type} {i : Fin n} {m : Fin n → Option L}
    (blank : m i = none) (a : Option L) : toggle i a m = Function.update m i a := by
  change Function.update m i (Equiv.swap none a (m i)) = _
  rw [blank,Equiv.swap_apply_left]

/-- When the transcript is blank at i, a write controlled by the new
prefix and the same write controlled by the old prefix have equal
amplitudes. Both vanish unless the prefixes agree away from i. -/
private theorem transfer {L V : Type} [DecidableEq L] {i : Fin n} {t : (Fin n → L) → V}
    (ft : Free i t) (m a : Fin n → L) (out : V → L) (amp : V → ℂ) :
    (if a = Function.update m i (out (t a)) then amp (t a) else 0) =
      (if a = Function.update m i (out (t m)) then amp (t m) else 0) := by
  by_cases eq : t a = t m
  · rw [eq]
  · have ne (w : L) : a ≠ Function.update m i w := by
      intro e
      exact eq ((congrArg t e).trans (ft m w))
    rw [if_neg (ne _),if_neg (ne _)]

variable (i : Fin n) (h : Mem n Z PK M S C K → Online.Log (Slot u c))
    (t : Mem n Z PK M S C K → CPA u c PK M R C S K Z)
    (fh : Free i h) (ft : Free i t)

private def branchH (i : Fin n)
    (t : Mem n Z PK M S C K → CPA u c PK M R C S K Z) (ft : Free i t) :
    Port (PK × M × C × S) K (Mem n Z PK M S C K × Z) where
  address a := (hNode (t a.1)).address a.2
  write y :=
    { toFun := fun a =>
        (toggle i (saveKey (t a.1) y) a.1,(hNode (t a.1)).write y a.2)
      invFun := fun a =>
        (toggle i (saveKey (t a.1) y) a.1,((hNode (t a.1)).write y).symm a.2)
      left_inv := by
        rintro ⟨a,z⟩
        simp only [toggle_free ft,Equiv.symm_apply_apply]
        exact Prod.ext ((toggle i (saveKey (t a) y)).symm_apply_apply a) rfl
      right_inv := by
        rintro ⟨a,z⟩
        simp only [toggle_free ft,Equiv.apply_symm_apply]
        exact Prod.ext ((toggle i (saveKey (t a) y)).apply_symm_apply a) rfl }
  fixed y a := by
    change (hNode (t (toggle i (saveKey (t a.1) y) a.1))).address
      ((hNode (t a.1)).write y a.2) = _
    rw [toggle_free ft,Port.fixed]

private def hashStep (i : Fin n) (f : Serial.Table PK M C S K)
    (m : Mem n Z PK M S C K) (a : CPA u c PK M R C S K Z)
    (v : Ket (PK × M × S) R Z) :=
  match a with
  | .readH p _ => put m (Frame.hashRead p f v)
  | .readKey x _ => put (Function.update m i (key (f x))) v
  | _ => put m v

private theorem branchH_put (f : Serial.Table PK M C S K)
    (m : Mem n Z PK M S C K) (blank : m i = none) (v : Ket (PK × M × S) R Z)
    (ft : Free i t) :
    Frame.hashRead (branchH i t ft) f (put m v) = hashStep i f m (t m) v := by
  ext ⟨⟨a,z⟩,d⟩
  let val := fun b : CPA u c PK M R C S K Z => f ((hNode b).address z)
  change put m v (((toggle i (saveKey (t a) (val (t a)))).symm a,
    ((hNode (t a)).write (val (t a))).symm z), d) = _
  simp only [put_at, Equiv.symm_apply_eq, toggle_blank blank]
  refine Eq.trans (transfer ft m a (fun b => saveKey b (val b))
        (fun b => v (((hNode b).write (val b)).symm z,d))) ?_
  have idleCell : Function.update m i none = m := Function.update_eq_self_iff.mpr blank.symm
  cases t m <;> simp only [hashStep,saveKey,hNode,idleCell,put_at,val,idle] <;>
    split_ifs with h <;> first | rfl | simp [h]

def gQuery (i : Fin n) (h : Mem n Z PK M S C K → Online.Log (Slot u c))
    (t : Mem n Z PK M S C K → CPA u c PK M R C S K Z)
    (_fh : Free i h) (_ft : Free i t) :
    Online.Query PK M S R C K (fun x : Mem n Z PK M S C K × Z => h x.1) :=
  .g (branchG fun a => gNode (t a)) (fun _ _ => rfl)

def hQuery (i : Fin n) (h : Mem n Z PK M S C K → Online.Log (Slot u c))
    (t : Mem n Z PK M S C K → CPA u c PK M R C S K Z)
    (fh : Free i h) (ft : Free i t) :
    Online.Query PK M S R C K (fun x : Mem n Z PK M S C K × Z => h x.1) :=
  .hash (branchH i t ft) (fun y a => toggle_free fh (saveKey (t a.1) y) a.1)

@[simp] theorem gQuery_charge : (gQuery i h t fh ft).charge = 1 := rfl

@[simp] theorem hQuery_charge : (hQuery i h t fh ft).charge = 0 := rfl

theorem gQuery_keeps (f : Serial.Table PK M C S K) (j : Fin n) (_ne : j ≠ i) :
    Keeps j ((gQuery i h t fh ft).call.gate f) := by
  intro a v
  exact g_project (branchG fun b => gNode (t b)) (filterCell j) a (fun _ _ => rfl) v

theorem hQuery_keeps (f : Serial.Table PK M C S K) (j : Fin n) (ne : j ≠ i) :
    Keeps j ((hQuery i h t fh ft).call.gate f) := by
  intro a v
  refine h_project (branchH i t ft) f (filterCell j) a ?_ v
  intro y b
  exact Function.update_of_ne ne _ _

def portStep (i : Fin n) (f : Serial.Table PK M C S K)
    (m : Mem n Z PK M S C K) (a : CPA u c PK M R C S K Z)
    (v : Ket (PK × M × S) R Z) :=
  match a with
  | .readG p _ => put m (Frame.gRead p v)
  | .readH p _ => put m (Frame.hashRead p f v)
  | .readKey x _ => put (Function.update m i (key (f x))) v
  | _ => put m v

theorem ports_put (f : Serial.Table PK M C S K)
    (m : Mem n Z PK M S C K) (blank : m i = none) (v : Ket (PK × M × S) R Z) :
    (hQuery i h t fh ft).call.gate f ((gQuery i h t fh ft).call.gate f (put m v)) =
      portStep i f m (t m) v := by
  change Frame.hashRead (branchH i t ft) f
    (Frame.gRead (branchG fun a => gNode (t a)) (put m v)) = _
  rw [branchG_put,branchH_put i t f m blank _ ft]
  cases t m <;> simp only [gNode,hashStep,portStep,idle_g]

end
end Frodo.Security.GHS5.Compile
