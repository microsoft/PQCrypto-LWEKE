import SecurityProofs.Quantum.Figure5.ExtractAvoid
import SecurityProofs.Quantum.Figure5.ExtractInstrument

/-! A whole legal decapsulation, including its three internal calls, leaves
the challenge cell untouched on a reference trajectory with that cell empty.
The programmed and reference circuits agree there up to the private frame. -/
namespace Frodo.Security.Figure5ExtractMacro
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates QROM QuantumPuncture
open Figure5ExtractReply (Reg Work Perm Ket mode record block gAddr first second third last)
open Figure5ExtractQuery (Database)
open Figure5ExtractAvoid (Supported Vacant allowed)
open QuantumChallengeCell (frame)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 650000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Figure5ExtractReply.fAddr Figure5ExtractReply.goG Figure5ExtractReply.goF
  Figure5ExtractReply.exchange Figure5ExtractReply.enable Figure5ExtractReply.steer
  Figure5ExtractReply.selfPerm Figure5ExtractReply.visible from SecurityProofs.Quantum.Figure5.ExtractReply
open private QuantumExtractDecaps.first_mem from SecurityProofs.Quantum.ExtractDecaps

def initial (pk : Pub p) (i : Reg p Z) : Prop := i.1=.inl pk ∧ i.2.2.1.2.2.1=none
private def home (pk : Pub p) (a : Derive p) (i : Reg p Z) : Prop := i.1=.inl pk ∧ i.2.2.1.2.2.1≠some a
private def atG (pk : Pub p) (a : Derive p) (i : Reg p Z) : Prop :=
  i.1=gAddr pk i.2.2.1.2.2.1 ∧ i.2.2.1.2.2.1≠some a
private def atF (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (a : Derive p) (ch : Cipher p)
    (target : Z → Cipher p) (i : Reg p Z) : Prop :=
  i.1=Figure5ExtractReply.fAddr pr pk d fb ch (target i.2.2.1.1) i.2.2.1.2.2.1 i.2.2.1.2.2.2 i.2.2.2 ∧ i.2.2.1.2.2.1≠some a

private theorem sel_off (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch ct : Cipher p)
    (a : Derive p) (db : Database p) (empty : db a=none) : selected pr pk d ch ct db ≠ some a := by
  unfold selected; split
  · simp
  · intro eq
    have h := QuantumExtractDecaps.first_mem _ a eq
    erw [Finset.mem_filter] at h
    simp [QuantumExtract.inFiber,empty] at h

private theorem record_home (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p)
    (a : Derive p) (target : Z → Cipher p) (v : Ket p Z) (ready : Supported (initial pk) v)
    (vac : Vacant a v) : Supported (home pk a) (extractGate pr pk d ch (record target) v) := by
  rintro ⟨u,r,⟨z,en,t,k⟩,b⟩ no db
  rw [Figure5ExtractReply.record_at]
  by_cases occ : db a=none
  · apply ready
    rintro ⟨hu,ht⟩
    apply no
    refine ⟨hu,?_⟩
    let sel := selected pr pk d ch (target z) db
    have eq : Equiv.swap none sel t = none := ht
    have rev : t=sel := by simpa using congrArg (Equiv.swap none sel) eq
    exact rev ▸ sel_off pr pk d ch (target z) a db occ
  · exact vac _ _ occ

private def vis (P : Perm p Z) : Unitary (Figure5ExtractQuery.Basis p (Work p Z × Bool)) :=
  byDatabase fun _ => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ P

private theorem visible_supported (P : Perm p Z) (A B : Reg p Z → Prop) (v : Ket p Z)
    (maps : ∀ i,A i → B (P i)) (h : Supported A v) : Supported B (vis P v) := by
  intro i no db
  exact h (P.symm i) (fun hi => no ((P.apply_symm_apply i) ▸ maps (P.symm i) hi)) db

private theorem gf (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (a : Derive p) (ch : Cipher p)
    (target : Z → Cipher p) (i : Reg p Z) (h : atG pk a i) :
    atF pr pk d fb a ch target (second pr pk d fb ch target i) := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  rcases h with ⟨hu,ht⟩
  change u=gAddr pk t at hu
  subst u
  simp only [atF,second,Figure5ExtractReply.goG,Figure5ExtractReply.goF,Figure5ExtractReply.steer,
    Figure5ExtractReply.selfPerm,Figure5ExtractReply.exchange,Equiv.trans_apply,Equiv.coe_fn_mk,
    Equiv.swap_apply_right,Equiv.swap_apply_left,true_and]; exact ht

private theorem fg (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (a : Derive p) (ch : Cipher p)
    (target : Z → Cipher p) (i : Reg p Z) (h : atF pr pk d fb a ch target i) :
    atG pk a (third pr pk d fb ch target i) := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  rcases h with ⟨hu,ht⟩
  change u=Figure5ExtractReply.fAddr pr pk d fb ch (target z) t k b at hu
  subst u
  simp only [atG,third,Figure5ExtractReply.goG,Figure5ExtractReply.goF,Figure5ExtractReply.steer,
    Figure5ExtractReply.selfPerm,Figure5ExtractReply.exchange,Equiv.trans_apply,Equiv.coe_fn_mk,
    Equiv.swap_apply_right,Equiv.swap_apply_left,true_and]; exact ht

private theorem g_ok (pk : Pub p) (a : Derive p) (j : Final p) (i : Reg p Z) (h : atG pk a i) : allowed a j i := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  rcases h with ⟨hu,ht⟩
  change u=gAddr pk t at hu; subst u
  cases t with
  | none => exact ⟨by simp [gAddr],by simp [gAddr]⟩
  | some x => exact ⟨fun e => ht (by simpa only [gAddr,Sum.inr.injEq,Sum.inl.injEq,Option.some.injEq] using e),
      by simp [gAddr]⟩

private theorem f_ok (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (a : Derive p) (ch : Cipher p)
    (target : Z → Cipher p) (key : Field p) (i : Reg p Z) (h : atF pr pk d fb a ch target i) :
    allowed a (ch.1,ch.2,key) i := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  obtain ⟨hu,_⟩ := h
  change u=Figure5ExtractReply.fAddr pr pk d fb ch (target z) t k b at hu
  subst u
  unfold Figure5ExtractReply.fAddr; split
  · exact ⟨by simp,by simp⟩
  next ne =>
    refine ⟨by simp,?_⟩
    intro eq
    have same : ((target z).1,(target z).2,_) = (ch.1,ch.2,key) := Sum.inr.inj (Sum.inr.inj eq)
    exact ne (congrArg (fun j : Final p => (j.1,j.2.1)) same)

private theorem f_stable (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (a : Derive p) (ch : Cipher p)
    (target : Z → Cipher p) (g : G₁ p) (f : F p) (i : Reg p Z) (db : Database p) :
    atF pr pk d fb a ch target ((Figure5ExtractReply.ask g f db).symm i) → atF pr pk d fb a ch target i := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  rcases u with pk' | (x|j)
  · cases b <;> exact id
  · intro h
    have impossible := h.1
    change Sum.inr (Sum.inl x) = Figure5ExtractReply.fAddr _ _ _ _ _ _ _ _ _ at impossible
    unfold Figure5ExtractReply.fAddr at impossible; split at impossible <;> simp at impossible
  · cases b <;> exact id

private theorem h_to_g (pk : Pub p) (a : Derive p) (i : Reg p Z) (h : home pk a i) :
    atG pk a (first pk i) := by
  rcases i with ⟨u,r,⟨z,e,t,k⟩,b⟩
  obtain ⟨hu,ht⟩ := h
  change u=Sum.inl pk at hu; subst u
  exact ⟨Equiv.swap_apply_left ..,ht⟩

theorem untouched (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (m : Field p) (s : Salt p)
    (y : Pair p) (fb z : Field p) (target : Z → Cipher p) (v : Ket p Z)
    (vac : Vacant (g pk,m,s) v) (ready : Supported (initial pk) v) :
    let a : Derive p := (g pk,m,s)
    let c := (pke p pr).encrypt pk m y.1
    let ch := (c,s)
    let ft := Function.update f (c,s,y.2) z
    Vacant a (block pr pk g f fb ch target v) ∧
      block pr pk g ft fb ch target (frame a y v) = frame a y (block pr pk g f fb ch target v) := by
  intro a c ch ft
  let E := fun v : Ket p Z => extractGate pr pk (g pk) ch (record target) v
  let U := first (Z:=Z) pk
  let V := second pr pk (g pk) fb ch target
  let T := third pr pk (g pk) fb ch target
  let L := last pk (g pk) ch target
  let Q := fun f : F p => Figure5ExtractFlag.query (W:=Work p Z) mode g f
  let q₁ := vis U (E v)
  let r₁ := Q f q₁
  let q₂ := vis V r₁
  let r₂ := Q f q₂
  let q₃ := vis T r₂
  let r₃ := Q f q₃
  have vc (P : Perm p Z) (w : Ket p Z) (vh : Vacant a w) : Vacant a (vis P w) :=
    fun i db ne => vh (P.symm i) db ne
  have vf (P : Perm p Z) (w : Ket p Z) : vis P (frame a y w)=frame a y (vis P w) := by ext ⟨i,db⟩; rfl
  have ev : Vacant a (E v) := by
    rintro ⟨u,r,⟨zz,e,t,k⟩,b⟩ db h; exact vac _ db h
  have eFrame : E (frame a y v) = frame a y (E v) := gate_frame pr pk a y (.extract (record target)) v
  have s₁ : Supported (atG pk a) q₁ := visible_supported U _ _ _ (h_to_g pk a)
    (record_home pr pk (g pk) ch a target v ready vac)
  have s₁' : Supported (atG pk a) r₁ := Figure5ExtractAvoid.query_support _ g f _ (fun _ _ h => h) s₁
  have s₂ : Supported (atF pr pk (g pk) fb a ch target) q₂ := visible_supported V _ _ _ (gf pr pk (g pk) fb a ch target) s₁'
  have s₂' : Supported (atF pr pk (g pk) fb a ch target) r₂ := Figure5ExtractAvoid.query_support _ g f _
    (f_stable pr pk (g pk) fb a ch target g f) s₂
  have s₃ : Supported (atG pk a) q₃ := visible_supported T _ _ _ (fg pr pk (g pk) fb a ch target) s₂'
  let P := allowed (W:=Work p Z × Bool) a (c,s,y.2)
  have strengthen {A B : Reg p Z → Prop} {w : Ket p Z} (h : Supported A w) (i : ∀ j,A j → B j) : Supported B w :=
    fun k no => h k (fun yes => no (i k yes))
  have h₁ : Supported P q₁ := strengthen s₁ (g_ok pk a _)
  have h₂ : Supported P q₂ := strengthen s₂ (f_ok pr pk (g pk) fb a ch target y.2)
  have h₃ : Supported P q₃ := strengthen s₃ (g_ok pk a _)
  have safe (w : Ket p Z) (h : Supported P w) (vh : Vacant a w) : Vacant a (Q f w) :=
    Figure5ExtractAvoid.query_vac a g f w vh (strengthen h (fun _ u => u.1))
  have eq (w : Ket p Z) (h : Supported P w) : Q ft (frame a y w)=frame a y (Q f w) :=
    Figure5ExtractAvoid.query_frame a (c,s,y.2) y g f z w h
  refine ⟨vc L r₃ (safe q₃ h₃ (vc T r₂ (safe q₂ h₂ (vc V r₁ (safe q₁ h₁ (vc U _ ev)))))),?_⟩
  change vis L (Q ft (vis T (Q ft (vis V (Q ft (vis U (E (frame a y v)))))))) = _
  rw [eFrame,vf,eq q₁ h₁,vf,eq q₂ h₂,vf,eq q₃ h₃,vf]
  rfl

end
end Frodo.Security.Figure5ExtractMacro
