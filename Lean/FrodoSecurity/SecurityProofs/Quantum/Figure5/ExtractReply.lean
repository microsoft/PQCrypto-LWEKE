import SecurityProofs.Quantum.Figure5.ExtractFlag
import SecurityProofs.Quantum.DecapXorReply

/-! One flagged G₂/read–F/read–G₂/uncompute block of the public extraction
simulator. The request is selected by a visible register. The result is
XORed into an arbitrary output word, and the temporary wires return to
zero. A forbidden challenge request leaves the output word unchanged. -/
namespace Frodo.Security.Figure5ExtractReply
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates QROM QuantumPuncture
open Figure5ExtractQuery (Visible Database)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000
set_option maxRecDepth 5500
variable {p : Profile} {Z : Type} [Fintype Z]
abbrev KeyWord (p : Profile) := Word (width p)
abbrev Work (p : Profile) (Z : Type) := Z × Bool × Option (Derive p) × KeyWord p
abbrev Reg (p : Profile) (Z : Type) := Visible p (Work p Z × Bool)
abbrev Perm (p : Profile) (Z : Type) := Equiv.Perm (Reg p Z)
open QuantumDecapInstrument.Sequence (g2Word keyWord)
open private QuantumDecapInstrument.Sequence.decodeWord QuantumDecapInstrument.Sequence.decode_g2
  QuantumDecapInstrument.Sequence.xor_zero_left QuantumDecapInstrument.Sequence.xor_self
  QuantumDecapInstrument.Sequence.zeroWord from SecurityProofs.Quantum.DecapXorReply

def clear (p : Profile) : KeyWord p := fun _ => false
abbrev mode (w : Work p Z) := w.2.1

private def selfPerm {A : Type} (fn : A → A) (inv : Function.Involutive fn) : Equiv.Perm A := ⟨fn,fn,inv,inv⟩

def record (target : Z → Cipher p) : Figure5ExtractGates.Port p (Work p Z × Bool) :=
  {
    target := fun ⟨_,_,⟨z,_,_,_⟩,_⟩ => target z
    write := fun rec => selfPerm (fun ⟨a,r,⟨z,en,t,k⟩,b⟩ => (a,r,(z,en,Equiv.swap none rec t,k),b))
      (by rintro ⟨a,r,⟨z,en,t,k⟩,b⟩; simp)
    stable := by intros; rfl } 

private def steer (destination : KeyWord p → Work p Z → Bool → Addr p) (pk : Pub p) : Perm p Z :=
  selfPerm (fun ⟨a,r,w,b⟩ => (Equiv.swap (.inl pk) (destination r w b) a,r,w,b))
    (by rintro ⟨a,r,w,b⟩; simp)

private def enable : Perm p Z := selfPerm (fun ⟨a,r,⟨z,e,t,k⟩,b⟩ => (a,r,(z,!e,t,k),b))
    (by rintro ⟨a,r,⟨z,e,t,k⟩,b⟩; simp)
private def exchange : Perm p Z := selfPerm (fun ⟨a,r,⟨z,e,t,k⟩,b⟩ => (a,k,(z,e,t,r),b)) (fun _ => rfl)

def gAddr (pk : Pub p) : Option (Derive p) → Addr p
  | none => .inl pk
  | some x => .inr (.inl x)

private def goG (pk : Pub p) : Perm p Z := steer (fun _ w _ => gAddr pk w.2.2.1) pk

def suffix (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ct : Cipher p)
    (t : Option (Derive p)) (o : Option (Pair p)) : Field p :=
  match t,o with
  | some x,some y => if y ∈ fiber pr pk d ct x then y.2 else fb
  | _,_ => fb

private def fAddr (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p)
    (ct : Cipher p) (t : Option (Derive p)) (r : KeyWord p) (missing : Bool) : Addr p :=
  if ct=ch then .inl pk else
    .inr (.inr (ct.1,ct.2,suffix pr pk d fb ct t (if missing then none else some (QuantumDecapInstrument.Sequence.decodeWord p r))))

private def goF (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (target : Z → Cipher p) : Perm p Z :=
  steer (fun _ w b => fAddr pr pk d fb ch (target w.1) w.2.2.1 w.2.2.2 b) pk

private def cancelDenied (d : Field p) (ch : Cipher p) (target : Z → Cipher p) : Perm p Z :=
  selfPerm (fun ⟨a,r,⟨z,e,t,k⟩,b⟩ => (a,r,(z,e,t,if target z=ch then wordXor k (keyWord p d) else k),b))
    (by rintro ⟨a,r,⟨z,e,t,k⟩,b⟩; by_cases h : target z=ch <;> simp [h])

/-- Ordinary-basis action of the tagged, privately flagged read. -/
def ask (g : G₁ p) (f : F p) (db : Database p) : Perm p Z :=
  selfPerm (fun ⟨a,r,w,b⟩ => (a,wordXor r (Figure5ExtractQuery.answer g f db a),w,
    Bool.xor b (Figure5ExtractFlag.missing mode w db a)))
    (by rintro ⟨a,r,w,b⟩; cases b <;> cases h : Figure5ExtractFlag.missing mode w db a <;> simp [h])

def first (pk : Pub p) : Perm p Z := enable.trans (goG pk)
def second (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (target : Z → Cipher p) : Perm p Z :=
  ((goG pk).trans exchange).trans (goF pr pk d fb ch target)
def third (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (target : Z → Cipher p) : Perm p Z :=
  ((goF pr pk d fb ch target).trans exchange).trans (goG pk)
def last (pk : Pub p) (d : Field p) (ch : Cipher p) (target : Z → Cipher p) : Perm p Z :=
  ((goG pk).trans (cancelDenied d ch target)).trans enable

private def visible (u : Perm p Z) : Op p (Work p Z × Bool) :=
  .visible (LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ u)

def stages (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (target : Z → Cipher p) :
    List (List (Op p (Work p Z × Bool))) :=
  [[.extract (record target),visible (first pk)],[visible (second pr pk d fb ch target)],[visible (third pr pk d fb ch target)]]

def finish (pk : Pub p) (d : Field p) (ch : Cipher p) (target : Z → Cipher p) : List (Op p (Work p Z × Bool)) :=
  [visible (last pk d ch target)]

theorem length (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (target : Z → Cipher p) :
    (stages pr pk d fb ch target).length=3 := rfl

def plainRun (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (db : Database p) : Perm p Z :=
  let Q := ask g f db
  ((((((first pk).trans Q).trans (second pr pk (g pk) fb ch target)).trans Q).trans
    (third pr pk (g pk) fb ch target)).trans Q).trans (last pk (g pk) ch target)

def clean (pk : Pub p) (z : Z) (t : Option (Derive p)) (k : KeyWord p) : Reg p Z :=
  (.inl pk,clear p,(z,false,t,k),false)
def result (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch ct : Cipher p) (f : F p)
    (t : Option (Derive p)) (db : Database p) (k : KeyWord p) :=
  if ct=ch then k else wordXor k (keyWord p (f (ct.1,ct.2,suffix pr pk d fb ct t (t.bind db))))

private theorem stored (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p)
    (ch ct : Cipher p) (db : Database p) (t : Option (Derive p)) (z : Z) (k : KeyWord p) :
    let a := gAddr pk t
    let mask := Figure5ExtractQuery.answer g f db a
    let b := Figure5ExtractFlag.missing mode (z,true,t,k) db a
    fAddr pr pk (g pk) fb ch ct t mask b =
      (if ct=ch then .inl pk else .inr (.inr (ct.1,ct.2,suffix pr pk (g pk) fb ct t (t.bind db)))) := by
  intro a mask b
  cases t with
  | none => simp [fAddr,suffix]
  | some x =>
    cases h : db x with
    | none => simp [fAddr,b,a,mode,gAddr,Figure5ExtractFlag.missing,h]
    | some y =>
      have decoded : QuantumDecapInstrument.Sequence.decodeWord p (pad _ (Figure5Wire.field y.1 ++ Figure5Wire.field y.2)) = y :=
        QuantumDecapInstrument.Sequence.decode_g2 y
      simp [fAddr,b,a,mode,gAddr,Figure5ExtractFlag.missing,h,mask,Figure5ExtractQuery.answer,decoded]

theorem plain_clean (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (db : Database p) (z : Z) (t : Option (Derive p)) (k : KeyWord p) :
    plainRun pr pk g f fb ch target db (clean pk z t k) =
      clean pk z t (result pr pk (g pk) fb ch (target z) f t db k) := by
  let a := gAddr pk t
  let m := Figure5ExtractQuery.answer g f db a
  let b := Figure5ExtractFlag.missing mode (z,true,t,k) db a
  let fa := fAddr pr pk (g pk) fb ch (target z) t m b
  have word : wordXor (clear p) m = m := QuantumDecapInstrument.Sequence.xor_zero_left _
  have wo : wordXor m m = clear p := QuantumDecapInstrument.Sequence.xor_self _
  have same (j : KeyWord p) : Figure5ExtractFlag.missing mode (z,true,t,j) db a = b := by
    rcases a with _ | (_|_) <;> rfl
  have fid (j : KeyWord p) : Figure5ExtractFlag.missing mode (z,true,t,j) db fa = false := by
    dsimp only [fa,fAddr]; split <;> rfl
  have st := stored pr pk g f fb ch (target z) db t z k
  change fa = _ at st
  let out := Figure5ExtractQuery.answer g f db fa
  have step1 : (ask g f db) (first pk (clean pk z t k)) = (a,m,(z,true,t,k),b) := by
    simp only [ask,first,clean,enable,goG,steer,selfPerm,Equiv.trans_apply,Equiv.coe_fn_mk,Equiv.swap_apply_left]
    change (a,wordXor (clear p) m,(z,true,t,k),Bool.xor false b) = _
    rw [word]; cases b <;> rfl
  have step2 : ask g f db (second pr pk (g pk) fb ch target (a,m,(z,true,t,k),b)) =
      (fa,wordXor k out,(z,true,t,m),b) := by
    have route : second pr pk (g pk) fb ch target (a,m,(z,true,t,k),b) = (fa,k,(z,true,t,m),b) := by
      change (Equiv.swap (.inl pk) fa (Equiv.swap (.inl pk) a a),_,_,_) = _
      rw [Equiv.swap_apply_right,Equiv.swap_apply_left]
    rw [route]
    change (fa,wordXor k out,(z,true,t,m),Bool.xor b (Figure5ExtractFlag.missing mode (z,true,t,m) db fa)) = _
    rw [fid]; cases b <;> rfl
  have step3 : ask g f db (third pr pk (g pk) fb ch target (fa,wordXor k out,(z,true,t,m),b)) =
      (a,clear p,(z,true,t,wordXor k out),false) := by
    have route : third pr pk (g pk) fb ch target (fa,wordXor k out,(z,true,t,m),b) = (a,m,(z,true,t,wordXor k out),b) := by
      change (Equiv.swap (.inl pk) a (Equiv.swap (.inl pk) fa fa),_,_,_) = _
      rw [Equiv.swap_apply_right,Equiv.swap_apply_left]
    rw [route]
    change (a,wordXor m m,(z,true,t,wordXor k out),Bool.xor b (Figure5ExtractFlag.missing mode (z,true,t,wordXor k out) db a)) = _
    rw [same,wo]; cases b <;> rfl
  simp only [plainRun,Equiv.trans_apply,step1,step2,step3,last,goG,steer,cancelDenied,enable,selfPerm,Equiv.coe_fn_mk]
  change (Equiv.swap (.inl pk) a a,clear p,(z,false,t,if target z=ch then wordXor (wordXor k out) (keyWord p (g pk)) else wordXor k out),false) = _
  rw [Equiv.swap_apply_right]
  by_cases h : target z=ch <;> simp [result,h,clean,out,st,Figure5ExtractQuery.answer,keyWord]

def typedF (p : Profile) (hashF : List Bool → Field p) : F p :=
  fun ⟨c,s,k⟩ => hashF (Figure5DecapExclusion.finish (wire p) (c,s) (.inl k))

/-- The serialized wire specification includes an explicit missing-cell
case after a record. It selects the same fallback for every partial table. -/
theorem wire_key [LinearOrder (Derive p)] (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (d fb : Field p) (ct : Cipher p) (hashF : List Bool → Field p) (t : Option (Derive p)) (db : Database p) :
    typedF p hashF (ct.1,ct.2,suffix pr pk d fb ct t (t.bind db)) =
      QuantumDecapInstrument.simulatedReply pr (QuantumDecapInstrument.wireRequest p pk sk d fb ct hashF) t db := by
  let r := QuantumDecapInstrument.wireRequest p pk sk d fb ct hashF
  cases t with
  | none => rfl
  | some x =>
    cases h : db x with
    | none => simp [QuantumDecapInstrument.simulatedReply,h,QuantumDecapInstrument.replyAt,suffix]; rfl
    | some y =>
      change _ = QuantumDecapInstrument.replyAt pr r x (db x)
      simp only [Option.bind_some,h,suffix,QuantumDecapInstrument.replyAt]
      rw [show QuantumDecapInstrument.targetFiber pr r x = fiber pr pk d ct x from wire_fiber ..]
      by_cases hit : y ∈ fiber pr pk d ct x <;> simp only [hit,if_true,if_false] <;> rfl

/-- The fresh record contains exactly the address computed by the serialized
decapsulation extractor, including refusal. -/
theorem record_at [LinearOrder (Derive p)] (pr : Ietf.Primitives) (pk : Pub p) (d : Field p)
    (ch : Cipher p) (target : Z → Cipher p) (v : State (Figure5ExtractQuery.Basis p (Work p Z × Bool)))
    (db : Database p) (a : Addr p) (r : KeyWord p) (z : Z) (en : Bool) (t : Option (Derive p)) (k : KeyWord p) (b : Bool) :
    Figure5ExtractGates.extractGate pr pk d ch (record target) v ((a,r,(z,en,t,k),b),db) =
      v ((a,r,(z,en,Equiv.swap none (Figure5ExtractGates.selected pr pk d ch (target z) db) t,k),b),db) := rfl


end
end Frodo.Security.Figure5ExtractReply
