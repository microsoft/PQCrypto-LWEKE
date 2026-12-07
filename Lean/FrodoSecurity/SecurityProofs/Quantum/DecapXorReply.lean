import SecurityProofs.Quantum.DecapPublicSchedule
import SecurityProofs.Quantum.Figure5.QuantumCPA

/-! On an ordinary total G₂ table, realize the real or simulated reply on
clean ancillary wires using the serialized Figure 5 XOR responses. Read G₂,
query F at the verified or fallback address, then uncompute G₂. This restores
the entire answer scratch even when the address is in superposition. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Frodo.KEM (Profile)
open Figure5QuantumCPA (width pad)
open Figure5DecapExclusion (finish)
open QROM (Word wordXor wordXor_cancel)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {X : Type} [LinearOrder X] [Fintype X]

def g2Word (p : Profile) (y : G2Answer p) : Word (width p) :=
  pad _ (Figure5Wire.field y.1 ++ Figure5Wire.field y.2)
def keyWord (p : Profile) (k : Field p) : Word (width p) := pad _ (Figure5Wire.field k)
private def zeroWord (n : ℕ) : Word n := fun _ => false

private theorem ofFn_pad (n : ℕ) (l : List Bool) (h : l.length=n) : List.ofFn (pad n l) = l := by
  subst n
  convert (List.ofFn_getElem (xs := l)) using 2
  funext i
  simp [pad, i.isLt]

theorem g2Word_inj (p : Profile) : Function.Injective (g2Word p) := by
  intro a b eq
  let bits := fun y : G2Answer p => Figure5Wire.field y.1 ++ Figure5Wire.field y.2
  have len (y) : (bits y).length=width p := by simp [bits,width,Nat.mul_add]
  have h := congrArg (@List.ofFn Bool (width p)) eq
  change List.ofFn (pad _ (bits a)) = List.ofFn (pad _ (bits b)) at h
  rw [ofFn_pad _ _ (len _),ofFn_pad _ _ (len _)] at h
  obtain ⟨ha,hb⟩ := List.append_inj h (by simp)
  exact Prod.ext (Figure5Wire.field_inj _ ha) (Figure5Wire.field_inj _ hb)

private def decodeWord (p : Profile) := Function.invFun (g2Word p)
private theorem decode_g2 (y : G2Answer p) : decodeWord p (g2Word p y) = y :=
  Function.leftInverse_invFun (g2Word_inj p) y

private theorem xor_zero_left {n : ℕ} (w : Word n) : wordXor (zeroWord n) w = w := by
  funext i; cases e : w i <;> simp [wordXor,zeroWord,e]

private theorem xor_self {n : ℕ} (w : Word n) : wordXor w w = zeroWord n := by
  funext i; cases e : w i <;> simp [wordXor,zeroWord,e]

def selected (sim : Bool) (pr : Ietf.Primitives) (r : Request p X) (t : Option X) : Option X :=
  if sim then t else some (secretAddress pr r)

def finalAddress (pr : Ietf.Primitives) (r : Request p X) (sel : Option X) (y : G2Answer p) : List Bool :=
  match sel with
  | none => finish (wire p) r.ct (.inr r.fallback)
  | some x => if y ∈ targetFiber pr r x then finish (wire p) r.ct (.inl y.2)
      else finish (wire p) r.ct (.inr r.fallback)

abbrev XorWires (p : Profile) := Word (width p) × Word (width p)

private def readG2 (h : X → G2Answer p) (sel : Option X) : Equiv.Perm (XorWires p) :=
  let mask := sel.elim (zeroWord (width p)) (fun x => g2Word p (h x))
  ⟨fun z => (wordXor z.1 mask,z.2),fun z => (wordXor z.1 mask,z.2),
   fun _ => by simp,fun _ => by simp⟩

private def readF (pr : Ietf.Primitives) (r : Request p X) (sel : Option X) : Equiv.Perm (XorWires p) :=
  let mask := fun w => keyWord p (r.hashF (finalAddress pr r sel (decodeWord p w)))
  ⟨fun z => (z.1,wordXor z.2 (mask z.1)),fun z => (z.1,wordXor z.2 (mask z.1)),
   fun _ => by simp,fun _ => by simp⟩

def xorReply (h : X → G2Answer p) (sim : Bool) (pr : Ietf.Primitives) (r : Request p X) (t : Option X) :
    Equiv.Perm (XorWires p) :=
  let sel := selected sim pr r t
  ((readG2 h sel).trans (readF pr r sel)).trans (readG2 h sel)

private theorem hash_at (pr : Ietf.Primitives) (r : Request p X) (x : X) (y : G2Answer p) :
    r.hashF (finalAddress pr r (some x) y) = replyAt pr r x (some y) := by
  by_cases ok : y ∈ targetFiber pr r x <;> simp [finalAddress,replyAt,fallbackKey,ok]

set_option maxHeartbeats 1000000 in
/-- The first register is scratch. The second accepts arbitrary XOR input.
A controlled basis permutation therefore implements the same reply on every
superposition of requests, records, tables and output words. -/
theorem xorReply_clean (h : X → G2Answer p) (sim : Bool) (pr : Ietf.Primitives) (r : Request p X)
    (t : Option X) (w : Word (width p)) :
    xorReply h sim pr r t (zeroWord _,w) =
      (zeroWord _,wordXor w (keyWord p (if sim then simulatedReply pr r t (fun x => some (h x))
        else realReply pr r (fun x => some (h x))))) := by
  have hit (x : X) :
      (((readG2 h (some x)).trans (readF pr r (some x))).trans (readG2 h (some x))) (zeroWord _,w) =
        (zeroWord _,wordXor w (keyWord p (replyAt pr r x (some (h x))))) := by
    change (wordXor (wordXor (zeroWord _) (g2Word p (h x))) (g2Word p (h x)),
      wordXor w (keyWord p (r.hashF (finalAddress pr r (some x)
        (decodeWord p (wordXor (zeroWord _) (g2Word p (h x)))))))) = _
    rw [xor_zero_left, xor_self, decode_g2, hash_at]
  cases sim with
  | false => exact hit (secretAddress pr r)
  | true =>
    cases t with
    | none =>
      change (wordXor (wordXor (zeroWord _) (zeroWord _)) (zeroWord _),
        wordXor w (keyWord p (fallbackKey r))) = _
      simp only [xor_zero_left, if_true, simulatedReply, Option.elim_none]
    | some x => exact hit x

/-- Lift the basis calculation to an arbitrary superposition of requests,
records, ordinary functions, and possibly nonzero response-register values. -/
theorem xorReply_coherent {Z : Type} [Fintype Z] (h : Z → X → G2Answer p) (sim : Bool)
    (pr : Ietf.Primitives) (r : Z → Request p X) (t : Z → Option X) (v : State (Z × Word (width p))) :
    let key := fun z => keyWord p (if sim then simulatedReply pr (r z) (t z) (fun x => some (h z x))
      else realReply pr (r z) (fun x => some (h z x)))
    let U := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ
      (Equiv.prodCongrRight fun z => xorReply (h z) sim pr (r z) (t z))
    let init : State (Z × XorWires p) := (WithLp.equiv 2 _).symm
      fun ⟨z,s,k⟩ => if s=zeroWord _ then v (z,k) else 0
    U init = (WithLp.equiv 2 _).symm
      (fun ⟨z,s,k⟩ => if s=zeroWord _ then v (z,wordXor k (key z)) else 0) := by
  intro key U init
  ext ⟨z,s,k⟩
  let P := xorReply (h z) sim pr (r z) (t z)
  have action (w) : P (zeroWord _,w) = (zeroWord _,wordXor w (key z)) := xorReply_clean .. 
  change (if (P.symm (s,k)).1=zeroWord _ then v (z,(P.symm (s,k)).2) else 0) =
    (if s=zeroWord _ then v (z,wordXor k (key z)) else 0)
  by_cases hs : s=zeroWord _
  · subst s
    have inv : P.symm (zeroWord _, k) = (zeroWord _,wordXor k (key z)) := by
      apply P.symm_apply_eq.mpr
      rw [action,wordXor_cancel]
    rw [inv]
  · have nonzero : (P.symm (s,k)).1 ≠ zeroWord _ := by
      intro zero
      have eq : P.symm (s,k) = (zeroWord _,(P.symm (s,k)).2) := Prod.ext zero rfl
      have out := P.symm_apply_eq.mp eq
      exact hs (congrArg Prod.fst (out.trans (action _)))
    simp [nonzero,hs]

/-- Worst-case sequence of ordinary XOR layers for public calls and the
reply calculation. The separate extraction operation is already recorded. -/
def xorCalls (ordinary : List Channel) := ordinary.flatMap fun c =>
  if c = .decap then [.g2,.f,.g2] else [c]

theorem xor_depth (cs : List Channel) :
    (xorCalls cs).length = cs.count .g1 + cs.count .g2 + cs.count .f + 3*cs.count .decap := by
  induction cs with
  | nil => simp [xorCalls]
  | cons c cs ih =>
    change ((if c = .decap then [.g2,.f,.g2] else [c]) ++ xorCalls cs).length = _
    cases c <;> simp [List.count_cons,ih] <;> omega

theorem amended_xor_depth (b : QROM.Budget) (s : Schedule p X I J)
    (hg : (calls s).count .g1 + (calls s).count .g2 ≤ b.q) (hf : (calls s).count .f ≤ b.qF)
    (hd : (calls s).count .decap ≤ b.qD) :
    (xorCalls (calls s)).length ≤ b.totalQueries + 3*b.qD := by
  rw [xor_depth]
  unfold QROM.Budget.totalQueries
  omega

end
end Frodo.Security.QuantumDecapInstrument.Sequence
