import SecurityProofs.Quantum.GHS5.Game

/-! The public reduction B of GHS Theorem 5. The strategy has the CPA
challenge interface, the two random oracles and extraction. It uses a
classical H read only on an extraction hit. Legality covers every branch,
including results of measurements and all possible challenge responses. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 100000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

inductive CPA (u c : ℕ) (PK M R C S K Z : Type) [Fintype Z] where
  | done (E : Finset Z)
  | gate (U : Unitary Z) (t : CPA u c PK M R C S K Z)
  | readG (P : Port (PK × M × S) R Z) (t : CPA u c PK M R C S K Z)
  | readH (P : Port (PK × M × C × S) K Z) (t : CPA u c PK M R C S K Z)
  | observe (l : Z → Z) (t : Z → CPA u c PK M R C S K Z)
  | challenge (j : Slot u c) (t : C × S × K → CPA u c PK M R C S K Z)
  | extract (i : Fin u) (ct : C) (s : S) (t : Option (PK × M × S) → CPA u c PK M R C S K Z)
  | readKey (x : PK × M × C × S) (t : K → CPA u c PK M R C S K Z)

namespace CPA

/-- Honest challenge reads occur inside the challenger. Public G and H
calls and extraction calls have separate worst-case budgets. -/
def Bounded (pk : Fin u → PK) :
    CPA u c PK M R C S K Z → History u C S → Finset (Slot u c) → ℕ → ℕ → ℕ → Prop
  | .done _, _, _, _, _, _ => True
  | .gate _ t, l, slots, g, h, d => Bounded pk t l slots g h d
  | .readG _ t, l, slots, g, h, d => 0 < g ∧ Bounded pk t l slots (g-1) h d
  | .readH _ t, l, slots, g, h, d => 0 < h ∧ Bounded pk t l slots g (h-1) d
  | .observe _ t, l, slots, g, h, d => ∀ o, Bounded pk (t o) l slots g h d
  | .challenge j t, l, slots, g, h, d => j ∈ slots ∧ ∀ o,
      Bounded pk (t o) ((j.1,o.1,o.2.1)::l) (slots.erase j) g h d
  | .extract i ct s t, l, slots, g, h, d =>
      ¬Plan.forbidden true pk l i ct s ∧ 0 < d ∧ ∀ o, Bounded pk (t o) l slots g h (d-1)
  | .readKey _ t, l, slots, g, h, d => 0 < h ∧ ∀ k, Bounded pk (t k) l slots g (h-1) d

private def terminal {X : Type} [LinearOrder X] [Fintype X] (E : Finset Z) (v : Ket X R Z) : ℝ :=
  QROM.acceptMass (E ×ˢ Finset.univ) v

/-- The hidden bit and random tapes are supplied to the game only.
Extraction measures the compressed database with the public fibers of Eq. (7). -/
def run (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) :
    CPA u c PK M R C S K Z → Ket (PK × M × S) R Z → ℝ
  | .done E, v => terminal E v
  | .gate U t, v => run enc pk z salt w b t (compute U v)
  | .readG p t, v => run enc pk z salt w b t (Sequence.query p v)
  | .readH p t, v => run enc pk z salt w b t (compute (fixedQuery p w.1) v)
  | .observe p t, v => ∑ o, run enc pk z salt w b (t o) (Measured.visible p v o)
  | .challenge j t, v =>
    let p := pk j.1
    let m := w.2.1 j
    let s := salt j
    ∑ r, let ct := enc p m r
         let k := if b then w.1 (p,m,ct,s) else w.2.2 j
         run enc pk z salt w b (t (ct,s,k)) (cut (p,m,s) (fun o => o.getD z) v r)
  | .extract i ct s t, v =>
    ∑ a, run enc pk z salt w b (t a) (extPart (fibers enc (pk i) ct s) v a)
  | .readKey x t, v => run enc pk z salt w b (t (w.1 x)) v

structure Adversary (u c : ℕ) (PK M R C S K Z : Type) [Fintype Z] where
  initial : (Fin u → PK) → State Z
  unit : ∀ pk, ‖initial pk‖ = 1
  plan : (Fin u → PK) → CPA u c PK M R C S K Z

def Adversary.Bounded (A : Adversary u c PK M R C S K Z) (g h d : ℕ) : Prop :=
  ∀ pk, CPA.Bounded pk (A.plan pk) [] Finset.univ g h d

end CPA

namespace Plan

/-- Fig. 15, Decaps′. Issued ciphertexts are blocked for any user with
the same public key. The continuation observes a key or rejection only. -/
def toCPA (A : Plan u c PK M R C S K Z) (pk : Fin u → PK) (l : History u C S) :
    CPA u c PK M R C S K Z :=
  match A with
  | .done E => .done E
  | .gate U t => .gate U (toCPA t pk l)
  | .readG p t => .readG p (toCPA t pk l)
  | .readH p t => .readH p (toCPA t pk l)
  | .observe p t => .observe p fun o => toCPA (t o) pk l
  | .challenge j t => .challenge j fun o => toCPA (t o) pk ((j.1,o.1,o.2.1)::l)
  | .decap i ct s t =>
    if forbidden true pk l i ct s then .done ∅ else
      .extract i ct s fun
        | none => toCPA (t none) pk l
        | some a => .readKey (pk i,a.2.1,ct,s) fun k => toCPA (t (some k)) pk l

private theorem bounds (pk : Fin u → PK) (A : Plan u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d H : ℕ)
    (cap : A.Bounded slots g h d) (room : h + d ≤ H) :
    CPA.Bounded pk (A.toCPA pk l) l slots g H d := by
  induction A generalizing l slots g h d H with
  | done E => trivial
  | gate U t ih => exact ih l slots g h d H cap room
  | readG p t ih => exact ⟨cap.1, ih l slots (g-1) h d H cap.2 room⟩
  | readH p t ih =>
    obtain ⟨pos,next⟩ := cap
    exact ⟨by omega, ih l slots g (h-1) d (H-1) next (by omega)⟩
  | observe p t ih => exact fun o => ih o l slots g h d H (cap o) room
  | challenge j t ih =>
    exact ⟨cap.1, fun o => ih o _ (slots.erase j) g h d H (cap.2 o) room⟩
  | decap i ct s t ih =>
    obtain ⟨pos,next⟩ := cap
    rw [toCPA]
    split
    · trivial
    next allowed =>
      refine ⟨allowed,pos,?_⟩
      intro a
      cases a with
      | none => exact ih none l slots g h (d-1) H (next none) (by omega)
      | some a =>
        exact ⟨by omega, fun k => ih (some k) l slots g h (d-1) (H-1) (next _) (by omega)⟩

theorem toCPA_bounded (pk : Fin u → PK) (A : Plan u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d : ℕ) (cap : A.Bounded slots g h d) :
    CPA.Bounded pk (A.toCPA pk l) l slots g (h+d) d :=
  bounds pk A l slots g h d (h+d) cap le_rfl

theorem toCPA_eq (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (A : Plan u c PK M R C S K Z) (l : History u C S) (v : Ket (PK × M × S) R Z) :
    CPA.run P.enc pk z salt w b (A.toCPA pk l) v =
      Tree.sim (compile P pk sk z salt w b true A l) v := by
  induction A generalizing l v with
  | done E => simp only [toCPA,CPA.run,compile,Tree.sim,CPA.terminal]
  | gate U t ih | readG U t ih | readH U t ih =>
    simp only [toCPA,CPA.run,compile,Tree.sim,ih]
  | observe p t ih =>
    simp only [toCPA,CPA.run,compile,Tree.sim]
    exact Finset.sum_congr rfl fun i _ => ih i l _
  | challenge j t ih =>
    simp only [toCPA,CPA.run,compile,Tree.sim]
    exact Finset.sum_congr rfl fun r _ => ih _ _ _
  | decap i ct s t ih =>
    simp only [toCPA,compile]
    split
    · simp only [CPA.run,Tree.sim,CPA.terminal]
    · simp only [CPA.run,Tree.sim]
      apply Finset.sum_congr rfl
      intro a _
      cases a with
      | none => simp only [outcome,Option.map,request,ih]
      | some a => simp only [CPA.run,outcome,Option.map,request,ih]

end Plan

namespace Adversary

def toCPA (A : Adversary u c PK M R C S K Z) : CPA.Adversary u c PK M R C S K Z where
  initial := A.initial
  unit := A.unit
  plan pk := (A.plan pk).toCPA pk []

theorem toCPA_bounded (A : Adversary u c PK M R C S K Z) (g h d : ℕ)
    (cap : A.Bounded g h d) : A.toCPA.Bounded g (h+d) d :=
  fun pk => Plan.toCPA_bounded pk (A.plan pk) [] Finset.univ g h d (cap pk)

theorem toCPA_eq (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (A : Adversary u c PK M R C S K Z) :
    CPA.run P.enc pk z salt w b (A.toCPA.plan pk) (uniformTable (A.toCPA.initial pk)) =
      Tree.sim (Plan.compile P pk sk z salt w b true (A.plan pk) []) (uniformTable (A.initial pk)) :=
  Plan.toCPA_eq P pk sk z salt w b _ _ _

end Adversary
end
end Frodo.Security.GHS5
