import SecurityProofs.Quantum.SlotHybrid
import SecurityProofs.Quantum.Figure5.MeasuredSecurity

/-! A shared-oracle Figure 4 experiment with a quantum adversary register.
All quantum operations and projective observations act on the same state
across receiver and challenge boundaries. Honest operations use classical
reads of the very functions queried in superposition. -/
namespace Frodo.Security.QuantumMultiSource
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA
open QuantumPuncture QuantumDecapInstrument Sequence Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false

inductive Op where | rd1 | rd2 | rdF | gate | g1 | g2 | finalHash | observe
deriving DecidableEq

def spec (p : Profile) (Z : Type) [Fintype Z] : OracleSpec Op
  | .rd1 => (Pub p,Field p)
  | .rd2 => (Derive p,Pair p)
  | .rdF => (Final p,Field p)
  | .gate => (Unitary Z,Unit)
  | .g1 => (Port (Pub p) (Field p) Z,Unit)
  | .g2 => (Port (Derive p) (Pair p) Z,Unit)
  | .finalHash => (Port (Final p) (Field p) Z,Unit)
  | .observe => (Z→Z,Z)

variable {p : Profile} {Z : Type} [Fintype Z]
abbrev Source (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) :=
  Figure5UserHybrid.Source u (spec p Z) (Cipher p) (Field p)
abbrev Controller (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) :=
  Figure5UserHybrid.Attack u (spec p Z) (Pub p) (Cipher p) (Field p)
abbrev LocalKey (p : Profile) := Figure5ChallengeFirstNoF.Keypair p

def read (i : Op) (x : (spec p Z).domain i) : PublicComp (spec p Z) ((spec p Z).range i) :=
  Figure5UserHybrid.ask (O:=PublicOracles (spec p Z)) (.inr i) x

def encapsAt (pr : Ietf.Primitives) (pk : Pub p) (m : Field p) (s : Salt p) :
    PublicComp (spec p Z) (Cipher p × Field p) := do
  let d ← read (Z:=Z) .rd1 pk
  let v ← read (Z:=Z) .rd2 (d,m,s)
  let c := (pke p pr).encrypt pk m v.1
  let z ← read (Z:=Z) .rdF (c,s,v.2)
  return ((c,s),z)

def decapsAt (pr : Ietf.Primitives) (ks : LocalKey p) (ct : Cipher p) :
    PublicComp (spec p Z) (Field p) := do
  let d ← read (Z:=Z) .rd1 ks.1
  let m := (pke p pr).decrypt ks.2.1 ct.1
  let v ← read (Z:=Z) .rd2 (d,m,ct.2)
  let yes ← read (Z:=Z) .rdF (ct.1,ct.2,v.2)
  let no ← read (Z:=Z) .rdF (ct.1,ct.2,ks.2.2)
  return if ct.1=(pke p pr).encrypt ks.1 m v.1 then yes else no

def scheme (pr : Ietf.Primitives) : KEM (spec p Z) (Pub p) (LocalKey p) (Cipher p) (Field p) where
  keygen := do
    let (pk,sk) ← liftM (pke p pr).keygen
    let k ← liftM (Games.uniform (Field p))
    return (pk,pk,sk,k)
  encaps pk := do
    let m ← liftM (Games.uniform (Field p))
    let s ← liftM (Games.uniform (Salt p))
    encapsAt pr pk m s
  decaps := decapsAt pr

def step (g : G₁ p) (h : G₂ p) (f : F p) (i : Op) :
    (spec p Z).domain i → ((spec p Z).range i → State Z → ℝ) → State Z → ℝ :=
  match i with
  | .rd1 => fun a k v => k (g a) v
  | .rd2 => fun a k v => k (h a) v
  | .rdF => fun a k v => k (f a) v
  | .gate => fun (U : Unitary Z) k v => k () (U v)
  | .g1 => fun P k v => k () (fixedQuery P g v)
  | .g2 => fun P k v => k () (fixedQuery P h v)
  | .finalHash => fun P k v => k () (fixedQuery P f v)
  | .observe => fun L k v => ∑ o : Z, k o (MeasNoRecord.project L v o)

def run {X : Type} (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (spec p Z) X)
    (endScore : X → State Z → ℝ) : State Z → ℝ :=
  P.construct' (C:=fun _ => State Z → ℝ) endScore (fun i => match i with
    | .inl k => fun _ _ next v => (∑ j : Fin (k+1), next j v)/(k+1)
    | .inr i => fun x _ next => step g h f i x next) (fun _ => 0)

@[simp] theorem run_pure {X : Type} (g : G₁ p) (h : G₂ p) (f : F p) (x : X) (E : X → State Z → ℝ) :
    run g h f (pure x) E = E x := rfl

theorem run_bind {X Y : Type} (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (spec p Z) X)
    (B : X → PublicComp (spec p Z) Y) (E : Y → State Z → ℝ) :
    run g h f (P >>= B) E = run g h f P (fun x => run g h f (B x) E) := by
  induction P using OracleComp.inductionOn with
  | pure _ | failure => rfl
  | query_bind i x k ih =>
    rw [bind_assoc]
    rcases i with n | i
    · funext v
      change (∑ j : Fin (n+1), run g h f (k j >>= B) E v)/_ = _
      simp_rw [ih];rfl
    · change step g h f i x (fun j => run g h f (k j >>= B) E) = _
      simp_rw [ih];rfl

theorem encaps_semantics (pr : Ietf.Primitives) (u : Figure5MeasuredCCA.Setup p) (h : G₂ p)
    (E : Cipher p × Field p → State Z → ℝ) :
    run u.g h u.f (encapsAt pr u.pk u.message u.salt) E =
      E (publication pr u true (h (targetAddress u))) := by
  rfl

theorem decaps_semantics (pr : Ietf.Primitives) (ks : LocalKey p) (g : G₁ p) (h : G₂ p) (f : F p)
    (ct : Cipher p) (E : Field p → State Z → ℝ) :
    run g h f (decapsAt pr ks ct) E = E (Figure5ChallengeFirstNoF.dec pr ks g h f ct) := by
  rfl

abbrev KeyCoins (p : Profile) := Seed p × Ietf.Bytes 16 × Field p

def key (pr : Ietf.Primitives) (c : KeyCoins p) : Pub p × LocalKey p :=
  let o := AlgebraicIetf.ops p pr
  let v := Algebraic.pkeKeygen o (o.matrixSeed c.2.1) c.1
  (v.1,v.1,v.2,c.2.2)

abbrev World (p : Profile) (u : ℕ) := (Fin u → KeyCoins p) × Table p × Raw p

def keys (base : Ietf.Primitives) (w : World p u) := fun j => key (primitives p base w.2.1) (w.1 j)

def initialScore (b : Bool) (v : State Z) : ℝ := if b then ‖v‖^2 else 0

def score (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z)
    (program : World p u → PublicComp (spec p Z) Bool) : ℝ :=
  mean (flat (Fin u → KeyCoins p)) fun coins => mean (tableLaw p) fun T => mean (flat (Raw p)) fun raw =>
    let w : World p u := (coins,T,raw)
    let t := restrictions p raw
    run t.1 t.2.1 t.2.2 (program w) initialScore (ψ fun i => (keys base w i).1)

def multiGame (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u)
    (cap : ℕ) (randomKey : Bool) :=
  score base ψ fun w => QuantumSlotHybrid.multi (scheme (primitives p base w.2.1)) (keys base w) A cap (fun _ => randomKey)

def singleSlot (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u)
    (j : Fin u) (s : Fin cap) (randomKey : Bool) :=
  score base ψ fun w => QuantumSlotHybrid.one (scheme (primitives p base w.2.1)) (keys base w) A j s randomKey

theorem multi_to_slots (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u) (cap : ℕ) :
    |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤ ∑ j : Fin u, ∑ s : Fin cap,
      |singleSlot base ψ A j s false-singleSlot base ψ A j s true| :=
  QuantumSlotHybrid.sum_slots _ _ _ cap (score base ψ)

end
end Frodo.Security.QuantumMultiSource
