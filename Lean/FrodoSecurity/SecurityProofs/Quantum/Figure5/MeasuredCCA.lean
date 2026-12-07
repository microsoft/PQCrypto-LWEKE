import SecurityProofs.Quantum.ClassicalDecapTree
import SecurityProofs.Quantum.Figure5.ChallengeFirstNoF
import SecurityProofs.Quantum.ChallengeCell

/-! A single-user Figure 5 interaction. Public oracle calls are coherent,
decapsulation requests and replies are classical, and a single challenge
may be requested after any measured history. The caller's workspace survives
delivery of the challenge. A private answer register is used to read the
honest G₂ value from the very same table as every public and secret read. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5500
set_option maxHeartbeats 800000
set_option linter.unusedSectionVars false

abbrev Cipher (p : Profile) := Body p × Salt p
abbrev Work (p : Profile) (Z : Type) := Option (Pair p) × Z

/-- The index records whether the challenge call is still available. -/
inductive Program (p : Profile) (Z : Type) [Fintype Z] : Bool → Type where
  | done {b} (accept : Finset Z) : Program p Z b
  | gate {b} (U : Unitary Z) (tail : Program p Z b) : Program p Z b
  | g1 {b} (port : Port (Pub p) (Field p) Z) (tail : Program p Z b) : Program p Z b
  | g2 {b} (port : Port (Derive p) (Pair p) Z) (tail : Program p Z b) : Program p Z b
  | finalHash {b} (port : Port (Final p) (Field p) Z) (tail : Program p Z b) : Program p Z b
  | observe {b} (label : Z → Z) (tail : Z → Program p Z b) : Program p Z b
  | decap {b} (ct : Cipher p) (tail : Option (Field p) → Program p Z b) : Program p Z b
  | challenge (tail : Cipher p → Field p → Program p Z false) : Program p Z true

variable {p : Profile} {Z : Type} [Fintype Z]
abbrev Secret (p : Profile) := Algebraic.Mat p.d p.n 8

structure Setup (p : Profile) where
  pk : Pub p
  sk : Secret p
  fallback : Field p
  g : G₁ p
  f : F p
  message : Field p
  salt : Salt p
  dummy : Field p

def rawFinal (p : Profile) (f : F p) : List Bool → Field p :=
  Function.extend (fun x : Final p => serialized p (.inr (.inr x))) f (fun _ => Vector.replicate p.secBytes 0)

theorem raw_at (f : F p) (x : Final p) : rawFinal p f (serialized p (.inr (.inr x))) = f x :=
  Function.Injective.extend_apply (fun _ _ e => Sum.inr.inj (Sum.inr.inj (serialized_injective p e))) ..

def request (u : Setup p) (ct : Cipher p) : Request p (Derive p) :=
  wireRequest p u.pk u.sk (u.g u.pk) u.fallback ct (rawFinal p u.f)

def targetAddress (u : Setup p) : Derive p := (u.g u.pk,u.message,u.salt)

def publication (pr : Ietf.Primitives) (u : Setup p) (b : Bool) (v : Pair p) : Cipher p × Field p :=
  let c := (pke p pr).encrypt u.pk u.message v.1
  ((c,u.salt),if b then u.f (c,u.salt,v.2) else u.dummy)

theorem publication_encaps (pr : Ietf.Primitives) (u : Setup p) (h : G₂ p) :
    publication pr u true (h (targetAddress u)) = encaps p pr u.g h u.f u.pk u.message u.salt := rfl

def liftGate (U : Unitary Z) : Unitary (Work p Z) := QuantumChallengeCell.act fun _ => U

def liftPort {D Y : Type} (P : Port D Y Z) : Port D Y (Work p Z) :=
  ⟨fun z => P.address z.2,fun y => (Equiv.refl _).prodCongr (P.write y),fun y z => P.fixed y z.2⟩

def challengePort (x : Derive p) : Port (Derive p) (Pair p) (Work p Z) :=
  ⟨fun _ => x,fun v => (Equiv.swap none (some v)).prodCongr (Equiv.refl _),fun _ _ => rfl⟩

def visibleEvent (E : Finset Z) : Finset (Work p Z × DB (Derive p) (Pair p)) :=
  Finset.univ.filter fun i => i.1.2 ∈ E

/-- The fixed gate inputs, public G₁, public F and implicit rejection all
use the same public setup. A refused request changes no oracle register. -/
def lower (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (witness : Z) :
    {b : Bool} → Program p Z b → Option (Cipher p) → Measured.Tree p (Derive p) (Work p Z)
  | _,.done E,_ => .done (visibleEvent E)
  | _,.gate U t,hist => .gate (liftGate U) (lower pr u real witness t hist)
  | _,.g1 P t,hist => .gate (liftGate (fixedQuery P u.g)) (lower pr u real witness t hist)
  | _,.g2 P t,hist => .read (liftPort P) (lower pr u real witness t hist)
  | _,.finalHash P t,hist => .gate (liftGate (fixedQuery P u.f)) (lower pr u real witness t hist)
  | _,.observe L t,hist =>
    .observe (fun w => (none,L w.2)) (fun o => lower pr u real witness (t o.2) hist)
  | _,.decap ct t,hist =>
    if hist=some ct then lower pr u real witness (t none) hist
    else .decap (request u ct) (fun k => lower pr u real witness (t (some k)) hist)
  | _,.challenge t,_ =>
    .read (challengePort (targetAddress u)) (.observe (fun w => (w.1,witness))
      (fun w => match w.1 with
        | none => .done ∅
        | some v => let e := publication pr u real v
                    lower pr u real witness (t e.1 e.2) (some e.1)))

/-- The honest private row starts blank and the public state can be arbitrary. -/
def fresh (ψ : State Z) : State (Work p Z) :=
  (WithLp.equiv 2 _).symm fun w => if w.1=none then ψ w.2 else 0

theorem fresh_norm (ψ : State Z) : ‖fresh (p:=p) ψ‖=‖ψ‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  rw [Fintype.sum_option]
  simp [fresh]

def fits : {b : Bool} → Program p Z b → ℕ → ℕ → ℕ → Prop
  | _,.done _,_,_,_ => True
  | _,.gate _ t,g,f,d => fits t g f d
  | _,.g1 _ t,g,f,d | _,.g2 _ t,g,f,d => 0<g ∧ fits t (g-1) f d
  | _,.finalHash _ t,g,f,d => 0<f ∧ fits t g (f-1) d
  | _,.observe _ t,g,f,d => ∀ z, fits (t z) g f d
  | _,.decap _ t,g,f,d => 0<d ∧ ∀ k, fits (t k) g f (d-1)
  | _,.challenge t,g,f,d => ∀ ct k, fits (t ct k) g f d

end
end Frodo.Security.Figure5MeasuredCCA
