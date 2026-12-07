import CRef_to_Lean.Concrete

/-! Observable specification for connecting an operational C semantics to the
public reference APIs. Each relation lists *all* possible outcomes of a run
from valid, correctly sized buffers with an explicit random-byte provider.
Memory layout, permitted aliasing, target ABI and library contracts must be
discharged by the future interpretation of the relation. -/
namespace Frodo.KEM.Refinement

inductive Outcome (α : Type) where
  | returned (status : Int) (outputs : α)
  | undefinedBehavior
  | diverged

abbrev Behaviors (α : Type) := Outcome α → Prop
abbrev KeyPair (p : Profile) := Bytes p.pkBytes × Bytes p.skBytes
abbrev EncResult (p : Profile) := Bytes p.ctBytes × Bytes p.secBytes
abbrev Combined (p : Profile) := EncResult p × KeyPair p

/-- All executions must be defined, terminate, return zero and produce exactly
the specified bytes. The iff also requires that a successful execution exists. -/
def implements {α : Type} (c : Behaviors α) (output : α) : Prop :=
  ∀ o, c o ↔ o = .returned 0 output

/-- The entropy provider stops with a failure. Output contents are unspecified.
At least one behavior must exist, and every behavior must return status one. -/
def reportsEntropyFailure {α : Type} (c : Behaviors α) : Prop :=
  (∃ o, c o) ∧ ∀ o, c o → ∃ outputs, o = .returned 1 outputs

inductive Draw (α : Type) where
  | available (coins : α)
  | failed

/-- Positions are (public key, secret key) and (ciphertext, shared secret)
in this mathematical interface, regardless of C output-argument order. -/
structure StandardAPI (p : Profile) where
  keypair : Draw (KeyCoins p) → Behaviors (KeyPair p)
  enc : Bytes p.pkBytes → Draw (EncCoins p) → Behaviors (EncResult p)
  dec : Bytes p.skBytes → Bytes p.ctBytes → Behaviors (Bytes p.secBytes)

/-- The pinned ephemeral C library exports a combined keypair-and-encapsulate call. -/
structure EphemeralAPI (p : Profile) where
  keypairEnc : Draw (KeyCoins p) → Draw (EncCoins p) → Behaviors (Combined p)
  dec : Bytes p.skBytes → Bytes p.ctBytes → Behaviors (Bytes p.secBytes)

def standardTarget (level : Level) (g : Generator)
    (c : StandardAPI ⟨level, .standard, g⟩) : Prop :=
  let p : Profile := ⟨level, .standard, g⟩
  (∀ k, implements (c.keypair (.available k)) (keygenBytes p fipsPrimitives k)) ∧
  (∀ pk e, implements (c.enc pk (.available e)) (encapsBytes p fipsPrimitives pk e)) ∧
  (∀ sk ct, implements (c.dec sk ct) (decapsBytes p fipsPrimitives sk ct)) ∧
  reportsEntropyFailure (c.keypair .failed) ∧
  (∀ pk, reportsEntropyFailure (c.enc pk .failed))

def ephemeralTarget (level : Level) (g : Generator)
    (c : EphemeralAPI ⟨level, .ephemeral, g⟩) : Prop :=
  let p : Profile := ⟨level, .ephemeral, g⟩
  (∀ k e, let keys := keygenBytes p fipsPrimitives k
          implements (c.keypairEnc (.available k) (.available e))
            (encapsBytes p fipsPrimitives keys.1 e, keys)) ∧
  (∀ sk ct, implements (c.dec sk ct) (decapsBytes p fipsPrimitives sk ct)) ∧
  (∀ e, reportsEntropyFailure (c.keypairEnc .failed e)) ∧
  (∀ k, reportsEntropyFailure (c.keypairEnc (.available k) .failed))

end Frodo.KEM.Refinement
