import SecurityProofs.Correctness.CRefINDCCA
import CRef_to_Lean.ReferenceWrapper
import SecurityProofs.Correctness.HonestKEM

/-! Honest exchanges at the scalar reference entry points. All deterministic
hashes use FIPS. The joint law of the successful key and encapsulation tapes
is arbitrary, including correlated inputs. -/
namespace Frodo.Security.CRefHonest
open Frodo Ietf OracleComp
open Frodo.KEM (Profile Level Generator)
open Frodo.KEM.Caller (ByteValuation)
open Frodo.KEM.Caller.Heap
open CRefINDCCA (Harness keypair encaps decaps PK SK CT SS)
open scoped Classical
noncomputable section

def exchange (p : Profile) (h : Harness σ) (k : KeyCoins p) (e : EncCoins p) : Option (SS p × SS p) := do
  let (pk,sk) ← keypair p h k
  let (ct,sender) ← encaps p h pk e
  let receiver ← decaps p h sk ct
  return (receiver,sender)

def trial (p : Profile) (k : KeyCoins p) (e : EncCoins p) : HonestKEM.Trial p.d p.n (AlgebraicIetf.domains p) :=
  ⟨AlgebraicIetf.ops p Ietf.concrete,k.s,k.seedSE,k.z,e.u,e.salt⟩

def agree {p : Profile} : Option (SS p × SS p) → Prop
  | some (receiver,sender) => receiver = sender
  | none => False

theorem exchange_agrees (p : Profile) (h : Harness σ) (k : KeyCoins p) (e : EncCoins p) :
    agree (p:=p) (exchange p h k e) ↔ HonestKEM.agrees (trial p k e) := by
  let kp := Ietf.KeyGen p Ietf.concrete k
  let ec := Ietf.Encapsulate p Ietf.concrete kp.1 e
  have kg := AlgebraicIetf.keygen_refines p Ietf.concrete k
  have en := AlgebraicIetf.encaps_refines p Ietf.concrete kp.1 e
  dsimp only at kg en
  simp only [exchange,CRefINDCCA.keypair_eq,CRefINDCCA.encaps_eq,CRefINDCCA.decaps_eq]
  change Ietf.Decapsulate p Ietf.concrete ec.1 kp.2 = ec.2 ↔ HonestKEM.agrees (trial p k e)
  unfold HonestKEM.agrees trial
  dsimp only
  rw [←kg]
  change _ ↔ Algebraic.decaps _ (AlgebraicIetf.secretOf p (parseSecret p kp.2))
    (Algebraic.encaps _ (AlgebraicIetf.publicOf p (parsePublic p kp.1)) e.u e.salt).1 = _
  rw [←en]
  rw [AlgebraicIetf.decaps_refines]
  rfl

/-- Probability of a failed C key exchange is bounded by PKE decoding
failure under the actual messages, hashes, salt and seeds of the same trial.
The fall-back and possible hash collisions are included. -/
theorem failure_le (p : Profile) (h : Harness σ) (ρ : PMF Ω) (k : Ω → KeyCoins p) (e : Ω → EncCoins p) :
    HonestKEM.eventMass ρ (fun w => ¬ agree (p:=p) (exchange p h (k w) (e w))) ≤
      HonestKEM.eventMass ρ (fun w => HonestKEM.recovered (trial p (k w) (e w)) ≠ (e w).u) := by
  simp_rw [exchange_agrees]
  exact HonestKEM.kem_failure_le ρ (fun w => trial p (k w) (e w))

abbrev ephemeral (l : Level) (g : Generator) : Profile := ⟨l,.ephemeral,g⟩

/-- Output of the public combined ephemeral wrapper. Both stages share
its four mutable objects and pass the helper state to the following stage. -/
def combined (l : Level) (g : Generator) (h : Harness σ) (ve : ByteValuation)
    (initial : KEM.Refinement.Combined (ephemeral l g)) (k : KeyCoins (ephemeral l g)) (e : EncCoins (ephemeral l g)) :=
  referenceWrapperRun l g h.fallback h.initial h.buffers ve initial
    (.available ⟨k.s,k.seedSE,k.z⟩) (.available ⟨e.u,e.salt⟩)

theorem combined_eq (l : Level) (g : Generator) (h : Harness σ) (ve : ByteValuation)
    (initial : KEM.Refinement.Combined (ephemeral l g)) (k : KeyCoins (ephemeral l g)) (e : EncCoins (ephemeral l g)) :
    combined l g h ve initial k e =
      let kp := Ietf.KeyGen (ephemeral l g) Ietf.concrete k
      some (0,Ietf.Encapsulate (ephemeral l g) Ietf.concrete kp.1 e,kp) := by
  unfold combined
  rw [reference_keypair_enc]
  rfl

/-- The status and all four public output buffers have exactly their
standard law for every joint coin distribution, on all six ephemeral APIs. -/
theorem combined_law (l : Level) (g : Generator) (h : Harness σ) (ve : ByteValuation)
    (initial : KEM.Refinement.Combined (ephemeral l g))
    (ρ : PMF (KeyCoins (ephemeral l g) × EncCoins (ephemeral l g))) :
    ρ.map (fun r => combined l g h ve initial r.1 r.2) =
      ρ.map (fun r => let kp := Ietf.KeyGen (ephemeral l g) Ietf.concrete r.1
                      some (0,Ietf.Encapsulate (ephemeral l g) Ietf.concrete kp.1 r.2,kp)) := by
  simp only [combined_eq]

end
end Frodo.Security.CRefHonest
