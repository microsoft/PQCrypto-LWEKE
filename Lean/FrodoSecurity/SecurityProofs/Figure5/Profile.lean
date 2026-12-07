import SecurityProofs.Figure5.GameSelected
import SecurityProofs.Figure5.Wire
import SecurityProofs.AppendixC.NoiseOWProfile

/-! The Figure 5 experiment on the FrodoPKE of every IETF profile, with the
three transform hash interfaces independently idealized. Interpreting them
as the concrete IETF hashes instead recovers the byte operations. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp Games AlgebraicIetf Figure5Wire
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

local instance bytesSampler (n : ℕ) : SelectableType (Bytes n) := STChallenge.finiteSampler _
abbrev Field (p : Profile) := Bytes p.secBytes
abbrev Seed (p : Profile) := Bytes p.seedSEBytes
abbrev Salt (p : Profile) := Bytes p.saltBytes
abbrev Pub (p : Profile) := Algebraic.Public p.d p.n (domains p)
abbrev Body (p : Profile) := Algebraic.Body p.d p.n

def coins (p : Profile) : ProbComp (Seed p × Bytes 16) := do
  let r ← Games.uniform (Seed p)
  let z ← Games.uniform (Bytes 16)
  return (r,z)

def pke (p : Profile) (h : Primitives) : ExplicitPKE (Pub p) (Algebraic.Mat p.d p.n 8) (Body p) (Field p) (Seed p) :=
  Games.Aligned.pke (AlgebraicIetf.ops p h) (coins p)

abbrev wire (p : Profile) : Wire (Pub p) (Body p) (Field p) (Salt p) (Field p) (Field p) (Field p) := (fields p).toWire
abbrev Attacker (p : Profile) (u : ℕ) :=
  Figure5Game.Attack u (Pub p) (Field p) (Seed p) (Field p) (Field p) (Body p) (Salt p)

/-- The actual Figure 4 advantage is bounded by the first overlap of
final-hash inputs, counting only the branch selected at decapsulation. -/
theorem indCCA_to_overlap (p : Profile) (h : Primitives) (u cap : ℕ) (A : Attacker p u)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) u cap A)) ok ≤
      (probOutput (Figure5Game.selectedOverlap (pke p h) (wire p) u cap A) true).toReal :=
  Figure5Game.indCCA_to_selected_overlap _ _ _ _ _ ok

/-- At the IETF interpretation of the public hashes, key generation agrees
for every input triple of random byte strings. -/
theorem keygen_bytes (p : Profile) (h : Primitives) (k : Ietf.KeyCoins p) :
    let o := AlgebraicIetf.ops p h
    let (pk,s) := Algebraic.pkeKeygen o (o.matrixSeed k.z) k.seedSE
    let pair := Ietf.KeyGen p h k
    (fun v => (v.1,Games.Aligned.viewSecret v.2)) <$>
      fixedTable (tables p h) (sfoKeyAt (wire p) pk s k.s) =
      pure (publicOf p (parsePublic p pair.1),secretOf p (parseSecret p pair.2)) := by
  have eq := Games.Aligned.keygen_eq (AlgebraicIetf.ops p h) (fields p) (tables p h) k.s k.seedSE k.z
  rw [ops_ietf,← AlgebraicIetf.keygen_refines p h k] at eq
  exact eq

/-- The literal Figure 5 encapsulation produces the parsed ciphertext and
shared secret of IETF encapsulation for arbitrary input public-key bytes. -/
theorem encaps_bytes (p : Profile) (h : Primitives) (raw : Bytes p.pkBytes) (e : Ietf.EncCoins p) :
    let pair := Ietf.Encapsulate p h raw e
    (fun v => ((⟨v.1.1,v.1.2⟩ : Algebraic.Cipher p.d p.n (domains p)),v.2)) <$>
      fixedTable (tables p h) (sfoEncAt (pke p h) (wire p) (publicOf p (parsePublic p raw)) e.u e.salt) =
      pure (cipherOf p (parseCipher p pair.1),pair.2) := by
  have eq := Games.Aligned.encaps_eq (AlgebraicIetf.ops p h) (fields p) (tables p h)
    (coins p) (publicOf p (parsePublic p raw)) e.u e.salt
  rw [ops_ietf,← AlgebraicIetf.encaps_refines p h raw e] at eq
  exact eq

/-- Both raw input strings can be supplied independently, including malformed
keys and ciphertexts of the prescribed lengths. -/
theorem decaps_bytes (p : Profile) (h : Primitives) (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    let s := Figure5Algebraic.Aligned.ofSecret (secretOf p (parseSecret p sk))
    let c := cipherOf p (parseCipher p ct)
    fixedTable (tables p h) (sfoDecAt (pke p h) (wire p) s (c.body,c.salt)) = pure (Ietf.Decapsulate p h ct sk) := by
  intro s c
  have eq := Games.Aligned.decaps_eq (AlgebraicIetf.ops p h) (fields p) (tables p h) (coins p) s c.body c.salt
  rw [ops_ietf] at eq
  exact eq.trans (congrArg (fun k => (pure k : ProbComp _)) (AlgebraicIetf.decaps_refines p h sk ct).symm)

end
end Frodo.Security.Figure5Profile
