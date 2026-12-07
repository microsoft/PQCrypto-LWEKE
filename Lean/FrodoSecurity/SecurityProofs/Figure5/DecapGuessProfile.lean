import SecurityProofs.Figure5.DecapGuessCCA

/-! The explicit public-F guessing term at every standard or ephemeral
FrodoKEM profile, with unrestricted post-challenge decapsulation queries. -/
namespace Frodo.Security.Figure5Profile
open Frodo OracleComp Games Figure5Game Figure5DecapGuessCCA Figure5DecapGuessROMGame USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bytesSampler
set_option maxHeartbeats 1200000

abbrev DecapObserver (p : Profile) :=
  Observer (Pub p) (Field p) (Seed p) (Field p) (Field p) (Body p) (Salt p)

/-- Draw the real PKE keypair, fallback, message and salt. With an
independent challenge word, stop on an explicit G₂ read of the honest
digest/message/salt address. The attacker receives no secret key. -/
def publicDerivationHit (p : Profile) (h : Ietf.Primitives) (A : DecapObserver p) : ProbComp Bool := do
  let (keys,fb,m,s) ← Figure5DecapGuessCCA.setup (pke p h) (Salt p) (Field p)
  runROM (exposed (pke p h) (wire p) keys.1 keys.2 fb m s (A keys.1))

theorem decap_guess_bound (p : Profile) (h : Ietf.Primitives) (A : DecapObserver p) (qF : ℕ)
    (budget : ∀ pk ct z, Within Figure5DecapGuess.fCost (A pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5DecapOnly.first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5DecapOnly.first A))) ok ≤
      (probOutput (publicDerivationHit p h A) true).toReal + (qF:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have b := indCCA_one_challenge (pke p h) (wire p) (Figure5G2Collision.profile_separated p)
    (Figure5DecapExclusion.profile_binds p) (Figure5Wire.field_inj p.secBytes) A qF budget ok
  change _ ≤ (probOutput (publicDerivationHit p h A) true).toReal + (qF:ℝ)/Fintype.card (Field p) at b
  simpa only [keyspace,Nat.cast_pow,Nat.cast_ofNat] using b

theorem decap_guess_no_public_g2 (p : Profile) (h : Ietf.Primitives) (A : DecapObserver p) (qF : ℕ)
    (budget : ∀ pk ct z, Within Figure5DecapGuess.fCost (A pk ct z) qF)
    (nog : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) 0)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5DecapOnly.first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5DecapOnly.first A))) ok ≤
      (qF:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have b := indCCA_no_public_g2 (pke p h) (wire p) (Figure5G2Collision.profile_separated p)
    (Figure5DecapExclusion.profile_binds p) (Figure5Wire.field_inj p.secBytes) A qF budget nog ok
  change _ ≤ (qF:ℝ)/Fintype.card (Field p) at b
  simpa only [keyspace,Nat.cast_pow,Nat.cast_ofNat] using b

end
end Frodo.Security.Figure5Profile
