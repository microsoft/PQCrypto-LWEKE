import SecurityProofs.Figure5.SimRevealIND
import SecurityProofs.Figure5.SimDecGames

/-! Run the transcript-based decapsulation service in the Figure 5
derivation-address experiment. For every Frodo wire, the ordinary base
IND tester needs only the pathwise number of explicit G₂ calls. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf Games OracleComp OracleSpec USimulation
open Figure5Wire
open Figure5DecapGuessROMGame (logged)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

def simAfter (p : Profile) (h : Primitives) (A : DecapObserver p) :
    Figure5SimReveal.After (Pub p) (Body p) (Salt p) (Field p) (Field p) (Seed p) (Field p) (Field p) :=
  Figure5SimDec.observer (pke p h) (wire p) (Figure5Wire.decodeField p.secBytes) A

def simHit (p : Profile) (h : Primitives) (A : DecapObserver p) :=
  Figure5SimReveal.game (pke p h) (wire p) (simAfter p h A)

/-- The list programmed into an ordinary one-ciphertext IND challenger
contains messages decoded from direct G₂ reads of the source. The
simulator's public re-encryption scans never add a G₂ address. -/
def simList (p : Profile) (h : Primitives) (A : DecapObserver p) :=
  Figure5SimReveal.list (wire p) (Figure5Wire.decodeField p.secBytes) (simAfter p h A)

theorem simHit_to_base (p : Profile) (h : Primitives) (A : DecapObserver p) (qG : ℕ)
    (hg : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) qG) :
    (probOutput (simHit p h A) true).toReal ≤
      listTestAdv p h qG (simList p h A) + (qG:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have b := Figure5SimReveal.to_indCPA (pke p h) (real_keys p h) (wire p) (Figure5Wire.decodeField p.secBytes)
    (fun m => Figure5Wire.decode_field m) (Vector.replicate p.secBytes 0) (simAfter p h A) qG
    (fun pk fb d ct z => Figure5SimDec.run_budget _ _ _ pk d fb (logged ct) _ [] qG (hg pk ct z))
  change _ ≤ listTestAdv p h qG (simList p h A) + (qG:ℝ)/Fintype.card (Field p) at b
  simpa only [keyspace,Nat.cast_pow,Nat.cast_ofNat] using! b

end
end Frodo.Security.Figure5Profile
