import SecurityProofs.Figure5.SimDecBound
import SecurityProofs.Figure5.SimCorrectSharp
import SecurityProofs.Figure5.SimDecZero
import SecurityProofs.Figure5.SimRevealProfile
import SecurityProofs.Figure5.FreshAcceptDetector
import SecurityProofs.Figure5.CipherAtomProfile

/-! One-user, one-challenge security for the literal Figure 5 transform.
Postchallenge decapsulation uses the genuine secret key and the shared
three-function ROM. The terms on the right come from ordinary, public-key
base IND challengers and the actual one-key decryption error. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp USimulation Figure5Wire Figure5SimDec Figure5CipherAtom UCCAAverage
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] finitePub finiteSK bytesSampler

def atomBound (p : Profile) (pr : Ietf.Primitives) : ℝ :=
  min (Real.sqrt (collisionTestAdv p pr + 2 * seededFailure p pr))
    (Real.sqrt (offsetAdv p pr (zeroMessage p) + 1/(2:ℝ)^(8*p.secBytes)))

def oneChallengeBound (p : Profile) (pr : Ietf.Primitives) (A : DecapObserver p) (qG qF qD : ℕ) : ℝ :=
  listTestAdv p pr qG (simList p pr A) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) +
    (if qD = 0 then 0 else (qG:ℝ)*seededFailure p pr) + (qD:ℝ)*atomBound p pr

theorem unlisted_to_base (p : Profile) (pr : Ietf.Primitives) (A : DecapObserver p) (qD : ℕ)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD) :
    let P := pke p pr
    let w := wire p
    (probOutput (auditGame P w (decodeField p.secBytes) A (unlistedTest P w)) true).toReal ≤
      (qD:ℝ) * atomBound p pr := by
  dsimp only
  apply (Figure5FreshAccept.audit_bound (pke p pr) (wire p) (Figure5G2Collision.profile_separated p)
    (decodeField p.secBytes) A qD hd (fun pk => cap (pke p pr) pk (zeroMessage p))
    (fun _ => Real.sqrt_nonneg _) (fun pk m c => profile_atom p pr pk m _ c)).trans
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
  exact le_min (average_cipher_cap p pr) (average_cap_offset p pr _)

theorem decap_gap_of_bounds (p : Profile) (pr : Ietf.Primitives) (A : DecapObserver p) (qG qF qD : ℕ)
    (hg : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5DecapGuess.fCost (A pk ct z) qF)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD)
    (listScore a : ℝ)
    (list : (probOutput (simHit p pr A) true).toReal ≤ listScore + (qG:ℝ)/(2:ℝ)^(8*p.secBytes))
    (fresh : (probOutput (auditGame (pke p pr) (wire p) (decodeField p.secBytes) A
      (unlistedTest (pke p pr) (wire p))) true).toReal ≤ (qD:ℝ)*a) :
    let P := pke p pr
    let w := wire p
    |Figure5Public.Pr (runROM (Figure5Game.restore false (Figure5Game.marked P w 1 1 (Figure5DecapOnly.first A)))) -
      Figure5Public.Pr (runROM (Figure5Game.restore true (Figure5Game.marked P w 1 1 (Figure5DecapOnly.first A))))| ≤
      listScore + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) +
        (if qD=0 then 0 else (qG:ℝ)*seededFailure p pr) + (qD:ℝ)*a := by
  dsimp only
  let P := pke p pr
  let w := wire p
  let get := decodeField p.secBytes
  have base := Figure5DecapGuessCCA.raw_one_challenge P w (Figure5G2Collision.profile_separated p)
    (Figure5DecapExclusion.profile_binds p) (Figure5Wire.field_inj p.secBytes) A qF hf
  change _ ≤ (probOutput (publicDerivationHit p pr A) true).toReal + (qF:ℝ)/Fintype.card (Field p) at base
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at base
  have hop := Figure5SimDec.reveal_hop P w get (fun m => Figure5Wire.decode_field m) A
  change (probOutput (publicDerivationHit p pr A) true).toReal ≤ (probOutput (simHit p pr A) true).toReal +
    (probOutput (auditGame P w get A (listedTest P w)) true).toReal +
    (probOutput (auditGame P w get A (unlistedTest P w)) true).toReal at hop
  have bad : (probOutput (auditGame P w get A (listedTest P w)) true).toReal ≤
      (if qD = 0 then 0 else (qG:ℝ)*seededFailure p pr) := by
    split
    next z => subst qD; rw [no_decap_audit P w get A _ hd]; rfl
    next _ => exact Figure5SimCorrect.profile_sharp p pr A qG hg
  change (probOutput (auditGame P w get A (unlistedTest P w)) true).toReal ≤ (qD:ℝ)*a at fresh
  rw [add_div]
  linarith

theorem decap_to_base_indCPA_gap (p : Profile) (pr : Ietf.Primitives) (A : DecapObserver p) (qG qF qD : ℕ)
    (hg : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5DecapGuess.fCost (A pk ct z) qF)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD) :
    let P := pke p pr
    let w := wire p
    |Figure5Public.Pr (runROM (Figure5Game.restore false (Figure5Game.marked P w 1 1 (Figure5DecapOnly.first A)))) -
      Figure5Public.Pr (runROM (Figure5Game.restore true (Figure5Game.marked P w 1 1 (Figure5DecapOnly.first A))))| ≤
      oneChallengeBound p pr A qG qF qD :=
  decap_gap_of_bounds p pr A qG qF qD hg hf hd _ _
    (simHit_to_base p pr A qG hg) (unlisted_to_base p pr A qD hd)


theorem decap_to_base_indCPA (p : Profile) (pr : Ietf.Primitives) (A : DecapObserver p) (qG qF qD : ℕ)
    (hg : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5DecapGuess.fCost (A pk ct z) qF)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5DecapOnly.first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5DecapOnly.first A))) ok ≤
      oneChallengeBound p pr A qG qF qD := by
  rw [Figure5Game.normalized]
  exact decap_to_base_indCPA_gap p pr A qG qF qD hg hf hd

end
end Frodo.Security.Figure5Profile
