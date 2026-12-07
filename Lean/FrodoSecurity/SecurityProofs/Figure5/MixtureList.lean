import SecurityProofs.Figure5.SimRevealProfile
import SecurityProofs.Shared.NoiseSigned

/-! The ordinary list-recovery IND test uses a fixed orientation of its
challenge bit. Keeping that sign permits averaging over a shared expansion
table without selecting a different test for each conditional sign. -/
namespace Frodo.Security.Figure5RevealListIND
open Games OracleComp STChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
open private branch repaired guessing from SecurityProofs.Figure5.RevealListIND

theorem to_signed {PK SK C M R : Type} [Fintype M] [Nonempty M] [DecidableEq M] [SelectableType R]
    (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (q : ℕ) (A : Attack PK C M) :
    searchAdvantage (recover q P A) ≤
      NoiseSigned.signed (runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (adversary dummy q A))) + (q : ℝ) / Fintype.card M := by
  have ok : probFailure (bitGame (branch P dummy q A)) = 0 :=
    (closed P dummy q A) ▸ complete P total dummy q A
  rw [closed]
  apply (repaired P dummy q A).trans
  rw [NoiseSigned.bit_exact _ ok]
  exact add_le_add_right (guessing P dummy q A) _

end
end Frodo.Security.Figure5RevealListIND

namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf Games OracleComp USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

/-- The complete ordinary one-ciphertext IND-CPA experiment. -/
def listGame (p : Profile) (pr : Primitives) (q : ℕ)
    (B : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) : ProbComp Bool :=
  runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo (pke p pr))) 1 1
    (Figure5RevealListIND.adversary (Vector.replicate p.secBytes 0) q B))

def signedList (p : Profile) (pr : Primitives) (q : ℕ)
    (B : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) : ℝ :=
  NoiseSigned.signed (listGame p pr q B)

theorem listGame_total (p : Profile) (pr : Primitives) (q : ℕ)
    (B : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) :
    probFailure (listGame p pr q B) = 0 :=
  Figure5RevealListIND.complete _ (real_keys p pr) _ _ _

/-- A failed search still gives a nonnegative bound after adding its
independent guessing baseline, at every fixed table. -/
theorem signedList_guess_nonneg (p : Profile) (pr : Primitives) (q : ℕ)
    (B : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) :
    0 ≤ signedList p pr q B + (q:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have bound := Figure5RevealListIND.to_signed (pke p pr) (real_keys p pr)
    (Vector.replicate p.secBytes 0) q B
  change _ ≤ signedList p pr q B + (q:ℝ)/Fintype.card (Field p) at bound
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at bound
  exact ENNReal.toReal_nonneg.trans bound

theorem simHit_to_signed (p : Profile) (pr : Primitives) (A : DecapObserver p) (qG : ℕ)
    (hg : ∀ pk ct z, Within Figure5DecapGuess.gCost (A pk ct z) qG) :
    (probOutput (simHit p pr A) true).toReal ≤ signedList p pr qG (simList p pr A) +
      (qG:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have list := Figure5SimReveal.to_list (pke p pr) (wire p) (Figure5Wire.decodeField p.secBytes)
    (fun m => Figure5Wire.decode_field m) (simAfter p pr A) qG
    (fun pk fb d ct z => Figure5SimDec.run_budget _ _ _ pk d fb
      (Figure5DecapGuessROMGame.logged ct) _ [] qG (hg pk ct z))
  have bound := list.trans (Figure5RevealListIND.to_signed (pke p pr) (real_keys p pr)
    (Vector.replicate p.secBytes 0) qG _)
  change _ ≤ signedList p pr qG (simList p pr A) + (qG:ℝ)/Fintype.card (Field p) at bound
  simpa only [keyspace,Nat.cast_pow,Nat.cast_ofNat] using! bound

end
end Frodo.Security.Figure5Profile
