import SecurityProofs.AppendixC.NoiseINDWin
import SecurityProofs.AppendixC.NoiseINDHit
import SecurityProofs.AppendixC.NoiseINDGame

/-! Both corrected Lemma 2 distinguishers interact with the same hidden
expansion service as the base IND challenger and receive only public keys. -/
namespace Frodo.Security.NoiseINDTests
open Games OracleComp OracleSpec STChallenge STCoinReplace NoiseTape
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK M S C α : Type}

private theorem freeze_ind (T : Tables p) (q : OracleComp (NoiseINDGame.Calls p u M C) α) :
    NoiseINDGame.freeze T q = NoiseINDLift.freeze T q := by
  induction q using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rw [NoiseINDLift.freeze_bind]
    change (simulateQ _ (OracleComp.lift (query i x) >>= k)) = _
    rw [simulateQ_bind]
    cases i <;> congr 1 <;> exact funext ih

variable [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType (Seed p)]

def win (P : Model p Z PK SK C M) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) (dummy : M) (pub : Fin u → PK) :
    OracleComp (NoiseINDGame.Calls p u M C) Bool :=
  cache (NoiseINDWin.winAt dummy (check P pub (A pub)) cap) ∅

def hit (P : Model p Z PK SK C M) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) (dummy : M) (pub : Fin u → PK) :
    OracleComp (NoiseINDGame.Calls p u M C) Bool :=
  cache (hitAt dummy (check P pub (A pub)) cap) ∅

theorem freeze_win (T : Tables p) (P : Model p Z PK SK C M) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) (dummy : M) (pub : Fin u → PK) :
    NoiseINDGame.freeze T (win P cap A dummy pub) =
      Lemma2.winTest (base P T) cap (fun k => NoiseTape.freeze T (A k)) dummy pub := by
  rw [freeze_ind,win,freeze_cache,NoiseINDWin.freeze_winAt (pub:=pub),freeze_check]
  rfl

theorem freeze_hit (T : Tables p) (P : Model p Z PK SK C M) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) (dummy : M) (pub : Fin u → PK) :
    NoiseINDGame.freeze T (hit P cap A dummy pub) =
      Lemma2.hitTest (base P T) cap (fun k => NoiseTape.freeze T (A k)) dummy pub := by
  rw [freeze_ind,hit,freeze_cache,freeze_hitAt,freeze_check]
  rfl

end
end Frodo.Security.NoiseINDTests
