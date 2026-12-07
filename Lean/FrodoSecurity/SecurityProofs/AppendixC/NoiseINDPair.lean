import SecurityProofs.AppendixC.NoiseOWSelectLaw
import SecurityProofs.AppendixC.UKeyPairSolver
import SecurityProofs.Shared.NoiseTapeSelectBudget
import Batteries.Tactic.OpenPrivate

/-! The cross-user tester as an ordinary Figure 6 participant with explicit
access to the shared expansion oracle. Its source code never receives the
setup table as a value. -/
namespace Frodo.Security.NoiseINDPair
open Games OracleComp OracleSpec NoiseTape NoiseTapeSelect NoiseOWSelectLaw
open UAfterChallengeST UKeySeparation USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
variable {p : Profile} {Z M C S PK SK : Type}
  [DecidableEq C] [Fintype M] [Nonempty M]

def solver (P : Model p Z PK SK C M) (_pub : Fin 1 → PK) :
    OracleComp (Out p M S C) (Fin 1 × M) := do
  let y ← live (keyRow P)
  let ct ← short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inr (.inl ())) (0:Fin 1)))
  let m := (P.dec y.2.1.1 ct.1).getD y.2.2
  let s ← short (UEmbedSolver.getG (m,ct.2))
  let c ← live (NoiseTape.encrypt P y.2.1.2 m s)
  return (0,if ct.1 = c then m else y.2.2)

/-- The participant generates one receiver key and re-encrypts one candidate.
The challenger accounts separately for its own key and LR ciphertext. -/
theorem solver_budget (P : Model p Z PK SK C M) (pub : Fin 1 → PK) (k e : ℕ) :
    Within (NoiseTape.callWeight k e) (solver (S:=S) P pub) (k + e) := by
  have row : Within (NoiseTape.weight k e) (keyRow P) k := by
    exact (Within.bind (NoiseTape.keygen_budget P k e) (fun _ => Within.bind (NoiseTape.draw_budget (STU.draw M) k e)
      (m:=0) (fun _ => by trivial))).mono (by simp)
  apply Within.bind (live_budget _ _ _ _ row)
  intro y
  refine ⟨Nat.zero_le _,fun ct => ⟨Nat.zero_le _,fun seed => ?_⟩⟩
  exact (Within.bind (live_budget _ k e e (encrypt_budget P _ _ seed k e))
    (m:=0) (fun _ => by trivial)).mono (by simp [callWeight])

open private UKeySeparation.privateDraw UKeySeparation.candidate from SecurityProofs.AppendixC.UKeyPairSolver

theorem freeze_solver (T : Tables p) (P : Model p Z PK SK C M) (pub : Fin 1 → PK) :
    NoiseTape.freeze T (solver (S:=S) P pub) = UKeySeparation.pairSolver (base P T) pub := by
  have row : NoiseTape.fixed T (keyRow P) = keyDraw (base P T) := by
    simp only [keyRow,keyDraw,NoiseTape.fixed_bind,NoiseTape.fixed_keygen,NoiseTape.fixed_draw]; rfl
  simp only [solver,freeze_bind,freeze_short,freeze_live,row,fixed_encrypt]
  simp only [UAfterChallengeST.privateDraw,NoiseTape.freeze,simulateQ_pure,pure_bind]
  unfold pairSolver UKeySeparation.privateDraw UKeySeparation.candidate UEmbedSolver.getG
  congr 2
  ext n x
  cases x
  rfl

end
end Frodo.Security.NoiseINDPair
