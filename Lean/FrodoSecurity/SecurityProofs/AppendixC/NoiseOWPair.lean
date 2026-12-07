import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.NoiseOWProfile
import SecurityProofs.Shared.NoiseTapeLaw
import SecurityProofs.Shared.NoiseTapeBudget
import SecurityProofs.AppendixC.UKeyPairOW

/-! The cross-user Figure 6 solver uses two independently sampled keys, encrypts
one challenge, and re-encrypts the receiver's candidate. At each expansion it
uses the shared tagged seed cache, including when the candidate is the message. -/
namespace Frodo.Security.NoiseOWPair
open OracleComp OracleSpec Games AdaptiveNoise NoiseTape UKeySeparation USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK M C S : Type}
  [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

def run (P : Model p Z PK SK C M) (g : M × S → Seed p) : OracleComp (profileOracle p) Bool := do
  let x ← keygen P
  let y ← keygen P
  let fb ← draw (STU.draw M)
  let m ← draw (Games.uniform M)
  let s ← draw (Games.uniform S)
  let c ← encrypt P x.1 m (g (m,s))
  let v := (P.dec y.2 c).getD fb
  let c' ← encrypt P y.1 v (g (v,s))
  return decide ((if c = c' then v else fb) = m)

private theorem output (P : Model p Z PK SK C M) (T : Tables p) (g : M × S → Seed p)
    (a : PK) (y : PK × SK) (fb m : M) (s : S) :
    let c := (base P T).enc a m (g (m,s))
    let v := (P.dec y.2 c).getD fb
    decide ((if c = (base P T).enc y.1 v (g (v,s)) then v else fb) = m) =
      pairOutcome (base P T) g a (y.1,(y.2,y.1),fb) m s := by
  intro c v; unfold pairOutcome STU.checked
  change decide ((if c = (base P T).enc y.1 v (g (v,s)) then v else fb) = m) =
    decide (((P.dec y.2 c).bind fun w => if c = (base P T).enc y.1 w (g (w,s)) then some w else none).getD fb = m)
  cases hd : P.dec y.2 c with
  | none => simp [v,hd]
  | some z =>
    simp only [v,hd,Option.getD_some,Option.bind]
    split <;> simp_all

/-- Equality of VCVio computations for each pair of full public tables.
This is the same solver that bounds later cross-user decapsulation. -/
theorem fixed_run (P : Model p Z PK SK C M) (T : Tables p) (g : M × S → Seed p) :
    fixed T (run P g) = UChallenge.fixed g (STSecret.game (base P T) true 1 1 (pairSolver (base P T))) := by
  simp only [run,NoiseTape.fixed_bind,fixed_keygen,fixed_draw,fixed_encrypt,pure_bind,pairSolver_fixed,
    keyDraw,bind_assoc]
  apply congrArg (base P T).keygen.bind; funext x
  apply congrArg (base P T).keygen.bind; funext y
  apply congrArg (STU.draw M).bind; funext fb
  apply congrArg (Games.uniform M).bind; funext m
  apply congrArg (Games.uniform S).bind; funext s
  exact congrArg (fun b : Bool => (pure b : ProbComp Bool)) (output P T g x.1 y fb m s)

theorem run_budget (P : Model p Z PK SK C M) (g : M × S → Seed p) (k e : ℕ) :
    USimulation.Within (weight k e) (run P g) (2*k+2*e) := by
  unfold run
  have free {X : Type} (q : ProbComp X) (cont : X → OracleComp (profileOracle p) Bool) (n : ℕ)
      (h : ∀ x, USimulation.Within (weight k e) (cont x) n) :
      USimulation.Within (weight k e) (draw q >>= cont) n :=
    (USimulation.Within.bind (draw_budget q k e) h).mono (by simp)
  apply (USimulation.Within.bind (keygen_budget P k e) (m:=k+(e+e)) (fun x => ?_)).mono (by omega)
  apply USimulation.Within.bind (keygen_budget P k e); intro y
  apply free; intro fb; apply free; intro m; apply free; intro s
  apply USimulation.Within.bind (encrypt_budget P x.1 m _ k e); intro c
  exact USimulation.Within.bind (encrypt_budget P y.1 _ _ k e) (m:=0) (fun _ => trivial)

variable [DecidableEq S]

/-- The complete experiment samples its coin-derivation table G independently
of the noise table. A single noise budget therefore covers this entire game. -/
def whole (P : Model p Z PK SK C M) : OracleComp (profileOracle p) Bool := do
  let g ← draw (Games.uniform (M × S → Seed p))
  run P g

theorem whole_budget (P : Model p Z PK SK C M) (k e : ℕ) :
    USimulation.Within (weight k e) (whole (S:=S) P) (2*k+2*e) :=
  (USimulation.Within.bind (draw_budget _ k e) (fun g => run_budget P g k e)).mono (by simp)

variable {K : Type} [Fintype C] [Fintype K] [Nonempty K] [SelectableType K] [SelectableType (Seed p)]
  [∀ j, SelectableType ((STU.Oracles M S C (Seed p) K).range j)]

/-- For a frozen expansion table this is exactly the actual lazy-ROM Figure 6
success probability previously used in the cross-user security bound. -/
theorem figure6 (P : Model p Z PK SK C M) (T : Tables p) :
    (probOutput (fixed T (whole (S:=S) P)) true).toReal =
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) (base P T)) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) (base P T) pub)))) := by
  rw [STSecret.game_secret]
  unfold searchAdvantage
  rw [whole,NoiseTape.fixed_bind,fixed_draw,UCCAAverage.uniform_mass]
  simp_rw [fixed_run]
  exact (MixedROM.runROM_as_mean (STSecret.game (base P T) true 1 1 (pairSolver (S:=S) (base P T))) true).symm

end
end Frodo.Security.NoiseOWPair
