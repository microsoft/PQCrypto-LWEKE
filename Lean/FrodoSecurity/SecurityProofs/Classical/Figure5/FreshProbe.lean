import SecurityProofs.Figure5.FreshPKE
import SecurityProofs.Classical.Figure5.FreshHideCore

/-! After drawing the two honest noise rows, the public key, ciphertext
and private membership check can be run without knowing either hidden seed.
Only the simulated list tester can request a coefficient row. -/
namespace Frodo.Security.Figure5FreshProbe
open Frodo Ietf Games OracleComp Figure5Profile SampleBudget AdaptiveNoise USimulation
open Figure5CoeffRecovery (ListProg)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

def test (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) : OracleComp (profileOracle p) Bool := do
  let z ← NoiseTape.draw (Games.uniform (Bytes 16))
  let m ← NoiseTape.draw (Games.uniform (Field p))
  let pk := (Figure5CoeffPKE.keyAt p base z x).1
  let c := Figure5CoeffPKE.encAt p base pk (if b then m else Vector.replicate p.secBytes 0) y
  let guesses ← Figure5FreshHide.repair [] (B pk c)
  return decide (m ∈ guesses.take g)

theorem fixed_test (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) (T : NoiseTape.Tables p) :
    NoiseTape.fixed T (test p base g B b x y) = Figure5FreshPKE.atRows p base g B b x y T := by
  simp only [test,Figure5FreshPKE.atRows,NoiseTape.fixed_bind,NoiseTape.fixed_draw,Figure5FreshHide.fixed_repair]
  congr 1

theorem test_budget (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) (k e q : ℕ)
    (h : ∀ pk c, Within (NoiseTape.weight k e) (B pk c) q) :
    Within (NoiseTape.weight k e) (test p base g B b x y) q := by
  unfold test
  apply (Within.bind (NoiseTape.draw_budget _ k e) (m:=q) (fun z => ?_)).mono (Nat.zero_add q).le
  apply (Within.bind (NoiseTape.draw_budget _ k e) (m:=q) (fun m => ?_)).mono (Nat.zero_add q).le
  exact (Within.bind (Figure5FreshHide.repair_budget _ [] _ q (h _ _))
      (m:=0) (fun _ => by trivial)).mono (Nat.add_zero q).le

end
end Frodo.Security.Figure5FreshProbe
