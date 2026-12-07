import SecurityProofs.Figure5.CoeffPKE
import SecurityProofs.Figure5.CoeffRecoveryInterface

/-! Fresh independent noise for ordinary FrodoPKE. The key and ciphertext
use the IETF matrix seed and generator. A list tester can simulate a private
coefficient table independently of both honest row draws. -/
namespace Frodo.Security.Figure5FreshPKE
open Frodo Ietf Games OracleComp Figure5Profile SampleBudget AdaptiveNoise
open Figure5CoeffRecovery (ListProg)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

def keygen (p : Profile) (base : Primitives) (μ : PMF ℤ) : PMF (Pub p × Figure5CoeffPKE.SK p) :=
  (PMF.uniformOfFintype (Bytes 16)).bind fun z =>
    (NoiseFull.blockLaw (slots p.n) μ .key).map (Figure5CoeffPKE.keyAt p base z)

def encrypt (p : Profile) (base : Primitives) (μ : PMF ℤ) (pk : Pub p) (m : Field p) : PMF (Body p) :=
  (NoiseFull.blockLaw (slots p.n) μ .enc).map (Figure5CoeffPKE.encAt p base pk m)

/-- Conditional program for fixed honest rows and a fixed auxiliary table.
The message is sampled by the tester and retained for checking its list. -/
def atRows (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) (T : NoiseTape.Tables p) : ProbComp Bool := do
  let z ← Games.uniform (Bytes 16)
  let m ← Games.uniform (Field p)
  let pk := (Figure5CoeffPKE.keyAt p base z x).1
  let c := Figure5CoeffPKE.encAt p base pk (if b then m else Vector.replicate p.secBytes 0) y
  let xs ← Figure5RevealIND.repair [] (NoiseTape.fixed T (B pk c))
  return decide (m ∈ xs.take g)

def freshBranch (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (b : Bool) :
    PMF (Option Bool) :=
  (NoiseFull.blockLaw (slots p.n) μ .key).bind fun x =>
    (NoiseFull.blockLaw (slots p.n) μ .enc).bind fun y =>
      (NoiseFull.profileLaw p μ).bind fun T => (evalDist (atRows p base g B b x y T)).run

end
end Frodo.Security.Figure5FreshPKE
