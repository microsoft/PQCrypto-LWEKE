import SecurityProofs.Classical.Figure5.FreshIND
import SecurityProofs.Classical.Figure5.FreshResample

/-! Condition an IND branch on fresh honest key and encryption rows, leaving
the two hidden addresses uniform in the auxiliary coefficient table. -/
namespace Frodo.Security.Figure5FreshTableBranch
open Frodo Ietf Games OracleComp Figure5Profile AdaptiveNoise NoiseFull
open Figure5FreshResample (patch)
open Figure5CoeffRecovery (ListProg)
open Frodo.KEM (Profile)
noncomputable section

theorem law (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (b : Bool) :
    Figure5FreshIND.branchLaw p base g B μ b =
      (blockLaw (slots p.n) μ .key).bind fun x =>
      (blockLaw (slots p.n) μ .enc).bind fun y =>
      (profileLaw p μ).bind fun T =>
      (PMF.uniformOfFintype (Seed p)).bind fun j =>
      (PMF.uniformOfFintype (Seed p)).bind fun r =>
        (evalDist (Figure5FreshPKE.atRows p base g B b x y (patch p T j r x y))).run :=
  Figure5FreshResample.uniform_law p μ
    (fun _ _ T x y => (evalDist (Figure5FreshPKE.atRows p base g B b x y T)).run)

end
end Frodo.Security.Figure5FreshTableBranch
