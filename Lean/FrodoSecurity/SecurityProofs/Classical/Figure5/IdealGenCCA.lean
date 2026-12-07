import SecurityProofs.Classical.Figure5.FreshGenIND
import SecurityProofs.Classical.Figure5.FreshGenSource
import SecurityProofs.Classical.Figure5.FreshLWE

/-! Classical security of the multi-user Figure 5 experiment with a public
ideal matrix generator and ideal tagged noise expansion. The two decision
problems use ordinary uniform LWE matrices. The tester uses the same
programmed decoded matrix oracle throughout both stages of its IND game. -/
namespace Frodo.Security.Figure5IdealGenCCA
open Frodo Ietf OracleComp Figure5Profile USimulation
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table auxiliaryLaw withOracle)
open Figure5FreshMatrix (matrixGame retainSeed residueLaw)
open Figure5FreshGenIND (seeds participant)
open Figure5FreshGenSource (family law rawGame)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

def matrixLoss (p : Profile) : ℝ :=
  match p.generator with
  | .shake => 0
  | .aes => 2*Figure5FreshMatrixAES.birthday p

def lweBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let enc := (AlgebraicIetf.ops p base).encode
  let U := retainSeed (auxiliaryLaw p (seeds p base) (law p)) (withOracle p (participant p μ g B))
  16 * PKE.colAdv χ (PKE.columnDistinguisher χ U enc) +
    16 * PKE.rowAdv χ (PKE.rowDistinguisher χ U enc) + matrixLoss p

/-- Average over the common matrix setup before taking the absolute
distinguishing advantage. A single programmed entry suffices in the
uniform-matrix decision problems, regardless of the number of CCA users. -/
theorem mixed_to_lwe (p : Profile) (base : Primitives) (g : ℕ) (B : Table p → ListProg p) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    Figure5FreshSetup.mixedAdv (law p) p (family p base) g B ≤ lweBound p base μ g B := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let χ := residueLaw p.d μ
  let D := seeds p base
  let C := participant p μ g B
  let enc := (AlgebraicIetf.ops p base).encode
  have h := Figure5FreshGenIND.mixed_game p (law p) base (family p base) μ g B
    (Figure5FreshGenSource.gen_eq p base) (Figure5FreshGenSource.matrixSeed_eq p base)
    (Figure5FreshGenSource.encode_eq p base)
  change Figure5FreshSetup.mixedAdv (law p) p (family p base) g B =
    2*|Hybrid.win ((law p).bind fun G => D.bind fun s => matrixGame χ (C s G) enc (G s)) - 1/2| at h
  rw [h,PMF.bind_comm (law p) D]
  cases method : p.generator with
  | shake =>
    have tab : law p = SHAKEMatrix.flat (Table p) := by simp [law,method]
    have win := Figure5FreshMatrixOracle.uniform_indCPA_shared p χ D C enc
    rw [tab,win]
    simpa only [lweBound,tab,matrixLoss,method,add_zero,Figure5FreshMatrixOracle.auxiliary,D,χ,C,enc,μ] using
      PKE.normalized_classical_bound χ (retainSeed (auxiliaryLaw p D (SHAKEMatrix.flat (Table p))) (withOracle p C)) enc
  | aes =>
    have tab : law p = Figure5FreshAESOracle.tableLaw p := by simp [law,method]
    simpa only [lweBound,tab,matrixLoss,method,D,χ,C,enc,μ] using
      Figure5FreshAESOracle.normalized p method χ D C enc

/-- Insert an estimate of the setup-averaged PKE tester into the CCA bound. -/
theorem of_mixed_bound (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Table p → Att p u) (qG qF d qK qE : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) qG) (hf : ∀ G pub, Within fCost (A G pub) qF)
    (hd : ∀ G pub, Within dCost (A G pub) d)
    (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) qK)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) qE)
    (ok : rawGame p base u c A none = 0) (ε : ℝ)
    (estimate : Figure5FreshSetup.mixedAdv (law p) p (family p base) (qG+(u*c-1)+d) (fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)) ≤ ε) :
    let N := u*c
    let g := qG+(N-1)+d
    Figure5MixtureSecurity.advantage (rawGame p base u c A) ok ≤
      Figure5FreshLWE.bound p N g (qF+(N-1)+2*d) d (qK+(u-1)) (qE+(N-1)+d+d*g)
        ε := by
  let g := qG+(u*c-1)+d
  let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)
  have raw := Figure5FreshGenSource.raw_eq p base u c A
  have valid : Figure5FreshSetup.game (law p) p (family p base) u c A none = 0 := raw ▸ ok
  have src := Figure5FreshSetup.bound (law p) p (family p base) u c A qG qF d qK qE hg hf hd hk he valid
  change 2*|((rawGame p base u c A) (some true)).toReal - 1/2| ≤ _
  rw [raw]
  exact src.trans (Figure5FreshLWE.bound_mono p _ _ _ _ _ _ (abs_nonneg _) estimate)

/-- All twelve profiles. The source runs raw matrix Gen using a shared ideal
SHAKE row table or independent ideal AES permutations at public seeds.
The adversary may use the entire decoded Gen table and bounded noise rows. -/
theorem indCCA_to_lwe (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Table p → Att p u) (qG qF d qK qE : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) qG) (hf : ∀ G pub, Within fCost (A G pub) qF)
    (hd : ∀ G pub, Within dCost (A G pub) d)
    (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) qK)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) qE)
    (ok : rawGame p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)
    Figure5MixtureSecurity.advantage (rawGame p base u c A) ok ≤
      Figure5FreshLWE.bound p N g (qF+(N-1)+2*d) d (qK+(u-1)) (qE+(N-1)+d+d*g)
        (lweBound p base μ g B) :=
  of_mixed_bound p base u c A qG qF d qK qE hg hf hd hk he ok _ (mixed_to_lwe p base _ _)

theorem one_of_mixed_bound (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) (ε : ℝ)
    (estimate : Figure5FreshSetup.mixedAdv (law p) p (family p base) g (fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)) ≤ ε) :
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) ε := by
  let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
  have raw := Figure5FreshGenSource.raw_eq p base 1 1 A
  have valid : Figure5FreshSetup.game (law p) p (family p base) 1 1 A none = 0 := raw ▸ ok
  have src := Figure5FreshSetup.one (law p) p (family p base) A g f d k e hg hf hd hk he valid
  change 2*|((rawGame p base 1 1 A) (some true)).toReal - 1/2| ≤ _
  rw [raw]
  apply le_trans _ (Figure5FreshLWE.bound_mono p 1 g f d k (e+d*g) (abs_nonneg _) estimate)
  simpa only [Figure5FreshLWE.bound,Nat.cast_one,one_mul,add_assoc] using! src

/-- One user and one slot: use the original hash budgets and charge only
the tester's own reads plus the scans of its recorded G₂ addresses. -/
theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) (lweBound p base μ g B) :=
  one_of_mixed_bound p base A g f d k e hg hf hd hk he ok _ (mixed_to_lwe p base _ _)

theorem empty (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Att p u)
    (ok : rawGame p base u c A none = 0) (h : u*c=0) :
    Figure5MixtureSecurity.advantage (rawGame p base u c A) ok = 0 := by
  have raw := Figure5FreshGenSource.raw_eq p base u c A
  have valid : Figure5FreshSetup.game (law p) p (family p base) u c A none = 0 := raw ▸ ok
  change 2*|((rawGame p base u c A) (some true)).toReal - 1/2| = 0
  rw [raw]
  exact Figure5FreshSetup.empty (law p) p (family p base) u c A valid h

end
end Frodo.Security.Figure5IdealGenCCA
