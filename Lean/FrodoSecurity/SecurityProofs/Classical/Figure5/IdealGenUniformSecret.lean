import SecurityProofs.Classical.Figure5.IdealGenCCA

/-! The ideal-Gen Figure 5 CCA bound in terms of two uniform-secret
decision-LWE games. Both reductions use the executable pivot selector
on a prefix of n+t rows of their own input. -/
namespace Frodo.Security.Figure5IdealGenUniformSecret
open Frodo Ietf Algebraic OracleComp Figure5Profile USimulation
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table auxiliaryLaw withOracle)
open Figure5FreshMatrix (retainSeed residueLaw)
open Figure5FreshGenIND (seeds participant)
open Figure5FreshGenSource (family law rawGame)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5IdealGenCCA (lweBound matrixLoss)
open Frodo.KEM (Profile)
noncomputable section

/-- In all profiles the coefficient width is 15 or 16, so the same
power-of-two selector applies to both decision problems. -/
def selector (p : Profile) (t : ℕ) : NormalGame.Selector (LWEBridge.Z p.d) p.n (p.n+t) := by
  obtain ⟨level,v,m⟩ := p
  cases level <;> exact NormalForm.PivotInverse.select _ _ _

theorem selector_abort (p : Profile) (t : ℕ) :
    NormalGame.abort (selector p t) ≤ 1/(2:ℝ)^t := by
  obtain ⟨level,v,m⟩ := p
  cases level <;> exact NormalForm.PivotInverse.select_abort _ _ t

/-- Pull the actual Gaussian residue law back along the ring isomorphism.
Transporting it to Frodo's matrix representation recovers the same law. -/
def ringLaw (p : Profile) (χ : PMF (Residue p.d)) : PMF (LWEBridge.Z p.d) :=
  χ.map (LWEBridge.residue p.d).symm

private theorem transport (p : Profile) (χ : PMF (Residue p.d)) :
    LWEBridge.law (ringLaw p χ) = χ := by
  simp only [LWEBridge.law,ringLaw,PMF.map_comp]
  convert PMF.map_id χ using 1
  exact congrArg (fun f : Residue p.d → Residue p.d => χ.map f)
    (funext fun x => (LWEBridge.residue p.d).apply_symm_apply x)

theorem normal_to_uniform (p : Profile) (t : ℕ) (χ : PMF (Residue p.d))
    (C : Mat p.d p.n p.n → PKE.Vec p.d p.n → PMF Bool)
    (R : PKE.Design p.d p.n → PKE.Row p.d p.n → PMF Bool) :
    let ψ := ringLaw p χ
    let choose := selector p t
    16*PKE.colAdv χ C + 16*PKE.rowAdv χ R ≤
      16*LWEBridge.uniformSecretAdv ψ choose (LWEBridge.columnTest p.d p.n C) +
      16*LWEBridge.uniformSecretAdv ψ choose (LWEBridge.rowTest p.d p.n R) + 32/(2:ℝ)^t := by
  let ψ := ringLaw p χ
  let choose := selector p t
  have hc := NormalGame.reduction_bound ψ choose (LWEBridge.columnTest p.d p.n C)
  have hr := NormalGame.reduction_bound ψ choose (LWEBridge.rowTest p.d p.n R)
  rw [←LWEBridge.column_adv,transport] at hc
  rw [←LWEBridge.row_adv,transport] at hr
  have bad := selector_abort p t
  change NormalGame.abort choose ≤ _ at bad
  dsimp only
  change 16*PKE.colAdv χ C + 16*PKE.rowAdv χ R ≤
    16*LWEBridge.uniformSecretAdv ψ choose _ + 16*LWEBridge.uniformSecretAdv ψ choose _ + _
  unfold LWEBridge.uniformSecretAdv
  rw [div_eq_mul_inv] at bad ⊢
  linarith

def uniformBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d μ
  let ψ := ringLaw p χ
  let enc := (AlgebraicIetf.ops p base).encode
  let U := retainSeed (auxiliaryLaw p (seeds p base) (law p)) (withOracle p (participant p μ g B))
  let C := LWEBridge.columnTest p.d p.n (PKE.columnDistinguisher χ U enc)
  let R := LWEBridge.rowTest p.d p.n (PKE.rowDistinguisher χ U enc)
  16*LWEBridge.uniformSecretAdv ψ (selector p t) C + 16*LWEBridge.uniformSecretAdv ψ (selector p t) R +
    32/(2:ℝ)^t + matrixLoss p

theorem estimation (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    lweBound p base μ g B ≤ uniformBound p base μ g B t :=
  add_le_add_left (normal_to_uniform p t _ _ _) _

/-- Classical multi-user IND-CCA for each Frodo profile, with a uniform
secret in both standard decision-LWE experiments. The common selector
charges one abort per distinguishing experiment. -/
theorem indCCA_to_uniform_secret (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Table p → Att p u) (qG qF d qK qE t : ℕ)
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
        (uniformBound p base μ g B t) := by
  let g := qG+(u*c-1)+d
  let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)
  have source := Figure5IdealGenCCA.indCCA_to_lwe p base u c A qG qF d qK qE hg hf hd hk he ok
  have arr := Figure5IdealGenCCA.mixed_to_lwe p base g B
  exact source.trans (Figure5FreshLWE.bound_mono p _ _ _ _ _ _ ((abs_nonneg _).trans arr)
    (estimation p base _ g B t))

end
end Frodo.Security.Figure5IdealGenUniformSecret
