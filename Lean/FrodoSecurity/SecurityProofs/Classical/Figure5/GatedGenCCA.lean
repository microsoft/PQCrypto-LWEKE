import SecurityProofs.Classical.Figure5.IdealGenCCA
import SecurityProofs.Classical.Figure5.AESGatedIND
import SecurityProofs.Classical.Figure5.FreshAESNumbers

/-! The ideal-AES matrix law is the law of iid counter outputs conditioned
on distinctness and then decoded. Filtering the uniform-matrix IND tester
gives an exact bias identity and removes the additive switching error. -/
namespace Frodo.Security.Figure5GatedGenCCA
open Frodo Ietf OracleComp USimulation Figure5Profile
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table)
open Figure5FreshMatrix (residueLaw)
open Figure5FreshGenIND (seeds participant)
open Figure5FreshGenSource (family law rawGame)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

def acceptance (p : Profile) : ℝ :=
  if p.generator = .aes then Figure5AESCondition.rho p else 1

theorem acceptance_pos (p : Profile) : 0 < acceptance p := by
  unfold acceptance
  split
  · exact Figure5AESCondition.rho_pos p
  · exact zero_lt_one

set_option maxRecDepth 6000 in
/-- The numerical price of conditioning on a permutation is a multiplier
within 2⁻⁹⁶, 2⁻⁹⁴ and 2⁻⁹² of one at the three dimensions. -/
theorem overhead (p : Profile) : 1 ≤ 1/acceptance p ∧
    1/acceptance p < 1+1/(2:ℝ)^Figure5FreshMatrixAES.birthdayExponent p := by
  by_cases h : p.generator = .aes
  · rw [acceptance,if_pos h]
    let r := Figure5AESCondition.rho p
    let b := Figure5FreshMatrixAES.birthday p
    have rp : 0 < r := Figure5AESCondition.rho_pos p
    have ru : r ≤ 1 := Figure5AESCondition.rho_le_one p
    have drop : 1-r ≤ b := Figure5AESCondition.one_sub_rho_le p
    have interval : 2*b < 1/(2:ℝ)^Figure5FreshMatrixAES.birthdayExponent p :=
      (Figure5FreshMatrixAES.birthday_interval p).2
    have denom : 1 ≤ (2:ℝ)^Figure5FreshMatrixAES.birthdayExponent p := one_le_pow₀ (by norm_num)
    have sm : 2*b < 1 := interval.trans_le ((div_le_one (by positivity)).mpr denom)
    have bn : 0 ≤ b := by dsimp [b,Figure5FreshMatrixAES.birthday]; positivity
    have price : 1/r ≤ 1+2*b := by
      rw [div_le_iff₀ rp]
      have prod := mul_nonneg bn (show 0 ≤ 2*r-1 by linarith only [sm,drop])
      nlinarith only [prod,drop]
    exact ⟨(le_div_iff₀ rp).mpr (by simpa using ru), price.trans_lt (add_lt_add_right interval _)⟩
  · simp only [acceptance,if_neg h,div_one,le_refl,true_and]
    exact lt_add_of_pos_right _ (by positivity)

/-- Both tests use one standard IND challenger. The AES test can reject a
supplied matrix, in which case its output is an independent fair bit. -/
def ordinary (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :
    Σ st : Type, PKE.Adversary p.d p.n (Field p) st :=
  if h : p.generator = .aes then
    ⟨_,Figure5AESGatedIND.ordinary p h (seeds p base) (participant p μ g B) (Vector.replicate p.secBytes 0)⟩
  else ⟨_,Figure5FreshGenIND.ordinary p base μ g B⟩

def lweBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let U := (ordinary p base μ g B).2
  let enc := (AlgebraicIetf.ops p base).encode
  (16*PKE.colAdv χ (PKE.columnDistinguisher χ U enc) + 16*PKE.rowAdv χ (PKE.rowDistinguisher χ U enc))
    / acceptance p

theorem mixed_to_lwe (p : Profile) (base : Primitives) (g : ℕ) (B : Table p → ListProg p) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    Figure5FreshSetup.mixedAdv (law p) p (family p base) g B ≤ lweBound p base μ g B := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  change Figure5FreshGenIND.mixed p (law p) (family p base) μ g B ≤ lweBound p base μ g B
  cases h : p.generator with
  | shake =>
    have ha : p.generator ≠ .aes := by rw [h]; decide
    have tab : law p = SHAKEMatrix.flat (Table p) := by simp [law,h]
    have prim : family p base = Figure5FreshGenPrimitives.baseOf p h base := by
      funext G; simp only [family,dif_pos h]
    rw [tab, prim]
    have chosen : ordinary p base μ g B = ⟨_,Figure5FreshGenIND.ordinary p base μ g B⟩ := dif_neg ha
    rw [lweBound,chosen]
    simpa only [acceptance,if_neg ha,div_one,Figure5FreshGenIND.lweBound] using
      Figure5FreshGenIND.shake_lwe p h base μ g B
  | aes =>
    have hs : p.generator ≠ .shake := by rw [h]; decide
    have tab : law p = Figure5FreshAESOracle.tableLaw p := by simp [law,h]
    have prim : family p base = Figure5FreshGenAES.baseOf p h base := by
      funext G; simp only [family,dif_neg hs]
    rw [tab, prim]
    have chosen : ordinary p base μ g B = ⟨_,Figure5AESGatedIND.ordinary p h (seeds p base)
        (participant p μ g B) (Vector.replicate p.secBytes 0)⟩ := dif_pos h
    rw [lweBound,chosen]
    simpa only [acceptance,if_pos h,Figure5AESGatedIND.lweBound] using Figure5AESGatedIND.aes_lwe p h base μ g B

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
  Figure5IdealGenCCA.of_mixed_bound p base u c A qG qF d qK qE hg hf hd hk he ok _ (mixed_to_lwe p base _ _)

theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) (lweBound p base μ g B) :=
  Figure5IdealGenCCA.one_of_mixed_bound p base A g f d k e hg hf hd hk he ok _ (mixed_to_lwe p base _ _)

end
end Frodo.Security.Figure5GatedGenCCA
