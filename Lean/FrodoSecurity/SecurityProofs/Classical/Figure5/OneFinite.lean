import SecurityProofs.Classical.Figure5.FiniteGaussian320
import SecurityProofs.Classical.Figure5.OnePrinted

/-! Finite 330-bit coefficient draws in the two uniform-secret LWE terms
of the original one-user, one-challenge CCA experiment. The approximation
is applied to the actual recovery event before analysis of the padded list. -/
namespace Frodo.Security.Figure5OneFinite
open Frodo Ietf USimulation Figure5Profile AdaptiveNoise SampleBudget
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5FreshMatrixOracle (Table)
open Figure5FreshGenSource (family rawGame)
open Figure5FiniteGaussian320 (coefficientBudget)
open Frodo.KEM (Profile)
noncomputable section

abbrev gaussian (p : Profile) := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
abbrev finite := Figure5FiniteGaussian320.law
private abbrev δ : ℝ := 1/2^320

private theorem bind_step {S X : Type} (P Q : PMF S) (f g : S → PMF X) (x : X) (a b : ℝ)
    (draw : |((P.bind f) x).toReal - ((Q.bind f) x).toReal| ≤ a)
    (after : ∀ s, |(f s x).toReal - (g s x).toReal| ≤ b) :
    |((P.bind f) x).toReal - ((Q.bind g) x).toReal| ≤ a+b :=
  (abs_sub_le _ ((Q.bind f) x).toReal _).trans
    (add_le_add draw (Figure5FreshAverage.bind_gap Q f g x b after))

private theorem product_gap {X : Type} (p : Profile) (n : ℕ) (K : (Fin n → ℤ) → PMF X) (v : X) :
    |(((Hybrid.inds n fun _ => gaussian p).bind K) v).toReal -
      (((Hybrid.inds n fun _ => finite p).bind K) v).toReal| ≤ n*δ := by
  induction n with
  | zero => simp [Hybrid.inds]
  | succ n ih =>
    simp only [Hybrid.inds,PMF.bind_bind,PMF.bind_map]
    have add : (↑(n+1):ℝ)*δ = δ+n*δ := by push_cast; ring
    rw [add]
    apply bind_step
    · rw [abs_sub_comm]
      exact Figure5FiniteGaussian320.test_gap p _ _
    · intro z
      exact ih _

private theorem block_gap {X : Type} (p : Profile) (d : Domain) (K : (slots p.n d → ℤ) → PMF X) (v : X) :
    |(((NoiseFull.blockLaw (slots p.n) (gaussian p) d).bind K) v).toReal -
      (((NoiseFull.blockLaw (slots p.n) (finite p) d).bind K) v).toReal| ≤ Fintype.card (slots p.n d)*δ := by
  simp only [NoiseFull.blockLaw,PMF.bind_map]
  exact product_gap p _ _ v

private theorem branch_eq (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (b : Bool) :
    Figure5FreshPKE.freshBranch p base μ g B b =
      (NoiseFull.blockLaw (slots p.n) μ .key).bind fun x =>
      (NoiseFull.blockLaw (slots p.n) μ .enc).bind fun y =>
        game (profileSeed p) (slots p.n) μ (Figure5FreshProbe.test p base g B b x y) := by
  simp only [Figure5FreshPKE.freshBranch,← NoiseFull.profile_game,Figure5FreshProbe.fixed_test]

/-- Includes both independent honest blocks and every fresh coefficient row
of the bounded list computation. Both experiments repair the same aborts. -/
theorem branch_gap (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool) (v : Option Bool)
    (k e : ℕ) (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    |(Figure5FreshPKE.freshBranch p base (gaussian p) g B b v).toReal -
      (Figure5FreshPKE.freshBranch p base (finite p) g B b v).toReal| ≤
        (coefficientBudget p (1+k) (1+e):ℝ) / 2^320 := by
  rw [branch_eq,branch_eq]
  have cost : (coefficientBudget p (1+k) (1+e):ℝ)/2^320 =
      Fintype.card (slots p.n .key)*δ + (Fintype.card (slots p.n .enc)*δ +
        ((k*(16*p.n) + e*(16*p.n+64):ℕ):ℝ)*δ) := by
    simp only [slots,card_key,card_enc,coefficientBudget]
    push_cast
    unfold δ
    ring
  rw [cost]
  apply bind_step _ _ _ _ _ _ _ (block_gap p .key _ _)
  intro x
  apply bind_step _ _ _ _ _ _ _ (block_gap p .enc _ _)
  intro y
  rw [abs_sub_comm]
  exact Figure5FiniteCoins.profile_gap p _ (finite p) (gaussian p) δ (by positivity)
    (Figure5FiniteGaussian320.test_gap p) k e (NoiseTape.caps_of_within p _ k e
      (Figure5FreshProbe.test_budget p base g B b x y 1 0 k hk)
      (Figure5FreshProbe.test_budget p base g B b x y 0 1 e he)) v

open private Figure5OnePrinted.bound_le Figure5OnePrinted.uniform_nonneg from SecurityProofs.Classical.Figure5.OnePrinted

/-- The challenger error and the reductions' private Frodo noise use the
same finite signed law. The added term is charged once to true recovery.
The decision terms and the rank penalty are those of the padded 8+8 bound. -/
theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5OnePrinted.bound p g f d k e (Figure5OnePadded.uniformBound p base (finite p) g B t +
        (coefficientBudget p (1+k) (1+(e+d*g)):ℝ)/2^320) := by
  let E := e+d*g
  let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
  let π := Figure5FreshGenSource.law p
  let ε := Figure5OnePadded.uniformBound p base (finite p) g B t
  let err := (coefficientBudget p (1+k) (1+E):ℝ)/2^320
  have shift := Figure5FreshAverage.bind_gap π _ _ (some true) err (fun G =>
    branch_gap p (family p base G) g (B G) true (some true) k E
      (fun pk c => by simpa only [Nat.mul_zero,Nat.add_zero] using
        Figure5CoeffOneCCA.list_budget p (family p base G) (A G) pk c 1 0 k g d (hk G) (hg G) (hd G))
      (fun pk c => by simpa only [Nat.mul_one] using
        Figure5CoeffOneCCA.list_budget p (family p base G) (A G) pk c 0 1 e g d (he G) (hg G) (hd G)))
  have bound := Figure5OnePrinted.true_recovery p base (finite p) g B t
  have est : ((π.bind fun G => Figure5FreshPKE.freshBranch p (family p base G) (gaussian p) g (B G) true)
      (some true)).toReal ≤ (ε+err)+(g:ℝ)/(2:ℝ)^(8*p.secBytes) := by
    change ((π.bind fun G => Figure5FreshPKE.freshBranch p (family p base G) (finite p) g (B G) true)
      (some true)).toReal ≤ ε+_ at bound
    linarith only [(abs_le.mp shift).2,bound]
  apply le_trans _ (Figure5OnePrinted.bound_le p g f d k e (ε+err)
    (add_nonneg (Figure5OnePrinted.uniform_nonneg p base _ g B t) (by dsimp [err]; positivity)))
  have src := Figure5FreshGenSource.raw_eq p base 1 1 A
  have legal : Figure5FreshSetup.game π p (family p base) 1 1 A none = 0 := src ▸ ok
  change 2*|((rawGame p base 1 1 A) (some true)).toReal-1/2| ≤ _
  rw [src]
  exact Figure5OneTrue.one π p (family p base) A g f d k e hg hf hd hk he legal (ε+err) est

end
end Frodo.Security.Figure5OneFinite
