import SecurityProofs.Lattice.FiniteDecoder.Margins
import SecurityProofs.Lattice.FullRadius
import SecurityProofs.Lattice.RoundingPrecision

/-! Approximate batch decisions in the public lattice decoder. The numerical
threshold is rational and the comparison consumes independent Boolean replies. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDGrid BDDDirection BDDGridBudget BDDBasisMetric BDDCovariance
noncomputable section

abbrev Oracle (n K : ℕ) := E n → Fin (count K+1) → PMF Bool
def samples (K : ℕ) := 4*repeats K
abbrev Transcript (K : ℕ) := Queries (count K) × Fin (samples K) → Bool
def score (K : ℕ) (ω : Transcript K) (b : Bool) : ℝ :=
  statistic (count K) (step K) fun i => BDDEmpirical.average (samples K) (b,i) {true} ω
def pick (K : ℕ) (ω : Transcript K) : Bool := decide (coarse K < score K ω true-score K ω false)

def tape (O : Oracle n K) (y : Bool → E n) : Measure (Transcript K) :=
  BDDEmpirical.probes (samples K) fun i : Queries (count K) => (O (y i.1) i.2).toMeasure

def compare (O : Oracle n K) (y : Bool → E n) : PMF Bool :=
  let law := (tape O y).map (pick K)
  haveI : IsProbabilityMeasure (tape O y) := by unfold tape; infer_instance
  haveI : IsProbabilityMeasure law := isProbabilityMeasure_map (Measurable.of_discrete.aemeasurable)
  law.toPMF

/-- The observed bit bias only needs to be accurate at the points inside
the distance promise. The scale argument is an index of the public grid. -/
def Accurate (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s radius : ℝ)
    (A : Set (Input q n m (ZMod q))) (z : IVec n) (O : Oracle n K) : Prop :=
  ∀ (x : E n), ‖x‖ ≤ radius → ∀ i,
    |(O (freq D z+x) i).toMeasure.real {true} -
      BDDCompare.trace q m D hr s (freq D z+x) A (times (count K) (step K) i)| ≤ tolerance K/2

def wrong (K : ℕ) (x : Bool → E n) : Set Bool :=
  {v | (‖x false‖ ≤ ‖x true‖ ∧ v=true) ∨ (1/(K:ℝ) ≤ Real.log (‖x false‖/‖x true‖) ∧ v=false)}

theorem direction (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (x : Bool → E n) (domain : ∀ b, ‖x b‖ ≤ BDDOHCP.radius C α q r)
    (nz : ∀ b, 0 < ‖x b‖) (sig : ∀ b, Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖x b‖^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|)
    (O : Oracle n K) (ok : Accurate q m K D hr (α/C) (BDDOHCP.radius C α q r) A z O) :
    (compare O (fun b => freq D z+x b)).toMeasure.real (wrong K x) ≤ 1/(K:ℝ)^4 := by
  classical
  let N := count K
  let k := samples K
  let Δ : ℝ := 1/(K:ℝ)
  let h := step K
  let η := tolerance K
  let y := fun b => freq D z+x b
  let μ := fun i : Queries N => (O (y i.1) i.2).toMeasure
  let a := fun (ω : Transcript K) (b : Bool) (i : Fin (N+1)) => BDDEmpirical.average k (b,i) {true} ω
  have kpos : 0<K := by omega
  have ηpos : 0<η := by dsimp [η,tolerance]; positivity
  have hpos : 0<h := by dsimp [h,step]; positivity
  have Δpos : 0<Δ := by dsimp [Δ]; positivity
  have est := BDDEmpirical.simultaneous (k:=k) (by dsimp [k,samples,repeats]; positivity) μ
    (fun _ => {true}) (fun _ => measurableSet_singleton _) (half_pos ηpos)
  have resolution := (margins hK hm (zero_lt_one.trans_le k1) kc (le_refl Δ) (le_refl Δ) he ec).1
  have τ := rational_margin hK hm (zero_lt_one.trans_le k1) kc (le_refl Δ) (le_refl Δ) he ec
  unfold compare Measure.real
  rw [Measure.toPMF_toMeasure,Measure.map_apply (Measurable.of_discrete) ((wrong K x).toFinite.measurableSet)]
  change (BDDEmpirical.probes k μ).real {ω | pick K ω ∈ wrong K x} ≤ _
  apply (measureReal_mono (s₂:={ω | ∃ i, η/2 ≤ |a ω i.1 i.2-(μ i).real {true}|}) ?_).trans (est.trans ?_)
  · intro ω bad
    change ∃ i, η/2 ≤ |a ω i.1 i.2-(μ i).real {true}|
    by_contra! good
    have empirical (b i) : |a ω b i - BDDCompare.trace q m D hr (α/C) (y b) A (times N h i)| ≤ η := by
      have err := ok (x b) (domain b) i
      change |(μ (b,i)).real {true}-_| ≤ η/2 at err
      exact (abs_sub_le _ ((μ (b,i)).real {true}) _).trans (by linarith only [(good (b,i)).le,err])
    have test (f b : Bool) (ord : ‖x b‖ ≤ ‖x f‖) :=
      BDDCompare.distance_score q n m A hc ha hr hξ wr he he1 D smooth z (x f) (x b)
        (nz b) ord (domain f) (sig b) k1 kn km adv N hpos (a ω f) (a ω b) (empirical f) (empirical b) resolution
    let T := horizon N h
    let M := mesh N h m
    let τ₀ := M+2*error T m κ η ε
    change τ₀ ≤ coarse K ∧ coarse K+τ₀ < Δ*((Δ-M)/(1+T)) at τ
    have tp : 0 ≤ T := mul_nonneg (Nat.cast_nonneg N) hpos.le
    have pos : 0 < (Δ-M)/(1+T) := by
      apply div_pos _ (by linarith)
      change (1+T)*(2*Real.exp (-T/κ))+M < Δ at resolution
      linarith [show 0≤(1+T)*(2*Real.exp (-T/κ)) by positivity]
    rcases bad with ⟨ord,yes⟩|⟨dist,no⟩
    · have result := test true false ord
      dsimp only at result; rw [add_assoc] at result
      change _ ≤ score K ω false-score K ω true+τ₀ at result
      have nn := mul_nonneg (Real.log_nonneg ((one_le_div (nz false)).mpr ord)) pos.le
      have hi : coarse K < score K ω true-score K ω false := of_decide_eq_true yes
      linarith only [nn.trans result,τ.1,hi]
    · have ge : ‖x true‖ ≤ ‖x false‖ := (one_le_div (nz true)).mp
        ((Real.one_le_exp (Δpos.le.trans dist)).trans_eq (Real.exp_log (div_pos (nz false) (nz true))))
      have result := test false true ge
      dsimp only at result; rw [add_assoc] at result
      change _ ≤ score K ω true-score K ω false+τ₀ at result
      have lo : ¬coarse K < score K ω true-score K ω false := of_decide_eq_false no
      linarith only [τ.2.trans_le ((mul_le_mul_of_nonneg_right dist pos.le).trans result),le_of_not_gt lo]
  · have eq : (Fintype.card (Queries N):ℝ)/(4*(k:ℝ)*(η/2)^2) =
        ((2*(count K+1):ℕ):ℝ)/(4*(repeats K:ℝ)*(tolerance K)^2) := by
      simp only [Queries,Fintype.card_prod,Fintype.card_bool,Fintype.card_fin,k,samples,η,N,Nat.cast_mul,Nat.cast_add,Nat.cast_one,Nat.cast_ofNat]
      ring
    exact eq.le.trans (failure_budget kpos)

end
end Frodo.Security.Lattice.BDDApprox
