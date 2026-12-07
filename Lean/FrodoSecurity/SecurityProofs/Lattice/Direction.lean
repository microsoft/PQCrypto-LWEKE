import SecurityProofs.Lattice.Compare
import SecurityProofs.Lattice.Empirical

/-! One decision by the hidden-center search algorithm. The two input points
and all scales are public. Each call to the LWE distinguisher gets a fresh
batch of genuine DGS/scalar-noise tapes. The test never uses the hidden
displacement, the null acceptance probability, or a noiseless oracle. -/
namespace Frodo.Security.Lattice.BDDDirection
open MeasureTheory BDDBasisMetric BDDCovariance BDDGrid
open scoped InnerProductSpace
noncomputable section
abbrev Queries (N : ℕ) := Bool × Fin (N+1)
abbrev Tape (q n m N k : ℕ) := Queries N × Fin k → BDDPublicDecision.Tapes q n m

def law (q m N k : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (s h : ℝ) :
    Measure (Tape q n m N k) :=
  BDDEmpirical.probes k (fun i : Queries N => BDDPublicDecision.sampleLaw q m D
    (mul_pos (Real.exp_pos (times N h i.2)) hr) s)

def observedSet (q : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (A : Set (Input q n m (ZMod q))) :=
  BDDPublicDecision.instanceOf q D target ⁻¹' A

theorem measurable_set (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n)
    (A : Set (Input q n m (ZMod q))) : MeasurableSet (observedSet q D target A) := by
  let Ω := BDDPublicDecision.Tapes q n m
  have obs (i : Fin m) : Measurable (fun u : Ω =>
      BDDTargetRows.publicRow q D target u.1 (u.2 i).1 (u.2 i).2) := by
    let mcoord : Ω → BDDActualRows.Row q n × IVec n := fun u => (u.1,(u.2 i).1)
    have tape : Measurable (fun u : Ω => u.2 i) := (measurable_pi_apply i).comp measurable_snd
    have mc : Measurable mcoord := measurable_fst.prodMk tape.fst
    let dot : BDDActualRows.Row q n × IVec n → ℝ := fun u =>
      ⟪D (ints u.2),target+freq D (fun j => ((u.1 j).val:ℤ))⟫_ℝ / q
    exact ((Measurable.of_discrete (f:=BDDDGSFiber.row q)).comp tape.fst).prodMk
      ((discretize_measurable q).comp (((Measurable.of_discrete (f:=dot)).comp mc).add tape.snd))
  exact ((measurable_pi_lambda fun i => (obs i).fst).prodMk
    (measurable_pi_lambda fun i => (obs i).snd)) A.toFinite.measurableSet

def scores (q N k : ℕ) (D : E n ≃L[ℝ] E n) (targets : Bool → E n)
    (A : Set (Input q n m (ZMod q))) (h : ℝ) (ω : Tape q n m N k) (b : Bool) : ℝ :=
  statistic N h fun i => BDDEmpirical.average k (b,i) (observedSet q D (targets b) A) ω

/-- A YES answer asks the outer walk to use the second public point. -/
def closer (q N k : ℕ) (D : E n ≃L[ℝ] E n) (targets : Bool → E n)
    (A : Set (Input q n m (ZMod q))) (h threshold : ℝ) (ω : Tape q n m N k) : Bool :=
  decide (threshold < scores q N k D targets A h ω true - scores q N k D targets A h ω false)

def error (T : ℝ) (m : ℕ) (κ η ε : ℝ) :=
  (1+T)*(2*(η+m*(2*ε/(1+ε)))+2*Real.exp (-T/κ))

/-- Under a forward log-distance improvement of size σ the test accepts.
If the proposed point is farther away it rejects. The failure bound covers
both decisions on one tape using exactly 2(N+1)k decision calls. -/
theorem direction (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ Δ η σ h : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (x : Bool → E n) (domain : ∀ b, ‖x b‖ ≤ BDDOHCP.radius C α q r)
    (nz : ∀ b, 0 < ‖x b‖) (sig : ∀ b, Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖x b‖^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (adv : Δ ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|)
    (N k : ℕ) (hk : 0 < k) (hh : 0 < h) (hη : 0 < η) (hσ : 0 < σ)
    (resolution : (1+horizon N h)*(2*Real.exp (-horizon N h/κ))+mesh N h m < Δ)
    (margin : 2*(mesh N h m + 2*error (horizon N h) m κ η ε) <
      σ*((Δ-mesh N h m)/(1+horizon N h))) :
    let targets := fun b => freq D z+x b
    let threshold := mesh N h m + 2*error (horizon N h) m κ η ε
    let go := closer q N k D targets A h threshold
    (law q m N k D hr (α/C) h).real {ω |
      (‖x false‖ ≤ ‖x true‖ ∧ go ω = true) ∨
      (σ ≤ Real.log (‖x false‖/‖x true‖) ∧ go ω = false)} ≤
      (2*(N+1):ℕ)/(4*(k:ℝ)*η^2) := by
  intro targets threshold go
  let μ := fun i : Queries N => BDDPublicDecision.sampleLaw q m D
    (mul_pos (Real.exp_pos (times N h i.2)) hr) (α/C)
  let events := fun i : Queries N => observedSet q D (targets i.1) A
  let a := fun ω (b : Bool) (i : Fin (N+1)) => BDDEmpirical.average k (b,i) (events (b,i)) ω
  haveI : ∀ i, IsProbabilityMeasure (μ i) := by intro i; dsimp [μ,BDDPublicDecision.sampleLaw]; infer_instance
  have est := BDDEmpirical.simultaneous hk μ events (fun i => measurable_set ..) hη
  apply le_trans (measureReal_mono (μ:=BDDEmpirical.probes k μ) (s₂:= {ω | ∃ i, η ≤ |BDDEmpirical.average k i (events i) ω-(μ i).real (events i)|}) ?_) ?_
  · intro ω bad
    by_contra! ok
    have empirical (b i) : |a ω b i-BDDCompare.trace q m D hr (α/C) (targets b) A (times N h i)| ≤ η :=
      (lt_of_not_ge (fun ex => ok ⟨(b,i),ex⟩)).le
    have test (f b : Bool) (ord : ‖x b‖ ≤ ‖x f‖) :=
      BDDCompare.distance_score q n m A hc ha hr hξ wr he he1 D smooth z (x f) (x b)
        (nz b) ord (domain f) (sig b) k1 kn km adv N hh (a ω f) (a ω b) (empirical f) (empirical b) resolution
    have t0 : 0 ≤ horizon N h := mul_nonneg (Nat.cast_nonneg N) hh.le
    have pos : 0 < (Δ-mesh N h m)/(1+horizon N h) := by
      apply div_pos _ (by linarith)
      have e : 0 ≤ (1+horizon N h)*(2*Real.exp (-horizon N h/κ)) := mul_nonneg (by linarith) (by positivity)
      linarith
    let S := scores q N k D targets A h ω
    rcases bad with ⟨ord,yes⟩|⟨dist,no⟩
    · have result := test true false ord
      have nn := mul_nonneg (Real.log_nonneg ((one_le_div (nz false)).mpr ord)) pos.le
      have hi : threshold < S true-S false := of_decide_eq_true yes
      dsimp only at result
      rw [add_assoc] at result
      change _ ≤ S false-S true+threshold at result
      linarith only [nn.trans result,hi]
    · have ge : ‖x true‖ ≤ ‖x false‖ := by
        apply (one_le_div (nz true)).mp
        exact (Real.one_le_exp (hσ.le.trans dist)).trans_eq (Real.exp_log (div_pos (nz false) (nz true)))
      have result := test false true ge
      have lo : ¬(threshold < S true-S false) := of_decide_eq_false no
      have v := mul_le_mul_of_nonneg_right dist pos.le
      dsimp only at result
      rw [add_assoc] at result
      change _ ≤ S true-S false+threshold at result
      change 2*threshold < _ at margin
      linarith only [margin.trans_le (v.trans result),le_of_not_gt lo]
  · change (BDDEmpirical.probes k μ).real _ ≤ _
    apply est.trans_eq
    simp [Queries,Fintype.card_prod]

end
end Frodo.Security.Lattice.BDDDirection
