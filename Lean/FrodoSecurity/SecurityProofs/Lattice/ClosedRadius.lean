import SecurityProofs.Lattice.FiniteDecoder.Resources
import SecurityProofs.Lattice.FiniteDecoder.Sqrt

/-! An encoded decoder also covers equality at an irrational Euclidean
radius when its square is rational. The outer shifts are rational, and the
last validation compares squared rational distances with the exact bound. -/
namespace Frodo.Security.Lattice.BDDClosedRadius
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDDescent BDDDirection BDDFullRadius BDDApprox
open BDDFiniteGaussian
open scoped ENNReal
set_option maxHeartbeats 650000

def denominator (n : ℕ) (S : ℚ) := S.den*gain n
def radicand (n : ℕ) (S : ℚ) := S.num.natAbs*S.den*(gain n)^2
def upper (n : ℕ) (S : ℚ) : ℚ := ((radicand n S).sqrt+1:ℕ)/(denominator n S:ℚ)
def innerRadius (n : ℕ) (S : ℚ) : ℚ := upper n S - upper n S/(gain n:ℚ)

/-- Cost of evaluating the only integer square root in the closed-radius
grid from the bit widths of the input fraction and dimension. -/
def rootWidth (w b : ℕ) := w+w+(7+(b+b))+(7+(b+b))

theorem grid_root_bits (n : ℕ) (S : ℚ) (w b : ℕ)
    (num : S.num.natAbs≤2^w) (den : S.den≤2^w) (dim : n≤2^b) :
    let s := BDDApprox.rootBits (rootWidth w b+1) (radicand n S)
    ((s.1+1:ℕ)/(denominator n S:ℚ))=upper n S ∧ s.2 ≤ 100*(rootWidth w b+2)^3 := by
  have size : gain n ≤ 2^(7+(b+b)) := by
    rw [pow_add,pow_add]
    change 128*n^2 ≤ 128*(2^b*2^b)
    rw [sq]
    exact Nat.mul_le_mul_left _ (Nat.mul_le_mul dim dim)
  have bound : radicand n S ≤ 2^(rootWidth w b) := by
    unfold radicand rootWidth
    rw [sq, pow_add, pow_add (2:ℕ) (w+w) (7+(b+b)), pow_add (2:ℕ) w w]
    calc
      _ ≤ (2^w*2^w)*(2^(7+(b+b))*2^(7+(b+b))) :=
        Nat.mul_le_mul (Nat.mul_le_mul num den) (Nat.mul_le_mul size size)
      _ = _ := by ac_rfl
  obtain ⟨value,cost⟩ := BDDApprox.encoded_root _ _ bound
  exact ⟨by unfold upper;rw [value],cost⟩

theorem grid (hn : 0<n) {S : ℚ} {R : ℝ} (rad : (S:ℝ)=R^2) (pos : 0<R) :
    0 < innerRadius n S ∧ (innerRadius n S:ℝ) ≤ R ∧ R ≤ (upper n S:ℝ) ∧
      (upper n S:ℝ)-2*h n (upper n S) ≤ innerRadius n S := by
  let G : ℝ := gain n
  let D : ℝ := S.den
  let U : ℝ := (radicand n S).sqrt
  have gp : 1<G := by dsimp [G,gain];exact_mod_cast (show 1<128*n^2 by nlinarith [Nat.one_le_pow 2 n hn])
  have gd : 0<G := zero_lt_one.trans gp
  have dp : 0<D := by dsimp [D]; exact_mod_cast S.den_pos
  have d1 : 1≤D := by dsimp [D];exact_mod_cast S.den_pos
  have sr : 0<S := by exact_mod_cast (rad ▸ sq_pos_of_pos pos : 0<(S:ℝ))
  have nump : 0<S.num := Rat.num_pos.mpr sr
  have nn : ((S.num.natAbs:ℕ):ℝ)=(S.num:ℝ) := by
    rw [←Int.cast_natCast,Int.natCast_natAbs,abs_of_pos nump]
  have nd : (S.num:ℝ)=R^2*D := by
    have f : (S.num:ℝ)/D = (S:ℝ) := by dsimp [D];exact_mod_cast Rat.num_div_den S
    exact (div_eq_iff dp.ne').mp (f.trans rad)
  have num1 : (1:ℝ)≤(S.num:ℝ) := by exact_mod_cast nump
  have rd : 1≤R*D := by nlinarith [mul_nonneg (sq_nonneg R) (show 0≤D*(D-1) from mul_nonneg dp.le (sub_nonneg.mpr d1)),mul_nonneg pos.le dp.le]
  have radic : (radicand n S:ℝ)=(R*D*G)^2 := by dsimp [radicand,D,G];push_cast;rw [nn,nd];dsimp [D];ring
  have z : 0≤U := Nat.cast_nonneg _
  have lo : U≤R*D*G := by
    have e : U^2≤(radicand n S:ℝ) := by dsimp [U];exact_mod_cast Nat.sqrt_le' (radicand n S)
    rw [radic] at e
    exact (sq_le_sq₀ z (by positivity)).mp e
  have hi : R*D*G≤U+1 := by
    have e : (radicand n S:ℝ)<(U+1)^2 := by dsimp [U];exact_mod_cast Nat.lt_succ_sqrt' (radicand n S)
    rw [radic] at e
    exact ((sq_lt_sq₀ (by positivity) (by positivity)).mp e).le
  have up : (upper n S:ℝ)=(U+1)/(D*G) := by simp [upper,denominator,U,D,G]
  have ed : R≤(upper n S:ℝ) := by rw [up];apply (le_div_iff₀ (mul_pos dp gd)).mpr; nlinarith only [hi]
  have up0 : 0<(upper n S:ℝ) := pos.trans_le ed
  have subeq : (innerRadius n S:ℝ) = (upper n S:ℝ)-(upper n S:ℝ)/G := by simp [innerRadius,G]
  have inner0 : 0<(innerRadius n S:ℝ) := by rw [subeq];apply sub_pos.mpr;exact div_lt_self up0 gp
  refine ⟨by exact_mod_cast inner0,?_,ed,?_⟩
  · rw [subeq]
    have e : (upper n S:ℝ)≤R+1/(D*G) := by
      rw [up];apply (div_le_iff₀ (mul_pos dp gd)).mpr
      rw [add_mul,one_div,inv_mul_cancel₀ (mul_pos dp gd).ne'];nlinarith only [lo]
    have ds : 1/(D*G)≤R/G := by
      apply (div_le_div_iff₀ (mul_pos dp gd) gd).mpr
      nlinarith only [mul_le_mul_of_nonneg_right rd gd.le]
    linarith only [e,ds,div_le_div_of_nonneg_right ed gd.le]
  · rw [subeq];change _-2*((upper n S:ℝ)/G) ≤ _
    linarith [div_nonneg up0.le gd.le]

def valid (M : Bases n) (x : RationalPoint n) (S : ℚ) (k : IVec n) : Bool :=
  decide ((∑ i,(x i-mulQ M.primal (vecQ k) i)^2) ≤ S)

def select (M : Bases n) (x : RationalPoint n) (S : ℚ) (candidates : Seeds n → IVec n) : IVec n :=
  (((ordered (Seeds n)).find? (fun i => valid M x S (candidates i))).map candidates).getD 0

theorem valid_exact (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D) (x : RationalPoint n)
    {S : ℚ} {R : ℝ} (hr : 0<R) (rad : (S:ℝ)=R^2) (k : IVec n) :
    valid M x S k = decide (‖point x-freq D k‖≤R) := by
  unfold valid
  apply decide_eq_decide.mpr
  have eq : ((∑ i,(x i-mulQ M.primal (vecQ k) i)^2:ℚ):ℝ)=‖point x-freq D k‖^2 := by
    rw [←ok.primal,PiLp.norm_sq_eq_of_L2];push_cast;simp only [Real.norm_eq_abs,sq_abs];rfl
  rw [←sq_le_sq₀ (norm_nonneg _) hr.le,←eq,←rad];norm_cast

noncomputable section
open private BDDFullRadius.firstValid_eq from SecurityProofs.Lattice.FullRadius

theorem seeds {D : E n ≃L[ℝ] E n} (z : IVec n) (x : RationalPoint n) {S : ℚ} {R : ℝ}
    (hn : 0<n) (rad : (S:ℝ)=R^2) (pos : 0<R) (cap : ‖point x-freq D z‖≤R) :
    ∃ i : Seeds n, ‖point (seedQ x (upper n S) i)-freq D z‖ ≤ (innerRadius n S:ℝ) := by
  obtain ⟨_,_,up,slack⟩ := grid hn rad pos
  obtain ⟨i,hi⟩ := BDDDescent.start hn _ (pos.trans_le up) (cap.trans up)
  refine ⟨i,?_⟩
  rw [seedQ_correct]
  have same : seedPoint (point x-freq D z) (upper n S) i = seedPoint (point x) (upper n S) i-freq D z := by
    cases i with
    | none => rfl
    | some i => dsimp [seedPoint,shifted];abel
  exact (same ▸ hi).trans slack

/-- Validating against the exact squared radius recovers the true point if
any one shifted instance succeeds. Other outputs can be arbitrary. -/
theorem outer_risk {Ω : Type} [MeasurableSpace Ω] (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (z : IVec n) (x : RationalPoint n) {S : ℚ} {R sep : ℝ} (rad : (S:ℝ)=R^2) (pos : 0<R)
    (cap : ‖point x-freq D z‖≤R) (separation : ∀ w, w≠z → sep ≤dist (freq D z) (freq D w)) (half : R<sep/2)
    (μ : Seeds n → Measure Ω) [∀i,IsProbabilityMeasure (μ i)] (out : Seeds n → Ω → IVec n)
    (i : Seeds n) {e : ℝ} (good : (μ i).real {v | out i v≠z} ≤ e) :
    (Measure.pi μ).real {ys | select M x S (fun j => out j (ys j)) ≠ z} ≤ e := by
  let B := {v | out i v≠z}
  have coord := BDDEmpirical.coordinate μ i
  have obs := Measure.le_map_apply (μ:=Measure.pi μ) coord.measurable.aemeasurable B
  rw [coord.map_eq] at obs
  apply (measureReal_mono (μ:=Measure.pi μ) (s₂:=(Function.eval i) ⁻¹' B) ?_).trans
    ((ENNReal.toReal_mono (measure_ne_top _ _) obs).trans good)
  intro ys fail
  by_contra! success
  apply fail
  let f := fun j => out j (ys j)
  have e : select M x S f = firstValid D (point x) R f := by
    unfold select firstValid; simp only [valid_exact M ok x pos rad]
  rw [show select M x S (fun j => out j (ys j))=select M x S f from rfl,e]
  apply BDDFullRadius.firstValid_eq D z (point x) cap _ f i (by simpa [f,B] using success)
  intro w hw
  by_contra no
  have dd := dist_triangle (freq D z) (point x) (freq D w)
  rw [dist_comm (freq D z) (point x),dist_eq_norm (point x) (freq D z),dist_eq_norm (point x) (freq D w)] at dd
  linarith [separation w no]

end
end Frodo.Security.Lattice.BDDClosedRadius
