import SecurityProofs.Lattice.DecisionOracle.Bits
import SecurityProofs.Lattice.FiniteDecoder.Resources

/-! The public decoder submits rationally computed rows to its opaque
decision oracle. Binary noise tables and mask words use local fair bits.
The DGS oracle supplies the lattice samples. -/
namespace Frodo.Security.Lattice.BDDOpaque
open BDDApprox BDDBasisMetric BDDGridBudget BDDFiniteGaussian

/-- Rational row construction and its arithmetic operation count. -/
def renderWork (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ)
    (t : IntTapes q n m) : Input q n m (ZMod q) × ℕ :=
  let rows := fun i => rowRun q G M y s t.1 (t.2 i).1 (t.2 i).2
  ((fun i j => ((t.2 i).1 j : ZMod q), fun i => (rows i).1), ∑ i, (rows i).2)

theorem render_work (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (t : IntTapes q n m) :
    renderWork q G M y s t = (renderQ q G M y s t, m*(4*n^2+3*n+7)) := by
  simp only [renderWork, row_run q G M y s t, Finset.sum_const, Finset.card_univ,
    Fintype.card_fin, smul_eq_mul]
  rfl

def request (q G B : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (t : IntTapes q n m) :
    Option (Input q n m (ZMod q)) × ℕ :=
  if safeRows B t then
    let data := renderWork q G M y s t
    (some data.1, data.2)
  else (none,0)

theorem request_cost (q G B : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (t : IntTapes q n m) :
    (request q G B M y s t).2 ≤ m*(4*n^2+3*n+7) := by
  unfold request
  split <;> simp [render_work]

/-- A failed mask or an oversized DGS reply causes a fixed false reply. A
successful invocation submits the resulting input directly and observes one bit. -/
noncomputable def compiledOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (P : Input q n m (ZMod q) → PMF Bool) : ROracle n K := fun y i =>
  let noise := WordSampler.Binary.binaryCoins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let R := multiplier K i*r
  have pos : 0<(R:ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  maskedCall q n (maskWidth q n (K*32)) (localRows m D pos noise)
    (fun t => (request q (discretization T) B M y s t).1) P

theorem compiled_oracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (pos : 0<T.bins) (M : Bases n)
    (D : E n ≃L[ℝ] E n) {r : ℚ} (hr : 0<r) (s : ℚ) (P : Input q n m (ZMod q)→PMF Bool) :
    BDDOpaque.compiledOracle q m K B T M D hr s P=rationalOracle q m K B T M D hr s P := by
  funext y i
  have hp : 0<((multiplier K i*r:ℚ):ℝ) := by
    exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  let emit := fun t : IntTapes q n m =>
    if safeRows B t then some (renderQ q (discretization T) M y s t) else none
  have same : (fun t : IntTapes q n m => (request q (discretization T) B M y s t).1)=emit := by
    funext t
    by_cases h : safeRows B t=true <;> simp [emit,request,h,render_work]
  unfold BDDOpaque.compiledOracle rationalOracle
  rw [same]
  exact congrArg (fun noise : PMF ℤ => maskedCall q n (maskWidth q n (K*32))
    (localRows m D hp noise) emit P) (WordSampler.Binary.binary_law _ _ _ _ _ _ pos)

end Frodo.Security.Lattice.BDDOpaque
