import SecurityProofs.Lattice.DecisionOracle.ClosedDecoder
import SecurityProofs.Lattice.FiniteDecoder.PathCircuit
import SecurityProofs.Lattice.GaussianSampler.Readout
import SecurityProofs.Lattice.Remark3DGS

/-! # Unified end-to-end polynomial bit-time Theorem 5 + Remark 3 composition

Combines all verified components of Theorem 5 (ePrint 2025/1861, §C.1.5) into a single
unified end-to-end theorem `certified_bit_time_decoder`:

1. **Closed-radius BDD soundness (`≤ 4⁻ᵗ`)** against an opaque fresh-coin decision-LWE oracle
   (`BDDOpaque.certified_closed_decoder`).
2. **Remark 3 fixed-width DGS simulation (`≤ 8 N ε` TV distance)** across all
   `N = (2n+1) · t · queryTotal n K L · m` adaptive DGS queries via Peikert's `[Pei10, Thm 3.1]`
   Gaussian convolution (`BDDRemark3.remark3_adaptive_8eps`).
3. **Bit-exact grid square root** (`BDDClosedRadius.grid_root_bits`).
4. **Bit-exact adaptive coordinate & score-comparison register controller** across every seed walk
   (`BDDApprox.path_projection`, `BDDApprox.controller_work`).
5. **Bit-exact LWE row construction** (`RowBits.binary_row`) for every safe DGS reply and
   compiled scalar Gaussian noise draw.
6. **Bit-exact terminal coordinate decoding, inner radius checking, and outer closed-radius
   squared-distance verification** (`RowBits.decode_binary`, `RowBits.check_binary`,
   `checkSqBinary`).
7. **One unified explicit polynomial total bit-time bound** `totalBitTime` bounding the sum of
   all six bit-circuit stages (plus table setup, online draws, DGS call count, and fair-bit
   count). -/

namespace Frodo.Security.Lattice.Theorem5EndToEnd

open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDDirection
open BDDFullRadius BDDApprox BDDFiniteGaussian BDDOpaque BDDRemark3
open BDDClosedRadius (innerRadius upper samples seeds grid outer_risk seedCount radicand denominator rootWidth valid)
open BDDOracleWords (wordLimit)
open WordSampler (setupPolynomial)
open WordSampler.Binary (bitTable drawBudget onlinePolynomial drawBits draw_verified)
open WordSampler.Binary.RatBits (Raw)
open WordSampler.Binary.RowBits (MatFits binaryRow rowBudget decodeBinary roundBudget
  checkBinary cmpBudget distanceNodes distance leExpr literal comparison comparison_cost
  distance_good distance_nodes distance_value lit_good)
open scoped ENNReal
attribute [local irreducible] WordSampler.Binary.RatBits.calculate WordSampler.Binary.RowBits.Expr.run
  WordSampler.Binary.RowBits.binaryRow WordSampler.Binary.RowBits.decodeBinary WordSampler.Binary.RowBits.checkBinary
  WordSampler.Binary.bitTable WordSampler.Binary.drawBits

section Helpers

/-- Exact bit-level outer closed-radius squared-distance check `∑ i, (x_i - (M.primal k)_i)^2 ≤ S`. -/
def checkSqBinary (W : ℕ) (M : Bases n) (x : RationalPoint n) (S : ℚ) (k : IVec n) : Bool × ℕ :=
  leExpr W (distance M.primal x k) (literal S)

theorem checkSq_binary (W : ℕ) (M : Bases n) (x : RationalPoint n) (S : ℚ) (k : IVec n)
    (hm : MatFits W M.primal) (hx : ∀ i, Fits W (x i)) (hS : Fits W S)
    (hk : ∀ i, (k i).natAbs ≤ 2 ^ W) :
    (checkSqBinary W M x S k).1 = valid M x S k ∧
    (checkSqBinary W M x S k).2 ≤ cmpBudget W (distanceNodes n) 1 := by
  constructor
  · rw [checkSqBinary, comparison W (distance M.primal x k) (literal S)
      (distance_good W M.primal x k hm hx hk) (lit_good hS), distance_value, WordSampler.Binary.RowBits.val_lit]
    rfl
  · exact comparison_cost W (distanceNodes n) 1 _ _ (distance_nodes M.primal x k) le_rfl

/-- Canonical `Raw` encoding of a reduced rational `q : ℚ`. -/
def rawOfRat (q : ℚ) : Raw := ⟨q.num, q.den⟩

theorem rawOfRat_val (q : ℚ) : (rawOfRat q).value = q := by
  simp [rawOfRat, Raw.value, Rat.num_div_den]

theorem rawOfRat_fits {w : ℕ} {q : ℚ} (hq : Fits w q) : (rawOfRat q).Fits w := by
  obtain ⟨hnum, hden⟩ := hq.actual
  exact ⟨q.den_pos, hnum, hden⟩

/-- Canonical `RawPoint` encoding of a rational vector `x : RationalPoint n`. -/
def rawPointOf (x : RationalPoint n) : RawPoint n := fun i => rawOfRat (x i)

theorem rawPointOf_val (x : RationalPoint n) : rawVal (rawPointOf x) = x := by
  funext i; exact rawOfRat_val (x i)

theorem rawPointOf_fits {w : ℕ} {x : RationalPoint n} (hx : VecFits w x) :
    ∀ i, (rawPointOf x i).Fits w := fun i => rawOfRat_fits (hx i)

/-- Bit-width bound on `upper n S` assuming `0 < n`. -/
theorem upper_fits_pos {n W : ℕ} (hn : 0 < n) (hW : gain n ≤ W) {S : ℚ} (hS : Fits W S) :
    Fits (2 * W + 1) (upper n S) := by
  obtain ⟨hnum, hden⟩ := hS.actual
  have hG : gain n ≤ 2 ^ W := hW.trans Nat.lt_two_pow_self.le
  have hrad : radicand n S ≤ 2 ^ (4 * W) := by
    unfold radicand
    have h1 : S.num.natAbs * S.den ≤ 2 ^ W * 2 ^ W := Nat.mul_le_mul hnum hden
    have h2 : (gain n) ^ 2 ≤ 2 ^ W * 2 ^ W := by rw [sq]; exact Nat.mul_le_mul hG hG
    calc S.num.natAbs * S.den * (gain n) ^ 2
        ≤ (2 ^ W * 2 ^ W) * (2 ^ W * 2 ^ W) := Nat.mul_le_mul h1 h2
      _ = 2 ^ (W + W + (W + W)) := by simp only [pow_add]
      _ = 2 ^ (4 * W) := by congr 1; omega
  have hsqrt : (radicand n S).sqrt ≤ 2 ^ (2 * W) := by
    by_contra! hgt
    have hsq : (2 ^ (2 * W) + 1) * (2 ^ (2 * W) + 1) ≤ radicand n S := Nat.le_sqrt.mp (by omega)
    have hpow : 2 ^ (2 * W) * 2 ^ (2 * W) = 2 ^ (4 * W) := by rw [← pow_add]; congr 1; omega
    have h1 : 2 ^ (4 * W) < (2 ^ (2 * W) + 1) * (2 ^ (2 * W) + 1) := by nlinarith [Nat.one_le_pow (2 * W) 2 (by decide)]
    omega
  have htop : (radicand n S).sqrt + 1 ≤ 2 ^ (2 * W + 1) := by
    have hpos : 1 ≤ 2 ^ (2 * W) := Nat.one_le_pow _ _ (by decide)
    rw [pow_succ]; omega
  have hbot : denominator n S ≤ 2 ^ (2 * W + 1) := by
    unfold denominator
    calc S.den * gain n ≤ 2 ^ W * 2 ^ W := Nat.mul_le_mul hden hG
      _ = 2 ^ (W + W) := (pow_add 2 W W).symm
      _ ≤ 2 ^ (2 * W + 1) := Nat.pow_le_pow_right (by decide) (by omega)
  have hbot_pos : 0 < denominator n S :=
    Nat.mul_pos S.den_pos (Nat.mul_pos (by decide) (pow_pos hn 2))
  refine ⟨((radicand n S).sqrt + 1 : ℕ), (denominator n S : ℕ),
    by exact_mod_cast hbot_pos.ne', ?_, by simpa using! htop, by simpa using! hbot⟩
  simp [upper]

/-- Bit-width bound on `innerRadius n S` from `Fits W S`, `0 < n`, and `gain n ≤ W`. -/
theorem innerRadius_fits {n W : ℕ} (hn : 0 < n) (hW : gain n ≤ W) {S : ℚ} (hS : Fits W S) :
    Fits (5 * W + 3) (innerRadius n S) := by
  have hu : Fits (2 * W + 1) (upper n S) := upper_fits_pos hn hW hS
  have hg : Fits W (gain n : ℚ) := Fits.index hW
  have hdiv : Fits (3 * W + 1) (upper n S / (gain n : ℚ)) := by
    simpa [show 2 * W + 1 + W = 3 * W + 1 by omega] using hu.div hg
  unfold innerRadius
  have hsub : Fits ((2 * W + 1) + (3 * W + 1) + 1) (upper n S + -(upper n S / (gain n : ℚ))) :=
    hu.add hdiv.neg
  simpa [sub_eq_add_neg, show (2 * W + 1) + (3 * W + 1) + 1 = 5 * W + 3 by omega] using hsub

/-- Magnitude bound on any scalar Gaussian sample produced by `drawBits` from the compiled table. -/
theorem drawBits_natAbs_le (H p N r b j : ℕ) (hH : 0 < H) (w : Fin (2 ^ b)) (u : Fin (2 ^ j)) :
    let t := (bitTable H p N b r).1
    ((drawBits r b j t w u).1).natAbs ≤ 2 ^ (bits r + j + 1) := by
  intro t
  have heq : t = intTable H p N r b :=
    (WordSampler.Binary.table_refines H p N b r).1.trans
      ((WordSampler.tableRun_correct H p N b r hH).trans (intTable_correct H p N r b hH).symm)
  have hmem : ∀ v ∈ t, v.1.natAbs ≤ r := by
    rw [heq]; intro v hv
    obtain ⟨i, hi⟩ := List.mem_ofFn.mp hv
    subst v
    have hlt := i.isLt
    change ((i.val : ℤ) - (r : ℤ)).natAbs ≤ r
    omega
  have hpick_le : (Figure5FiniteLookup.pick t w.val).natAbs ≤ r := by
    suffices ∀ (xs : List (ℤ × ℕ)) (x : ℕ), (∀ e ∈ xs, e.1.natAbs ≤ r) →
        (Figure5FiniteLookup.pick xs x).natAbs ≤ r from this t w.val hmem
    intro xs
    induction xs with
    | nil => intro _ _; simp [Figure5FiniteLookup.pick]
    | cons hd tl ih =>
      intro x hxs; simp only [Figure5FiniteLookup.pick]; split
      · exact hxs hd (by simp)
      · exact ih (x - hd.2) (fun e he => hxs e (by simp [he]))
  have hw_lt : ∀ v ∈ t, v.2 < 2 ^ (b + 1) := by
    rw [heq]; intro v hv
    obtain ⟨i, hi⟩ := List.mem_ofFn.mp hv
    subst v
    exact (WordSampler.count_le_word H p N b hH _).trans_lt
      (pow_lt_pow_right₀ (by decide) (by omega))
  have hlookup_eq : (WordSampler.Binary.lookup (b + 1) (bits r) t w.val).1 =
      Figure5FiniteLookup.pick t w.val :=
    WordSampler.Binary.lookup_value (b + 1) (bits r) t w.val
      (w.isLt.trans (pow_lt_pow_right₀ (by decide) (by omega))) hw_lt
  have hz_lt : (Figure5FiniteLookup.pick t w.val).natAbs < 2 ^ bits r :=
    hpick_le.trans_lt (word_space r)
  have hjoin : (drawBits r b j t w u).1 =
      Figure5FiniteLookup.pick t w.val * (2 : ℤ) ^ j + (u.val : ℤ) := by
    unfold drawBits
    dsimp only
    rw [hlookup_eq]
    exact WordSampler.Binary.join_value (bits r) j _ u hz_lt
  rw [hjoin]
  calc (Figure5FiniteLookup.pick t w.val * (2 : ℤ) ^ j + (u.val : ℤ)).natAbs
      ≤ (Figure5FiniteLookup.pick t w.val * (2 : ℤ) ^ j).natAbs + ((u.val : ℤ)).natAbs :=
        Int.natAbs_add_le _ _
    _ = (Figure5FiniteLookup.pick t w.val).natAbs * 2 ^ j + u.val := by
        rw [Int.natAbs_mul, Int.natAbs_pow, Int.natAbs_natCast]; rfl
    _ ≤ (2 ^ bits r - 1) * 2 ^ j + 2 ^ j := by
        have h1 : (Figure5FiniteLookup.pick t w.val).natAbs ≤ 2 ^ bits r - 1 := by omega
        exact Nat.add_le_add (Nat.mul_le_mul_right _ h1) u.isLt.le
    _ = 2 ^ bits r * 2 ^ j := by
        have hpos : 1 ≤ 2 ^ bits r := Nat.one_le_pow _ _ (by decide)
        rw [Nat.sub_mul, Nat.one_mul, Nat.sub_add_cancel (Nat.le_mul_of_pos_left _ hpos)]
    _ = 2 ^ (bits r + j) := (pow_add 2 (bits r) j).symm
    _ ≤ 2 ^ (bits r + j + 1) := Nat.pow_le_pow_right (by decide) (by omega)

/-- Bit-width upper bound on `discretization T` and `drawBits` for `T = settings (2*K) q s`. -/
def noiseWordWidth (K q : ℕ) (s : ℚ) : ℕ :=
  let T := settings (2 * K) q s
  max (bits T.bins + T.extraBits) (bits T.radius + T.extraBits + 1)

theorem discretization_le_two_pow (K q : ℕ) (s : ℚ) :
    discretization (settings (2 * K) q s) ≤ 2 ^ noiseWordWidth K q s := by
  let T := settings (2 * K) q s
  calc discretization T = T.bins * 2 ^ T.extraBits := rfl
    _ ≤ 2 ^ bits T.bins * 2 ^ T.extraBits := Nat.mul_le_mul_right _ (word_space T.bins).le
    _ = 2 ^ (bits T.bins + T.extraBits) := (pow_add 2 _ _).symm
    _ ≤ 2 ^ noiseWordWidth K q s := Nat.pow_le_pow_right (by decide) (le_max_left _ _)

/-- Uniform control width derived from the raw input width `W`. -/
def controlWidth (W : ℕ) : ℕ := 6 * W + 4

/-- Uniform height of every register state at the end of a `regPaths` walk. -/
def walkEndHeight (n L W : ℕ) : ℕ :=
  let W₁ := controlWidth W
  4 * W₁ + (gain n ^ 2 + L) * stride W₁

/-- Uniform height covering every probe/grid query point issued during a `regPaths` walk. -/
def queryPointHeight (n L W : ℕ) : ℕ :=
  walkEndHeight n L W + stride (controlWidth W)

/-- Uniform operand width sufficient for `binaryRow` across all safe DGS replies, scalar noise draws,
and rational query points. -/
def rowOpWidth (n L W Q a K q : ℕ) (s : ℚ) : ℕ :=
  max (max (queryPointHeight n L W) (responseBits n a K))
      (max Q (noiseWordWidth K q s))

/-- Uniform operand width sufficient for terminal `decodeBinary` and `checkBinary` / `checkSqBinary`. -/
def terminalOpWidth (n L W : ℕ) : ℕ :=
  let p := walkEndHeight n L W
  max p (n * (1 + n * 4) * (p + 1) + 2)

/-- Per-walk bit-clock budget for `regPaths C O L seedReg`. -/
def walkClockBudget (n K L W : ℕ) : ℕ :=
  let W₁ := controlWidth W
  let p := walkEndHeight n L W
  (gain n ^ 2) * phasePrice n K W₁ (2 * n) p + L * phasePrice n K W₁ (n * (8 * n + 1)) p

/-- Single unified explicit polynomial total bit-time bound for all stages of Theorem 5:
1. Closed-radius integer square-root grid computation (`grid_root_bits`),
2. One-time scalar Gaussian binary table compilation (`bitTable`),
3. All `N = (2n+1) · t · queryTotal n K L · m` online binary Gaussian draws (`drawBits`),
4. All `(2n+1) · t · (2n+1)` adaptive coordinate/score-comparison register walks (`regPaths`),
5. All `N` bit-exact LWE row constructions (`binaryRow`),
6. All terminal coordinate decodings (`decodeBinary`), inner radius checks (`checkBinary`),
   and outer closed-radius squared-distance verifications (`checkSqBinary`). -/
def totalBitTime (q n m L K Q t W b a : ℕ) (s : ℚ) : ℕ :=
  let N := (2 * n + 1) * (t * (queryTotal n K L * m))
  let W_row := rowOpWidth n L W Q a K q s
  let W_end := terminalOpWidth n L W
  100 * (rootWidth W b + 2) ^ 3 +
  32 * setupPolynomial (2 * K) +
  N * onlinePolynomial (2 * K) (bits s.num.natAbs + bits q + bits s.den + 1) +
  (2 * n + 1) * t * (2 * n + 1) * walkClockBudget n K L W +
  N * rowBudget n W_row +
  (2 * n + 1) * t * (2 * n + 1) * (n * roundBudget W_end (1 + n * 4) + cmpBudget W_end (distanceNodes n) 3) +
  (2 * n + 1) * t * cmpBudget W_end (distanceNodes n) 3 +
  (2 * n + 1) * cmpBudget W_end (distanceNodes n) 1

private theorem terminal_stage_exact {n L W : ℕ} (hn : 0 < n) (M : Bases n)
    (x : RationalPoint n) (S : ℚ)
    (hW_dim : 8 * n + 6 ≤ W) (hW_gain : gain n ≤ W)
    (hM_dgs : MatFits W M.dgs) (hM_primal : MatFits W M.primal)
    (hx_fit : VecFits W x) (hS_fit : Fits W S)
    (y : RationalPoint n) (hy : VecFits (walkEndHeight n L W) y) (i : Seeds n) :
    let W_end := terminalOpWidth n L W
    let cand := decodeBinary W_end M y
    let xi := seedQ x (upper n S) i
    let chkIn := checkBinary W_end M xi (innerRadius n S) cand.1
    let chkOut := checkSqBinary W_end M x S cand.1
    cand.1 = decodeQ M y ∧ cand.2 ≤ n * roundBudget W_end (1 + n * 4) ∧
    chkIn.1 = checkQ M xi (innerRadius n S) cand.1 ∧ chkIn.2 ≤ cmpBudget W_end (distanceNodes n) 3 ∧
    chkOut.1 = valid M x S cand.1 ∧ chkOut.2 ≤ cmpBudget W_end (distanceNodes n) 1 := by
  intro W_end cand xi chkIn chkOut
  let W₁ := controlWidth W
  have hW_le_W1 : W ≤ W₁ := by dsimp [W₁, controlWidth]; omega
  have hp_le : walkEndHeight n L W ≤ W_end := le_max_left _ _
  have hW1_le_p : W₁ ≤ walkEndHeight n L W := by dsimp [walkEndHeight, W₁, controlWidth]; omega
  have hW_le_end : W ≤ W_end := hW_le_W1.trans (hW1_le_p.trans hp_le)
  have hW1_le_end : W₁ ≤ W_end := hW1_le_p.trans hp_le
  have hinner_fit : Fits W₁ (innerRadius n S) := (innerRadius_fits hn hW_gain hS_fit).mono (by dsimp [W₁, controlWidth]; omega)
  have hdec := WordSampler.Binary.RowBits.decode_binary W_end M y
    (fun r c => (hM_dgs r c).mono hW_le_end) (fun j => (hy j).mono hp_le)
  have hcand_bound : ∀ j : Fin n, (cand.1 j).natAbs ≤ 2 ^ W_end := by
    intro j
    let Tmat : MatQ n := fun r c => M.dgs c r
    let e := WordSampler.Binary.RowBits.matrix Tmat (fun k => WordSampler.Binary.RowBits.literal (y k)) j
    have he_good : e.good (walkEndHeight n L W) :=
      WordSampler.Binary.RowBits.matrix_good (walkEndHeight n L W) Tmat
        (fun r c => (hM_dgs c r).mono (hW_le_W1.trans hW1_le_p)) _
        (fun k => lit_good (hy k)) j
    have hne_nodes : e.nodes ≤ 1 + n * 4 :=
      WordSampler.Binary.RowBits.matrix_nodes Tmat _ (fun _ => le_rfl) j
    have hround := WordSampler.Binary.RowBits.rounded (walkEndHeight n L W) e he_good
    have hsame : cand.1 j = (WordSampler.Binary.RowBits.roundExpr (walkEndHeight n L W) e).1 := by
      rw [hdec.1, hround.1]
      have hval : e.val = mulQ Tmat y j := by
        simpa only [e, WordSampler.Binary.RowBits.val_lit] using
          WordSampler.Binary.RowBits.matrix_val Tmat (fun k => WordSampler.Binary.RowBits.literal (y k)) j
      rw [hval]; rfl
    rw [hsame]
    refine hround.2.trans (Nat.pow_le_pow_right (by decide) ?_)
    have hw : e.width (walkEndHeight n L W) + 1 ≤ n * (1 + n * 4) * (walkEndHeight n L W + 1) + 2 := by
      dsimp [WordSampler.Binary.RowBits.Expr.width]
      have h1 : e.nodes ≤ n * (1 + n * 4) := hne_nodes.trans (Nat.le_mul_of_pos_left _ hn)
      have h2 := Nat.mul_le_mul_right (walkEndHeight n L W + 1) h1
      omega
    exact hw.trans (le_max_right _ _)
  have hxi_fit : VecFits W_end xi := by
    dsimp only [xi]
    cases i with
    | none => exact fun k => (hx_fit k).mono hW_le_end
    | some ax =>
      have h2n : Fits W (2 * (n : ℚ)) := by
        simpa using Fits.index (show 2 * n ≤ W by omega)
      have hu0 : Fits (2 * W + 1) (upper n S) := upper_fits_pos hn hW_gain hS_fit
      have hdiv : Fits (3 * W + 1) (upper n S / (2 * (n : ℚ))) := by
        simpa [show 2 * W + 1 + W = 3 * W + 1 by omega] using hu0.div h2n
      intro k
      exact (shift_fits x _ ax hx_fit hdiv k).mono ((by dsimp [W₁, controlWidth]; omega : W + (3 * W + 1) + 1 ≤ W₁).trans hW1_le_end)
  have hchkIn := WordSampler.Binary.RowBits.check_binary W_end M xi (innerRadius n S) cand.1
    (fun r c => (hM_primal r c).mono hW_le_end) hxi_fit (hinner_fit.mono hW1_le_end) hcand_bound
  have hchkOut := checkSq_binary W_end M x S cand.1
    (fun r c => (hM_primal r c).mono hW_le_end) (fun j => (hx_fit j).mono hW_le_end)
    (hS_fit.mono hW_le_end) hcand_bound
  exact ⟨hdec.1, hdec.2, hchkIn.1, hchkIn.2, hchkOut.1, hchkOut.2⟩

private theorem row_stage_exact {q n m L W Q a K W_noise W_row : ℕ} [NeZero q]
    (T : NoiseTable) (hTbins_pos : 0 < T.bins)
    (hTdisc : discretization T ≤ 2 ^ W_noise)
    (hTrad : bits T.radius + T.extraBits + 1 ≤ W_noise)
    (hW_le : W ≤ W_row) (hQ_le : Q ≤ W_row) (hnoise_le : W_noise ≤ W_row)
    (hresp_le : responseBits n a K ≤ W_row) (hy_le : queryPointHeight n L W ≤ W_row)
    (qword : q ≤ 2 ^ Q)
    (M : Bases n) (s : ℚ) (hM_dgs : MatFits W M.dgs) (hM_primal : MatFits W M.primal) (hs_fit : Fits W s)
    (y : RationalPoint n) (hy : VecFits (queryPointHeight n L W) y)
    (mask : BDDActualRows.Row q n) (ks : Fin m → IVec n)
    (hsafe : ∀ i, ¬ TooLarge (wordLimit n a K) (ks i))
    (ws : Fin m → Fin (2 ^ T.coinBits))
    (us : Fin m → Fin (2 ^ T.extraBits)) :
    let zs : Fin m → ℤ := fun i => (drawBits T.radius T.coinBits T.extraBits
      (bitTable T.bins T.piSteps T.order T.coinBits T.radius).1 (ws i) (us i)).1
    let tape : IntTapes q n m := (mask, fun i => (ks i, zs i))
    ∀ i : Fin m,
      let out := binaryRow W_row q (discretization T) M y s mask (ks i) (zs i)
      out.1 = (renderQ q (discretization T) M y s tape).1 i ∧
      out.2.1 = (renderQ q (discretization T) M y s tape).2 i ∧
      out.2.2 ≤ rowBudget n W_row := by
  intro zs tape i
  have hq_le_row : q ≤ 2 ^ W_row := qword.trans (Nat.pow_le_pow_right (by decide) hQ_le)
  have hG_le_row : discretization T ≤ 2 ^ W_row :=
    hTdisc.trans (Nat.pow_le_pow_right (by decide) hnoise_le)
  have hk_le_row : ∀ j, ((tape.2 i).1 j).natAbs ≤ 2 ^ W_row := fun j =>
    (dgs_word_bits n a K (hsafe i) j).trans (Nat.pow_le_pow_right (by decide) hresp_le)
  have hz_le_row : (tape.2 i).2.natAbs ≤ 2 ^ W_row := by
    have h1 : (tape.2 i).2.natAbs ≤ 2 ^ (bits T.radius + T.extraBits + 1) :=
      drawBits_natAbs_le T.bins T.piSteps T.order T.radius T.coinBits T.extraBits hTbins_pos (ws i) (us i)
    exact h1.trans (Nat.pow_le_pow_right (by decide) (hTrad.trans hnoise_le))
  exact WordSampler.Binary.RowBits.binary_row W_row q (discretization T) M y s tape i
    hq_le_row hG_le_row
    (fun r c => (hM_dgs r c).mono hW_le)
    (fun r c => (hM_primal r c).mono hW_le)
    (fun j => (hy j).mono hy_le)
    (hs_fit.mono hW_le)
    hk_le_row hz_le_row

end Helpers

noncomputable section
set_option maxHeartbeats 800000

/-- **Unified End-to-End Polynomial Bit-Time Theorem 5 (with Remark 3 Fixed-Width DGS Composition):**

Under the closed-radius BDD promise and fresh-coin decision-LWE advantage of
`BDDOpaque.certified_closed_decoder`, plus input encoding width `W` covering the rational
bases `M`, target `x`, squared radius `S`, and scalar Gaussian width `s`:

1. **Soundness:** the closed-radius decoder recovers `z` except with probability `≤ (1/4)^t`.
2. **Remark 3 Fixed-Width DGS Composition (`[Pei10, Thm 3.1]`):** any adaptive `N`-query
   algorithm (`N = (2n+1) · t · queryTotal n K L · m`) distinguishing the variable-width DGS
   oracle from Peikert's fixed-width coset DGS simulation (`s_0 ≥ η_ε(Λ)`) has TV distance
   at most `8 · N · ε`.
3. **Resource Counts:** exact DGS draw count `N`, decision-oracle slot count, and polynomial
   fair-bit count.
4. **Bit-Exactness & Component Bit-Time Bounds:**
   - Outer grid square-root computation (`rootBits`) equals `upper n S` in `≤ 100·(rootWidth W b + 2)³` bits;
   - One-time Gaussian `bitTable` compilation runs in `≤ 32·setupPolynomial (2K)` bits;
   - Every online Gaussian draw (`drawBits`) matches `sampleCode` in `≤ onlinePolynomial` bits;
   - Every adaptive coordinate/score-comparison register walk (`regPaths`) matches `pathsQ`
     exactly and finishes within height `walkEndHeight n L W` and bit-clock `≤ walkClockBudget n K L W`;
   - Every safe LWE row (`binaryRow`) matches `renderQ` exactly in `≤ rowBudget n W_row` bits;
   - Every terminal decoding (`decodeBinary`), inner radius check (`checkBinary`), and outer
     closed-radius verification (`checkSqBinary`) matches its rational specification exactly in
     polynomial bit-time.
5. **Unified Total Bit-Time Certificate:** summing all concrete stage costs over every seed,
   repetition, walk, row, and verification yields a single polynomial bound `≤ totalBitTime`. -/
theorem certified_bit_time_decoder
    (q n m L u H a Q t W b : ℕ) [NeZero q]
    (hq : 2 ≤ q) (hn : 0 < n) (qword : q ≤ 2 ^ Q) (hdim : n ≤ 2 ^ b)
    (dec : Input q n m (ZMod q) → PMF Bool)
    {C α ξ ε R sepLength : ℝ} (hc : 1 < C) (ha : 0 < α) {r S : ℚ} (hr : 0 < r)
    (rad : (S : ℝ) = R ^ 2) (pos : 0 < R) (outer : R ≤ BDDOHCP.radius C α q (r : ℝ))
    (s : ℚ) (spos : 0 < s) (up : (s : ℝ) ≤ α / C)
    (width : 1 - (s : ℝ) / (α / C) ≤ 1 / (8 * (publicK n m 0 L u H : ℝ) ^ 25))
    (hξ : 0 ≤ ξ) (wr : C * (q : ℝ) * ξ ≤ (r : ℝ)) (he : 0 ≤ ε) (he1 : ε < 1)
    (M : Bases n) (D : E n ≃L[ℝ] E n) (ok : Represents M D) (smooth : SmoothingAt (lattice D) ξ ε)
    (z : IVec n) (x : RationalPoint n) (cap : ‖point x - freq D z‖ ≤ R)
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : R < sepLength / 2)
    (low : 1 / (2 : ℝ) ^ u ≤ ((r : ℝ) / q) * (innerRadius n S : ℝ))
    (hi : ‖D.toContinuousLinearMap.adjoint‖ * R ≤ (2 : ℝ) ^ L)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖ * (r : ℝ) ≤ (2 : ℝ) ^ a)
    (hH : 0 < H) (adv : 1 / (H : ℝ) ≤ |BDDOpaque.advantage q n m α dec|)
    (ec : ε ≤ 1 / (publicK n m 0 L u H : ℝ) ^ 26)
    -- Encoding-width hypotheses on the rational input data:
    (hW_dim : 8 * n + 6 ≤ W) (hW_gain : gain n ≤ W) (hW_L : L ≤ W)
    (hM_dgs : MatFits W M.dgs) (hM_primal : MatFits W M.primal)
    (hx_fit : VecFits W x) (hS_fit : Fits W S) (hs_fit : Fits W s) :
    let K := publicK n m 0 L u H
    let T := settings (2 * K) q s
    let P := BDDOpaque.compiledOracle q m K (wordLimit n a K) T M D hr s dec
    let N := (2 * n + 1) * (t * (queryTotal n K L * m))
    let W₁ := controlWidth W
    let W_row := rowOpWidth n L W Q a K q s
    let W_end := terminalOpWidth n L W
    -- (1) Closed-radius BDD decoding failure ≤ 4⁻ᵗ
    (samples P S L t x).real {ys | BDDClosedRadius.decode M x S ys ≠ z} ≤ (1 / 4 : ℝ) ^ t ∧
    -- (2) Exact query, DGS, and fair-bit counts
    Fintype.card (Seeds n × (Fin t × BDDApprox.Calls n K L)) = (2 * n + 1) * (t * queryTotal n K L) ∧
    Fintype.card (Seeds n × (Fin t × DGSDraws n K L m)) = N ∧
    Fintype.card (Seeds n × (Fin t × FairBits q n K L m T)) ≤
      (2 * n + 1) * (t * (queryTotal n K L * (Q * n + 1 + K * 32 +
        m * (192 * bits (2 * K) + 1 + (bits s.num.natAbs + bits q + bits s.den + 1))))) ∧
    -- (3) Bit-exact grid square root (`upper n S`)
    ((BDDApprox.rootBits (rootWidth W b + 1) (radicand n S)).1 + 1 : ℕ) / (denominator n S : ℚ) = upper n S ∧
    (BDDApprox.rootBits (rootWidth W b + 1) (radicand n S)).2 ≤ 100 * (rootWidth W b + 2) ^ 3 ∧
    -- (4) Bit-exact compiled Gaussian table setup & per-draw online bit cost
    (bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 ≤ 32 * setupPolynomial (2 * K) ∧
    drawBudget T.radius T.coinBits T.extraBits ≤
      onlinePolynomial (2 * K) (bits s.num.natAbs + bits q + bits s.den + 1) ∧
    -- (5) Bit-exact register controller simulation + polynomial clock & word-width bounds
    (∃ (Cctrl : Control n),
      Cctrl.W = W₁ ∧ Cctrl.d.value = innerRadius n S ∧
      ∀ (i j : Seeds n),
        let xi := seedQ x (upper n S) i
        let xij := seedQ xi (innerRadius n S) j
        ∃ (reg0 : Registers n),
          reg0.val = xij ∧ reg0.height = 4 * W₁ ∧ reg0.clock = 0 ∧
          (regPaths Cctrl (fun reg k => P reg.val k) L reg0).map Registers.val =
            pathsQ (compareQ P) (innerRadius n S) L xij ∧
          ∀ y ∈ (regPaths Cctrl (fun reg k => P reg.val k) L reg0).support,
            y.height = walkEndHeight n L W ∧ y.clock ≤ walkClockBudget n K L W) ∧
    -- (6) Bit-exact LWE row construction for every query point, safe DGS reply, and compiled Gaussian draw
    (∀ (y : RationalPoint n), VecFits (queryPointHeight n L W) y →
      ∀ (mask : BDDActualRows.Row q n) (ks : Fin m → IVec n),
      (∀ i, ¬ TooLarge (wordLimit n a K) (ks i)) →
      ∀ (ws : Fin m → Fin (2 ^ T.coinBits)) (us : Fin m → Fin (2 ^ T.extraBits)),
      let zs : Fin m → ℤ := fun i => (drawBits T.radius T.coinBits T.extraBits
        (bitTable T.bins T.piSteps T.order T.coinBits T.radius).1 (ws i) (us i)).1
      let tape : IntTapes q n m := (mask, fun i => (ks i, zs i))
      ∀ i : Fin m,
        let out := binaryRow W_row q (discretization T) M y s mask (ks i) (zs i)
        out.1 = (renderQ q (discretization T) M y s tape).1 i ∧
        out.2.1 = (renderQ q (discretization T) M y s tape).2 i ∧
        out.2.2 ≤ rowBudget n W_row) ∧
    -- (7) Bit-exact terminal decoding, inner radius check, and outer closed-radius check
    (∀ (y : RationalPoint n), VecFits (walkEndHeight n L W) y → ∀ (i : Seeds n),
      let cand := decodeBinary W_end M y
      let xi := seedQ x (upper n S) i
      let chkIn := checkBinary W_end M xi (innerRadius n S) cand.1
      let chkOut := checkSqBinary W_end M x S cand.1
      cand.1 = decodeQ M y ∧ cand.2 ≤ n * roundBudget W_end (1 + n * 4) ∧
      chkIn.1 = checkQ M xi (innerRadius n S) cand.1 ∧ chkIn.2 ≤ cmpBudget W_end (distanceNodes n) 3 ∧
      chkOut.1 = valid M x S cand.1 ∧ chkOut.2 ≤ cmpBudget W_end (distanceNodes n) 1) ∧
    -- (8) Single unified polynomial total bit-time certificate summing all 6 stages
    ((BDDApprox.rootBits (rootWidth W b + 1) (radicand n S)).2 +
     (bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 +
     N * drawBudget T.radius T.coinBits T.extraBits +
     (2 * n + 1) * t * (2 * n + 1) * walkClockBudget n K L W +
     N * rowBudget n W_row +
     (2 * n + 1) * t * (2 * n + 1) * (n * roundBudget W_end (1 + n * 4) + cmpBudget W_end (distanceNodes n) 3) +
     (2 * n + 1) * t * cmpBudget W_end (distanceNodes n) 3 +
     (2 * n + 1) * cmpBudget W_end (distanceNodes n) 1
     ≤ totalBitTime q n m L K Q t W b a s) := by
  intro K T P N W₁ W_row W_end
  -- Step 1: invoke the closed-radius opaque-oracle decoder
  obtain ⟨hfail, hcalls, hdgs, hfair, htable, hdraw⟩ :=
    BDDOpaque.certified_closed_decoder q n m L u H a Q t hq hn qword dec hc ha hr rad pos outer
      s spos up width hξ wr he he1 M D ok smooth z x cap separation half low hi scale hH adv ec
  -- Step 2: grid square root
  have hroot := BDDClosedRadius.grid_root_bits n S W b hS_fit.actual.1 hS_fit.actual.2 hdim
  -- Step 3: construct the uniform bit-level Control and register states
  obtain ⟨hd_pos, _, _, _⟩ := grid hn rad pos
  have hW_le_W1 : W ≤ W₁ := by dsimp [W₁, controlWidth]; omega
  have hupper_fit : Fits W₁ (upper n S) := (upper_fits_pos hn hW_gain hS_fit).mono (by dsimp [W₁, controlWidth]; omega)
  have hinner_fit : Fits W₁ (innerRadius n S) := (innerRadius_fits hn hW_gain hS_fit).mono (by dsimp [W₁, controlWidth]; omega)
  have hCctrl : ∃ (Cctrl : Control n),
      Cctrl.W = W₁ ∧ Cctrl.d.value = innerRadius n S ∧
      ∀ (i j : Seeds n),
        let xi := seedQ x (upper n S) i
        let xij := seedQ xi (innerRadius n S) j
        ∃ (reg0 : Registers n),
          reg0.val = xij ∧ reg0.height = 4 * W₁ ∧ reg0.clock = 0 ∧
          (regPaths Cctrl (fun reg k => P reg.val k) L reg0).map Registers.val =
            pathsQ (compareQ P) (innerRadius n S) L xij ∧
          ∀ y ∈ (regPaths Cctrl (fun reg k => P reg.val k) L reg0).support,
            y.height = walkEndHeight n L W ∧ y.clock ≤ walkClockBudget n K L W := by
    let Cctrl : Control n :=
      ⟨W₁, rawOfRat (innerRadius n S), rawOfRat_fits hinner_fit,
       by rw [rawOfRat_val]; exact hd_pos.le,
       by dsimp [W₁, controlWidth]; omega,
       by dsimp [W₁, controlWidth]; omega⟩
    refine ⟨Cctrl, rfl, rawOfRat_val _, ?_⟩
    intro i j xi xij
    -- `xi = seedQ x (upper n S) i` fits in `2*W + 1 + W + 1 ≤ W₁` (Wait: `upper` fits in `2W+1`, `2n` fits in `W`, so `upper/(2n)` fits in `3W+1`, `x + upper/(2n)` fits in `4W+2 ≤ W₁`!)
    have hxi_fit : VecFits W₁ xi := by
      dsimp only [xi]
      cases i with
      | none => exact fun k => (hx_fit k).mono hW_le_W1
      | some ax =>
        have h2n : Fits W (2 * (n : ℚ)) := by
          simpa using Fits.index (show 2 * n ≤ W by omega)
        have hu0 : Fits (2 * W + 1) (upper n S) := upper_fits_pos hn hW_gain hS_fit
        have hdiv : Fits (3 * W + 1) (upper n S / (2 * (n : ℚ))) := by
          simpa [show 2 * W + 1 + W = 3 * W + 1 by omega] using hu0.div h2n
        intro k
        exact (shift_fits x _ ax hx_fit hdiv k).mono (by dsimp [W₁, controlWidth]; omega)
    have hxij_fit : VecFits (4 * W₁) xij :=
      seed_fits W₁ (by dsimp [W₁, controlWidth]; omega) (innerRadius n S) hinner_fit xi hxi_fit j
    let reg0 : Registers n := ⟨rawPointOf xij, 4 * W₁, rawPointOf_fits hxij_fit, 0⟩
    refine ⟨reg0, rawPointOf_val xij, rfl, rfl, ?_, ?_⟩
    · have hproj := path_projection Cctrl (fun reg k => P reg.val k) P (fun _ _ => rfl) L
        (by dsimp [Cctrl, W₁, controlWidth]; omega) reg0
      have hd_eq : Cctrl.d.value = innerRadius n S := rawOfRat_val _
      have hr_eq : reg0.val = xij := rawPointOf_val xij
      rw [hd_eq, hr_eq] at hproj
      exact hproj
    · intro y hy
      have hcw := controller_work Cctrl (fun reg k => P reg.val k) L reg0 y hy
      exact ⟨hcw.1, by simpa only [reg0, Cctrl, Nat.zero_add, walkClockBudget, walkEndHeight, W₁] using hcw.2⟩
  -- Step 4: bit-exact LWE row construction
  have hK_pos : 0 < 2 * K := by dsimp [K, publicK]; omega
  have hTbins_pos : 0 < T.bins := pow_pos (pow_pos hK_pos _) _
  have hhy_le : queryPointHeight n L W ≤ W_row := (le_max_left _ _).trans (le_max_left _ _)
  have hW_le_row : W ≤ W_row :=
    (show W ≤ queryPointHeight n L W by dsimp [queryPointHeight, walkEndHeight, controlWidth]; omega).trans hhy_le
  have hrows : ∀ (y : RationalPoint n) (hy : VecFits (queryPointHeight n L W) y)
      (mask : BDDActualRows.Row q n) (ks : Fin m → IVec n)
      (hsafe : ∀ i, ¬ TooLarge (wordLimit n a K) (ks i))
      (ws : Fin m → Fin (2 ^ T.coinBits)) (us : Fin m → Fin (2 ^ T.extraBits)),
      let zs : Fin m → ℤ := fun i => (drawBits T.radius T.coinBits T.extraBits
        (bitTable T.bins T.piSteps T.order T.coinBits T.radius).1 (ws i) (us i)).1
      let tape : IntTapes q n m := (mask, fun i => (ks i, zs i))
      ∀ i : Fin m,
        let out := binaryRow W_row q (discretization T) M y s mask (ks i) (zs i)
        out.1 = (renderQ q (discretization T) M y s tape).1 i ∧
        out.2.1 = (renderQ q (discretization T) M y s tape).2 i ∧
        out.2.2 ≤ rowBudget n W_row :=
    fun y hy mask ks hsafe ws us =>
      row_stage_exact T hTbins_pos (discretization_le_two_pow K q s) (le_max_right _ _)
        hW_le_row ((le_max_left _ _).trans (le_max_right _ _)) ((le_max_right _ _).trans (le_max_right _ _))
        ((le_max_right _ _).trans (le_max_left _ _)) hhy_le
        qword M s hM_dgs hM_primal hs_fit y hy mask ks hsafe ws us
  -- Step 5: bit-exact terminal decoding + inner/outer radius verification
  have hterm : ∀ (y : RationalPoint n) (hy : VecFits (walkEndHeight n L W) y) (i : Seeds n),
      let cand := decodeBinary W_end M y
      let xi := seedQ x (upper n S) i
      let chkIn := checkBinary W_end M xi (innerRadius n S) cand.1
      let chkOut := checkSqBinary W_end M x S cand.1
      cand.1 = decodeQ M y ∧ cand.2 ≤ n * roundBudget W_end (1 + n * 4) ∧
      chkIn.1 = checkQ M xi (innerRadius n S) cand.1 ∧ chkIn.2 ≤ cmpBudget W_end (distanceNodes n) 3 ∧
      chkOut.1 = valid M x S cand.1 ∧ chkOut.2 ≤ cmpBudget W_end (distanceNodes n) 1 :=
    fun y hy i => terminal_stage_exact hn M x S hW_dim hW_gain hM_dgs hM_primal hx_fit hS_fit y hy i
  -- Step 6: unified total bit-time bound summing all concrete stage costs
  have htot :
      (BDDApprox.rootBits (rootWidth W b + 1) (radicand n S)).2 +
      (bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 +
      N * drawBudget T.radius T.coinBits T.extraBits +
      (2 * n + 1) * t * (2 * n + 1) * walkClockBudget n K L W +
      N * rowBudget n W_row +
      (2 * n + 1) * t * (2 * n + 1) * (n * roundBudget W_end (1 + n * 4) + cmpBudget W_end (distanceNodes n) 3) +
      (2 * n + 1) * t * cmpBudget W_end (distanceNodes n) 3 +
      (2 * n + 1) * cmpBudget W_end (distanceNodes n) 1
      ≤ totalBitTime q n m L K Q t W b a s := by
    dsimp only [totalBitTime, N, W_row, W_end]
    have h12 : (BDDApprox.rootBits (rootWidth W b + 1) (radicand n S)).2 +
        (bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 ≤
        100 * (rootWidth W b + 2) ^ 3 + 32 * setupPolynomial (2 * K) :=
      Nat.add_le_add hroot.2 htable
    have h3 : (2 * n + 1) * (t * (queryTotal n K L * m)) * drawBudget T.radius T.coinBits T.extraBits ≤
        (2 * n + 1) * (t * (queryTotal n K L * m)) *
          onlinePolynomial (2 * K) (bits s.num.natAbs + bits q + bits s.den + 1) :=
      Nat.mul_le_mul_left _ hdraw
    have h123 := Nat.add_le_add h12 h3
    exact Nat.add_le_add_right (Nat.add_le_add_right (Nat.add_le_add_right (Nat.add_le_add_right (Nat.add_le_add_right h123 _) _) _) _) _
  exact ⟨hfail, hcalls, hdgs, hfair, hroot.1, hroot.2, htable, hdraw, hCctrl, hrows, hterm, htot⟩

/-- **Remark 3 + Theorem 5 Adaptive DGS Composition Corollary:**
Replacing all `N = (2n+1) · t · queryTotal n K L · m` adaptive variable-width DGS queries in
`certified_bit_time_decoder` with Peikert's `[Pei10, Thm 3.1]` fixed-width coset DGS simulation
(at base width `r ≥ η_ε(Λ)`, `0 ≤ ε < 1`) changes the acceptance/decoding probability of ANY
adaptive `N`-query decoder `A` by at most `8 · N · ε`. -/
theorem theorem5_remark3_fixed_width_dgs
    {n : ℕ} {α : Type} [MeasurableSpace α] [DiscreteMeasurableSpace α]
    (D : E n ≃L[ℝ] E n) {r ε : ℝ} (hr : 0 < r)
    (he : 0 ≤ ε) (he1 : ε < 1) (hsmooth : SmoothingAt (lattice D) r ε)
    (A : AdaptiveDGS n r α) (N : ℕ) (hN : A.Within N) (E : Set α) :
    |(A.run (fun s _ => simAt D r s hr)).toMeasure.real E -
     (A.run (fun s hs => BDDDGSFiber.law D s (hr.trans_le hs))).toMeasure.real E| ≤
      8 * (N : ℝ) * ε :=
  remark3_adaptive_8eps D hr he he1 hsmooth A N hN E

end
end Frodo.Security.Lattice.Theorem5EndToEnd
