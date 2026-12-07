import SecurityProofs.PKE.Theorem3RectangularLWE
import SecurityProofs.PKE.LWEBridge
import SecurityProofs.Classical.Figure5.IdealGenUniformSecret

/-! Tight multi-user, multi-challenge Theorem 3 for FrodoPKE (`u` independent
users, `c` challenges per user).

We prove three progressively concrete bounds with zero sorrys and zero axioms:
1. **Tight multi-instance matrix decision-LWE (`event_gap_matrix`,
   `normalized_matrix_bound`):** zero `u`, `c`, `nb`, or `mb` loss — exact
   factor `1 + 1` on any single-branch event gap and `2 + 2` on normalized
   `IND_{c, u}-CPA`.
2. **Sharp single-secret normal-form decision-LWE (`event_gap_single_secret`,
   `normalized_single_secret_bound`):** `u * nb` column hybrids and `u * c * mb`
   row hybrids (for Frodo `nb = mb = 8`: `8u` + `8uc` on single-branch recovery,
   `16u` + `16uc` on normalized `IND_{c, u}-CPA`), saving a full factor of `c`
   on public-key columns over a naive `uc` hybrid of single-user Theorem 3.
3. **Uniform-secret LWE via Theorem 4 (`frodo_multiuser_uniform_secret_event`,
   `frodo_multiuser_uniform_secret`):** composes with `NormalGame.reduction_bound`
   and `Figure5IdealGenUniformSecret.selector` for every FrodoKEM profile. -/

namespace Frodo.Security.Theorem3MultiUser
open Frodo.Security.PKE.Rectangular Frodo.Security.Hybrid Frodo.Security.SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

open private PKE.map_uniform_equiv PKE.guess_coin from SecurityProofs.PKE.Theorem3
open private Rectangular.sample_cols Rectangular.sample_rows from SecurityProofs.PKE.Theorem3Rectangular

variable {q n nb mb u c : ℕ} [NeZero q] {Msg St : Type}

/-- One user's `c` challenge ciphertexts, each consisting of `mb` LWE rows. -/
abbrev UserRows (q n nb mb c : ℕ) := Fin c → Fin mb → Row q n nb

/-- One user's real public-key distribution `(A_j, A_j S_j + E_j)`. -/
def realDesign (χ : PMF (ZMod q)) (n nb : ℕ) : PMF (Design q n nb) :=
  (drawA q n).bind fun a => (inds nb (fun _ => lweCol χ a)).map fun b => (a, b)

/-- One user's `c` independent real encryption row blocks. -/
def realUserRows (χ : PMF (ZMod q)) (mb c : ℕ) (x : Design q n nb) : PMF (UserRows q n nb mb c) :=
  inds c (fun _ => inds mb (fun _ => lweRow χ x))

/-- One user's `c` independent uniform encryption row blocks. -/
def flatUserRows (q n nb mb c : ℕ) [NeZero q] (x : Design q n nb) : PMF (UserRows q n nb mb c) :=
  inds c (fun _ => inds mb (fun _ => flatRow q n nb x))

/-- All `u` users' real `(A_j, B_j)` and `c` real encryption blocks per user. -/
def realMulti (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) : PMF Bool :=
  (inds u (fun _ => realDesign χ n nb)).bind fun X =>
    (inds u (fun j => realUserRows χ mb c (X j))).bind (F X)

/-- All `u` users' uniform `(A_j, B_j)` and `c` real encryption blocks per user. -/
def middleMulti (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) : PMF Bool :=
  (inds u (fun _ => drawDesign q n nb)).bind fun X =>
    (inds u (fun j => realUserRows χ mb c (X j))).bind (F X)

/-- All `u` users' uniform `(A_j, B_j)` and `c` uniform encryption blocks per user. -/
def idealMulti
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) : PMF Bool :=
  (inds u (fun _ => drawDesign q n nb)).bind fun X =>
    (inds u (fun j => flatUserRows q n nb mb c (X j))).bind (F X)

/-! ### Part 1: Tight Multi-Instance Matrix Decision-LWE (Factor 1 + 1, Zero `u`/`c` Loss) -/

/-- Advantage of distinguishing `u` independent `(n × n, n × nb)` normal-form
matrix-LWE public keys from `u` independent uniform `(A_j, B_j)` pairs. -/
def multiMatrixColAdv (u nb : ℕ) (χ : PMF (ZMod q))
    (D : (Fin u → Design q n nb) → PMF Bool) : ℝ :=
  |win ((inds u (fun _ => realDesign χ n nb)).bind D) -
   win ((inds u (fun _ => drawDesign q n nb)).bind D)|

/-- Advantage of distinguishing `u` independent `(n + nb) × n` uniform designs
paired with `c * mb` real normal-form LWE rows each from uniform rows. -/
def multiMatrixRowAdv (u c mb : ℕ) (χ : PMF (ZMod q))
    (D : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) : ℝ :=
  |win (middleMulti χ D) - win (idealMulti D)|

/-- Column-matrix distinguisher wrapping a multi-user kernel `F`. -/
def matrixColTest (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool)
    (X : Fin u → Design q n nb) : PMF Bool :=
  (inds u (fun j => realUserRows χ mb c (X j))).bind (F X)

/-- **Tight multi-user, multi-challenge single-branch reduction to multi-instance
matrix decision-LWE (exact factor `1 + 1`, zero `u`, `c`, `nb`, or `mb` loss).** -/
theorem event_gap_matrix (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) :
    |win (realMulti χ F) - win (idealMulti F)| ≤
      multiMatrixColAdv u nb χ (matrixColTest χ F) + multiMatrixRowAdv u c mb χ F :=
  abs_sub_le (win (realMulti χ F)) (win (middleMulti χ F)) (win (idealMulti F))

/-! ### Part 2: Explicit Multi-User, Multi-Challenge `IND_{c, u}-CPA` Game & Blinding -/

/-- Batch two-stage `u`-user, `c`-challenge-per-user `IND_{c, u}-CPA` adversary. -/
structure MultiAdversary (q n nb mb u c : ℕ) (Msg St : Type) where
  choose : (Fin u → Mat q n n) → (Fin u → Mat q n nb) →
    PMF ((Fin u → Fin c → Msg) × (Fin u → Fin c → Msg) × St)
  guess : St → (Fin u → Fin c → Body q n nb mb) → PMF Bool

/-- Fixed-bit branch kernel for `MultiAdversary`. -/
def multiGuess (A : MultiAdversary q n nb mb u c Msg St) (encode : Msg → Mat q mb nb) (b : Bool)
    (X : Fin u → Design q n nb) (rs : Fin u → UserRows q n nb mb c) : PMF Bool :=
  (A.choose (fun j => (X j).1) (fun j => columns (X j).2)).bind fun t =>
    A.guess t.2.2 (fun j k => body (rs j k) (encode (if b then t.2.1 j k else t.1 j k)))

/-- Scored `IND_{c, u}-CPA` kernel with a single global challenge bit `b`. -/
def multiJudge (A : MultiAdversary q n nb mb u c Msg St) (encode : Msg → Mat q mb nb)
    (X : Fin u → Design q n nb) (rs : Fin u → UserRows q n nb mb c) : PMF Bool :=
  (A.choose (fun j => (X j).1) (fun j => columns (X j).2)).bind fun t =>
    PKE.coin.bind fun b =>
      (A.guess t.2.2 (fun j k => body (rs j k) (encode (if b then t.2.1 j k else t.1 j k)))).map
        (fun g => g == b)

private def keyCoins (χ : PMF (ZMod q)) (n : ℕ) : PMF (Vec q n × Vec q n) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).map fun e => (s, e)

private def encCoins (χ : PMF (ZMod q)) (n nb : ℕ) : PMF (Vec q n × Vec q n × Vec q nb) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).bind fun e => (noiseVec χ nb).map fun f => (s, e, f)

/-- Explicit algebraic multi-user, multi-challenge `IND_{c, u}-CPA` game for
rectangular FrodoPKE with `u` independent uniform matrices `A_j`, `u` public keys
`B_j = A_j S_j + E_j`, and `u * c` challenge ciphertexts under one bit `b`. -/
def multiIndCpaGame (χ : PMF (ZMod q)) (A : MultiAdversary q n nb mb u c Msg St)
    (encode : Msg → Mat q mb nb) : PMF Bool := do
  let keys ← inds u (fun _ =>
    (drawA q n).bind fun a =>
      (inds nb (fun _ => keyCoins χ n)).map fun kc => (a, kc))
  let As : Fin u → Mat q n n := fun j => (keys j).1
  let Bs : Fin u → Mat q n nb := fun j =>
    As j * columns (fun col => ((keys j).2 col).1) + columns (fun col => ((keys j).2 col).2)
  let (m₀, m₁, st) ← A.choose As Bs
  let b ← PKE.coin
  let rcs ← inds u (fun _ => inds c (fun _ => inds mb (fun _ => encCoins χ n nb)))
  let cts : Fin u → Fin c → Body q n nb mb := fun j k =>
    let s : Mat q mb n := fun i => (rcs j k i).1
    let e : Mat q mb n := fun i => (rcs j k i).2.1
    let f : Mat q mb nb := fun i => (rcs j k i).2.2
    (s * As j + e, s * Bs j + f + encode (if b then m₁ j k else m₀ j k))
  let out ← A.guess st cts
  return out == b

private theorem sample_cols' (χ : PMF (ZMod q)) (a : Mat q n n) :
    inds nb (fun _ => lweCol χ a) = (inds nb (fun _ => keyCoins χ n)).map
      (fun kc j => colFrom a (kc j).1 (kc j).2) := by
  rw [inds_map nb (fun _ => keyCoins χ n) (fun _ (kc : Vec q n × Vec q n) => colFrom a kc.1 kc.2)]
  simp only [lweCol, keyCoins, PMF.map_bind, PMF.map_comp]; rfl

private theorem sample_rows' (χ : PMF (ZMod q)) (x : Design q n nb) :
    inds mb (fun _ => lweRow χ x) = (inds mb (fun _ => encCoins χ n nb)).map
      (fun rc i => rowFrom x (rc i).1 (rc i).2.1 (rc i).2.2) := by
  rw [inds_map mb (fun _ => encCoins χ n nb)
    (fun _ (rc : Vec q n × Vec q n × Vec q nb) => rowFrom x rc.1 rc.2.1 rc.2.2)]
  simp only [lweRow, encCoins, PMF.map_bind, PMF.map_comp]; rfl

private theorem realDesign_eq_keyCoins (χ : PMF (ZMod q)) :
    realDesign (q := q) χ n nb =
      ((drawA q n).bind fun a => (inds nb (fun _ => keyCoins χ n)).map fun kc => (a, kc)).map
        (fun p => (p.1, fun col => colFrom p.1 (p.2 col).1 (p.2 col).2)) := by
  unfold realDesign
  rw [PMF.map_bind]
  apply congrArg (drawA q n).bind; funext a
  rw [sample_cols', PMF.map_comp, PMF.map_comp]; rfl

private theorem realUserRows_eq_encCoins (χ : PMF (ZMod q)) (x : Design q n nb) :
    realUserRows (q := q) χ mb c x =
      (inds c (fun _ => inds mb (fun _ => encCoins χ n nb))).map
        (fun rcs k i => rowFrom x (rcs k i).1 (rcs k i).2.1 (rcs k i).2.2) := by
  unfold realUserRows
  symm
  rw [inds_map c (fun _ => inds mb (fun _ => encCoins χ n nb))
    (fun _ rc i => rowFrom x (rc i).1 (rc i).2.1 (rc i).2.2)]
  congr 1; funext k
  exact (sample_rows' χ x).symm

theorem realMulti_eq_multiIndCpaGame (χ : PMF (ZMod q))
    (A : MultiAdversary q n nb mb u c Msg St) (encode : Msg → Mat q mb nb) :
    realMulti χ (multiJudge A encode) = multiIndCpaGame χ A encode := by
  unfold realMulti multiIndCpaGame
  have hk : inds u (fun _ => realDesign (q := q) χ n nb) =
      (inds u (fun _ => (drawA q n).bind fun a =>
        (inds nb (fun _ => keyCoins χ n)).map fun kc => (a, kc))).map
        (fun ks j => ((ks j).1, fun col => colFrom (ks j).1 ((ks j).2 col).1 ((ks j).2 col).2)) := by
    symm
    refine (inds_map u (fun _ => (drawA q n).bind fun a =>
        (inds nb (fun _ => keyCoins χ n)).map fun kc => (a, kc))
      (fun _ p => (p.1, fun col => colFrom p.1 (p.2 col).1 (p.2 col).2))).trans ?_
    congr 1; funext j; exact (realDesign_eq_keyCoins χ).symm
  rw [hk, PMF.bind_map]
  apply congrArg (inds u _).bind; funext ks
  dsimp only [Function.comp_apply]
  let X : Fin u → Design q n nb := fun j =>
    ((ks j).1, fun col => colFrom (ks j).1 ((ks j).2 col).1 ((ks j).2 col).2)
  have hr : inds u (fun j => realUserRows (q := q) χ mb c (X j)) =
      (inds u (fun _ => inds c (fun _ => inds mb (fun _ => encCoins χ n nb)))).map
        (fun rcs j k i => rowFrom (X j) (rcs j k i).1 (rcs j k i).2.1 (rcs j k i).2.2) := by
    symm
    refine (inds_map u (fun _ => inds c (fun _ => inds mb (fun _ => encCoins χ n nb)))
      (fun j rcs k i => rowFrom (X j) (rcs k i).1 (rcs k i).2.1 (rcs k i).2.2)).trans ?_
    congr 1; funext j; exact (realUserRows_eq_encCoins χ (X j)).symm
  rw [hr, PMF.bind_map]
  simp only [Function.comp_def, multiJudge]
  rw [PMF.bind_comm]
  apply congrArg (A.choose _ _).bind; funext t
  rw [PMF.bind_comm]
  rfl

private def shiftRow (v : Vec q nb) : Row q n nb ≃ Row q n nb where
  toFun x := (x.1, fun i => x.2 i + v i)
  invFun x := (x.1, fun i => x.2 i - v i)
  left_inv x := by ext1 <;> simp [add_sub_cancel_right]
  right_inv x := by ext1 <;> simp [sub_add_cancel]

private theorem shifted_flatUserRows (x : Design q n nb) (M : Fin c → Mat q mb nb) :
    (flatUserRows q n nb mb c x).map (fun rs k i => shiftRow (M k i) (rs k i)) =
      flatUserRows q n nb mb c x := by
  unfold flatUserRows
  refine (inds_map c (fun _ => inds mb (fun _ => flatRow q n nb x))
    (fun k (rs : Fin mb → Row q n nb) i => shiftRow (M k i) (rs i))).trans ?_
  congr 1; funext k
  refine (inds_map mb (fun _ => flatRow q n nb x) (fun i r => shiftRow (M k i) r)).trans ?_
  congr 1; funext i
  exact PKE.map_uniform_equiv (shiftRow (M k i))

private theorem blinded_multi_guess (X : Fin u → Design q n nb)
    (guess : (Fin u → Fin c → Body q n nb mb) → PMF Bool)
    (M : Fin u → Fin c → Mat q mb nb) :
    (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
      (fun rs => guess (fun j k => body (rs j k) (M j k))) =
    (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
      (fun rs => guess (fun j k => (fun i j' => (rs j k i).1 j', fun i j' => (rs j k i).2 j'))) := by
  have hs : (inds u (fun j => flatUserRows q n nb mb c (X j))).map
      (fun rs j k i => shiftRow (M j k i) (rs j k i)) =
      inds u (fun j => flatUserRows q n nb mb c (X j)) := by
    refine (inds_map u (fun j => flatUserRows q n nb mb c (X j))
      (fun j (rs : UserRows q n nb mb c) k i => shiftRow (M j k i) (rs k i))).trans ?_
    congr 1; funext j; exact shifted_flatUserRows (X j) (M j)
  conv_rhs => rw [← hs, PMF.bind_map]
  rfl

/-- Under uniform encryption rows, all `u * c` messages are perfectly hidden by
one-time-pad masking, so the two branches have identical distributions. -/
theorem idealMulti_branch_eq (A : MultiAdversary q n nb mb u c Msg St)
    (encode : Msg → Mat q mb nb) (b : Bool) :
    idealMulti (multiGuess A encode b) =
      (inds u (fun _ => drawDesign q n nb)).bind fun X =>
        (A.choose (fun j => (X j).1) (fun j => columns (X j).2)).bind fun t =>
          (inds u (fun j => flatUserRows q n nb mb c (X j))).bind fun rs =>
            A.guess t.2.2 (fun j k => (fun i j' => (rs j k i).1 j', fun i j' => (rs j k i).2 j')) := by
  unfold idealMulti multiGuess
  apply congrArg (inds u _).bind; funext X
  rw [PMF.bind_comm]
  apply congrArg (A.choose _ _).bind; funext t
  exact blinded_multi_guess X (A.guess t.2.2) _

theorem idealMulti_win (A : MultiAdversary q n nb mb u c Msg St) (encode : Msg → Mat q mb nb) :
    win (idealMulti (multiJudge A encode)) = 1 / 2 := by
  have hcoin : idealMulti (multiJudge A encode) = PKE.coin := by
    unfold idealMulti multiJudge
    conv_rhs => rw [← PMF.bind_const (inds u (fun _ => drawDesign q n nb)) PKE.coin]
    apply congrArg (inds u _).bind; funext X
    rw [PMF.bind_comm]
    conv_rhs => rw [← PMF.bind_const (A.choose (fun j => (X j).1) (fun j => columns (X j).2)) PKE.coin]
    apply congrArg (A.choose _ _).bind; funext t
    rw [PMF.bind_comm]
    let rs := inds u (fun j => flatUserRows q n nb mb c (X j))
    let base := rs.bind (fun r => A.guess t.2.2
      (fun j k => (fun i j' => (r j k i).1 j', fun i j' => (r j k i).2 j')))
    have heq (b : Bool) :
        rs.bind (fun r => (A.guess t.2.2
          (fun j k => body (r j k) (encode (if b then t.2.1 j k else t.1 j k)))).map (fun g => g == b)) =
        base.map (fun g => g == b) := by
      rw [← PMF.map_bind, blinded_multi_guess]
    conv_lhs => arg 2; ext b; rw [heq]
    change PKE.coin.bind (fun b => base.bind (fun g => PMF.pure (g == b))) = PKE.coin
    rw [PMF.bind_comm]
    change base.bind (fun g => PKE.coin.map (fun b => g == b)) = PKE.coin
    simp only [PKE.guess_coin, PMF.bind_const]
  rw [hcoin, win, PKE.coin, PMF.uniformOfFintype_apply]; norm_num

/-- **Tight multi-user, multi-challenge `IND_{c, u}-CPA` reduction to multi-instance
matrix decision-LWE (factor `2 + 2`, zero `u`, `c`, `nb`, or `mb` loss).** -/
theorem normalized_matrix_bound (χ : PMF (ZMod q))
    (A : MultiAdversary q n nb mb u c Msg St) (encode : Msg → Mat q mb nb) :
    2 * |win (multiIndCpaGame χ A encode) - 1 / 2| ≤
      2 * multiMatrixColAdv u nb χ (matrixColTest χ (multiJudge A encode)) +
      2 * multiMatrixRowAdv u c mb χ (multiJudge A encode) := by
  rw [← realMulti_eq_multiIndCpaGame, ← idealMulti_win A encode]
  linarith [event_gap_matrix χ (multiJudge A encode)]

/-! ### Part 3: Sharp Single-Secret Normal-Form LWE Reduction (`u * nb` + `u * c * mb`) -/

/-- Single-user column step wrapped into the `u`-user hybrid: replaces user `j`'s
`nb` columns from real to uniform while users `< j` are uniform and `> j` are real. -/
private def userColInner (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool)
    (j : Fin u) (a : Mat q n n) (b : Cols q n nb) : PMF Bool :=
  reduce u (fun _ => realDesign χ n nb) (fun _ => drawDesign q n nb)
    (fun _ X => matrixColTest χ F X) j () (a, b)

/-- Single-secret column distinguisher for `u` users × `nb` columns each.
Uniformly picks user `j : Fin u` and column `col : Fin nb`, embeds `(a, v)`
at user `j`'s column `col`, and simulates all other users and columns. -/
def multiColDistinguisher [NeZero u] [NeZero nb] (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool)
    (a : Mat q n n) (v : Vec q n) : PMF Bool :=
  (PMF.uniformOfFintype (Fin u)).bind fun j =>
    randomReduce nb (lweCol χ) (flatCol q n) (userColInner χ F j) a v

/-- Flatten `Fin c → Fin mb → Row` into `Fin (c * mb) → Row` for one-user row hybrid. -/
private def flatIdxEquiv (c mb : ℕ) : Fin c × Fin mb ≃ Fin (c * mb) := finProdFinEquiv

private def unflattenUserRows (v : Fin (c * mb) → Row q n nb) : UserRows q n nb mb c :=
  fun k i => v (flatIdxEquiv c mb (k, i))

private theorem unflatten_inds (μ : PMF (Row q n nb)) :
    (inds (c * mb) (fun _ => μ)).map (unflattenUserRows (q := q) (n := n) (nb := nb) (mb := mb) (c := c)) =
      inds c (fun _ => inds mb (fun _ => μ)) := by
  ext r
  rw [PMF.map_apply]
  let rFlat : Fin (c * mb) → Row q n nb := fun idx =>
    let p := (flatIdxEquiv c mb).symm idx
    r p.1 p.2
  have hr : unflattenUserRows rFlat = r := by
    funext k i; simp [unflattenUserRows, rFlat]
  rw [tsum_eq_single rFlat]
  · rw [if_pos hr.symm, inds_apply, inds_apply]
    simp_rw [inds_apply]
    rw [← (flatIdxEquiv c mb).prod_comp]
    rw [Fintype.prod_prod_type]
    congr 1; funext k; congr 1; funext i
    simp [rFlat]
  · intro v hv
    apply if_neg; intro heq
    apply hv; funext idx
    have h1 := congrFun (congrFun heq ((flatIdxEquiv c mb).symm idx).1) ((flatIdxEquiv c mb).symm idx).2
    simpa [unflattenUserRows, rFlat] using h1.symm

/-- Single-user row step wrapped into the `u`-user hybrid: replaces user `j`'s
`c * mb` challenge rows from real to uniform while users `< j` are uniform and `> j` are real. -/
private def userRowInner (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool)
    (j : Fin u) (x : Design q n nb) (rs : Fin (c * mb) → Row q n nb) : PMF Bool :=
  reduce u (fun _ => (drawDesign q n nb).bind fun z => (realUserRows χ mb c z).map (Prod.mk z))
    (fun _ => (drawDesign q n nb).bind fun z => (flatUserRows q n nb mb c z).map (Prod.mk z))
    (fun _ pairs => F (fun i => (pairs i).1) (fun i => (pairs i).2))
    j () (x, unflattenUserRows rs)

/-- Single-secret row distinguisher for `u` users × `c` challenges × `mb` rows.
Uniformly picks user `j : Fin u` and flat row index `idx : Fin (c * mb)`, embeds
`(x, r)` at `(j, idx)`, and simulates all other users and rows. -/
def multiRowDistinguisher [NeZero u] [NeZero c] [NeZero mb] (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool)
    (x : Design q n nb) (r : Row q n nb) : PMF Bool :=
  haveI : NeZero (c * mb) := ⟨mul_ne_zero (NeZero.ne c) (NeZero.ne mb)⟩
  (PMF.uniformOfFintype (Fin u)).bind fun j =>
    randomReduce (c * mb) (lweRow χ) (flatRow q n nb) (userRowInner χ F j) x r

private theorem win_uniform_bind {ι : Type*} [Fintype ι] [Nonempty ι]
    (g : ι → PMF Bool) :
    win ((PMF.uniformOfFintype ι).bind g) = (Fintype.card ι : ℝ)⁻¹ * ∑ i, win (g i) := by
  rw [win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp [ENNReal.toReal_mul, PMF.uniformOfFintype_apply, Finset.mul_sum, win]
  · intro i _; exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

private theorem inds_pair_split {α β : Type*} (k : ℕ) (μ : PMF α) (ν : α → PMF β) :
    (inds k (fun _ => μ.bind fun a => (ν a).map (Prod.mk a))) =
      (inds k (fun _ => μ)).bind fun xs =>
        (inds k (fun i => ν (xs i))).map (fun ys i => (xs i, ys i)) := by
  ext z
  rw [inds_apply, PMF.bind_apply]
  have hp : ∀ a : α, (μ.bind fun a' => (ν a').map (Prod.mk a')) =
      (μ.bind fun a' => (ν a').map (Prod.mk a')) := fun _ => rfl
  have h1 : ∀ i : Fin k, (μ.bind fun a => (ν a).map (Prod.mk a)) (z i) = μ (z i).1 * ν (z i).1 (z i).2 := by
    intro i
    rw [PMF.bind_apply, tsum_eq_single (z i).1]
    · rw [PMF.map_apply, tsum_eq_single (z i).2]
      · simp
      · intro b hb; exact if_neg (fun he => hb (congrArg Prod.snd he).symm)
    · intro a ha
      have hn : ∀ b, z i ≠ (a, b) := fun b he => ha (congrArg Prod.fst he).symm
      simp [PMF.map_apply, hn]
  simp_rw [h1, Finset.prod_mul_distrib]
  rw [tsum_eq_single (fun i => (z i).1)]
  · rw [inds_apply, PMF.map_apply, tsum_eq_single (fun i => (z i).2)]
    · rw [if_pos rfl, inds_apply]
    · intro ys hys
      apply if_neg; intro heq
      apply hys; funext i
      exact (congrArg Prod.snd (congrFun heq i)).symm
  · intro xs hxs
    have hn : ∀ ys : Fin k → β, z ≠ fun i => (xs i, ys i) := fun ys heq =>
      hxs (funext fun i => (congrArg Prod.fst (congrFun heq i)).symm)
    simp [PMF.map_apply, hn]

/-- Exact signed column hybrid across `u` users × `nb` columns each. -/
theorem signed_multiCol_identity [NeZero u] [NeZero nb] (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) :
    win (realMulti χ F) - win (middleMulti χ F) =
      ((u * nb : ℕ) : ℝ) *
        (win (single (drawA q n) (lweCol χ) (multiColDistinguisher χ F)) -
         win (single (drawA q n) (flatCol q n) (multiColDistinguisher χ F))) := by
  have hu := random_reduction u (PMF.pure ()) (fun _ => realDesign χ n nb)
    (fun _ => drawDesign q n nb) (fun _ X => matrixColTest χ F X)
  have hL : game u (PMF.pure ()) (fun _ => realDesign χ n nb) (fun _ X => matrixColTest χ F X) =
      realMulti χ F := by simp [game, realMulti, matrixColTest]
  have hR : game u (PMF.pure ()) (fun _ => drawDesign q n nb) (fun _ X => matrixColTest χ F X) =
      middleMulti χ F := by simp [game, middleMulti, matrixColTest]
  rw [hL, hR] at hu
  have hmix (V : Mat q n n → PMF (Vec q n)) :
      single (drawA q n) V (multiColDistinguisher χ F) =
        (PMF.uniformOfFintype (Fin u)).bind fun j =>
          single (drawA q n) V (randomReduce nb (lweCol χ) (flatCol q n) (userColInner χ F j)) := by
    unfold single multiColDistinguisher
    rw [PMF.bind_comm (PMF.uniformOfFintype (Fin u)) (drawA q n)]
    apply congrArg (drawA q n).bind; funext a
    exact PMF.bind_comm (V a) (PMF.uniformOfFintype (Fin u)) _
  have hstep (j : Fin u) :
      win (single (PMF.pure ()) (fun _ => realDesign χ n nb)
            (reduce u (fun _ => realDesign χ n nb) (fun _ => drawDesign q n nb)
              (fun _ X => matrixColTest χ F X) j)) -
      win (single (PMF.pure ()) (fun _ => drawDesign q n nb)
            (reduce u (fun _ => realDesign χ n nb) (fun _ => drawDesign q n nb)
              (fun _ X => matrixColTest χ F X) j)) =
      (nb : ℝ) *
        (win (single (drawA q n) (lweCol χ) (randomReduce nb (lweCol χ) (flatCol q n) (userColInner χ F j))) -
         win (single (drawA q n) (flatCol q n) (randomReduce nb (lweCol χ) (flatCol q n) (userColInner χ F j)))) := by
    have hnb := random_reduction nb (drawA q n) (lweCol χ) (flatCol q n) (userColInner χ F j)
    have h1 : single (PMF.pure ()) (fun _ => realDesign χ n nb)
        (reduce u (fun _ => realDesign χ n nb) (fun _ => drawDesign q n nb)
          (fun _ X => matrixColTest χ F X) j) =
        game nb (drawA q n) (lweCol χ) (userColInner χ F j) := by
      simp only [single, game, realDesign, userColInner, PMF.pure_bind, PMF.bind_bind, PMF.bind_map]; rfl
    have h2 : single (PMF.pure ()) (fun _ => drawDesign q n nb)
        (reduce u (fun _ => realDesign χ n nb) (fun _ => drawDesign q n nb)
          (fun _ X => matrixColTest χ F X) j) =
        game nb (drawA q n) (flatCol q n) (userColInner χ F j) := by
      simp only [single, game, drawDesign, userColInner, PMF.pure_bind, PMF.bind_bind, PMF.bind_map]; rfl
    rw [h1, h2]; exact hnb
  have houter (R : Unit → PMF (Design q n nb)) :
      single (PMF.pure ()) R (randomReduce u (fun _ => realDesign χ n nb)
        (fun _ => drawDesign q n nb) (fun _ X => matrixColTest χ F X)) =
      (PMF.uniformOfFintype (Fin u)).bind fun j =>
        single (PMF.pure ()) R (reduce u (fun _ => realDesign χ n nb)
          (fun _ => drawDesign q n nb) (fun _ X => matrixColTest χ F X) j) := by
    unfold single randomReduce
    simp only [PMF.pure_bind]
    exact PMF.bind_comm (R ()) (PMF.uniformOfFintype (Fin u)) _
  rw [hu, houter, houter, hmix, hmix]
  haveI : NeZero (Fintype.card (Fin u)) := by simpa using ‹NeZero u›
  rw [win_uniform_bind, win_uniform_bind, win_uniform_bind, win_uniform_bind]
  simp only [Fintype.card_fin]
  have hu0 : (u : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (NeZero.ne u)
  rw [← mul_sub, ← mul_assoc, mul_inv_cancel₀ hu0, one_mul, ← Finset.sum_sub_distrib]
  simp_rw [hstep]
  rw [← Finset.mul_sum, Finset.sum_sub_distrib, ← mul_sub, Nat.cast_mul]
  field_simp [hu0]

/-- Exact signed row hybrid across `u` users × `c` challenges × `mb` rows. -/
theorem signed_multiRow_identity [NeZero u] [NeZero c] [NeZero mb] (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) :
    win (middleMulti χ F) - win (idealMulti F) =
      ((u * c * mb : ℕ) : ℝ) *
        (win (single (drawDesign q n nb) (lweRow χ) (multiRowDistinguisher χ F)) -
         win (single (drawDesign q n nb) (flatRow q n nb) (multiRowDistinguisher χ F))) := by
  haveI : NeZero (c * mb) := ⟨mul_ne_zero (NeZero.ne c) (NeZero.ne mb)⟩
  let Rpair : Unit → PMF (Design q n nb × UserRows q n nb mb c) := fun _ =>
    (drawDesign q n nb).bind fun z => (realUserRows χ mb c z).map (Prod.mk z)
  let Upair : Unit → PMF (Design q n nb × UserRows q n nb mb c) := fun _ =>
    (drawDesign q n nb).bind fun z => (flatUserRows q n nb mb c z).map (Prod.mk z)
  let Tpair : Unit → (Fin u → Design q n nb × UserRows q n nb mb c) → PMF Bool :=
    fun _ pairs => F (fun i => (pairs i).1) (fun i => (pairs i).2)
  have hu := random_reduction u (PMF.pure ()) Rpair Upair Tpair
  have hL : game u (PMF.pure ()) Rpair Tpair = middleMulti χ F := by
    simp only [game, Rpair, Tpair, PMF.pure_bind, inds_pair_split, PMF.bind_bind, PMF.bind_map,
      middleMulti]; rfl
  have hR : game u (PMF.pure ()) Upair Tpair = idealMulti F := by
    simp only [game, Upair, Tpair, PMF.pure_bind, inds_pair_split, PMF.bind_bind, PMF.bind_map,
      idealMulti]; rfl
  rw [hL, hR] at hu
  have hmix (V : Design q n nb → PMF (Row q n nb)) :
      single (drawDesign q n nb) V (multiRowDistinguisher χ F) =
        (PMF.uniformOfFintype (Fin u)).bind fun j =>
          single (drawDesign q n nb) V (randomReduce (c * mb) (lweRow χ) (flatRow q n nb) (userRowInner χ F j)) := by
    unfold single multiRowDistinguisher
    rw [PMF.bind_comm (PMF.uniformOfFintype (Fin u)) (drawDesign q n nb)]
    apply congrArg (drawDesign q n nb).bind; funext x
    exact PMF.bind_comm (V x) (PMF.uniformOfFintype (Fin u)) _
  have hstep (j : Fin u) :
      win (single (PMF.pure ()) Rpair (reduce u Rpair Upair Tpair j)) -
      win (single (PMF.pure ()) Upair (reduce u Rpair Upair Tpair j)) =
      ((c * mb : ℕ) : ℝ) *
        (win (single (drawDesign q n nb) (lweRow χ)
              (randomReduce (c * mb) (lweRow χ) (flatRow q n nb) (userRowInner χ F j))) -
         win (single (drawDesign q n nb) (flatRow q n nb)
              (randomReduce (c * mb) (lweRow χ) (flatRow q n nb) (userRowInner χ F j)))) := by
    have hcm := random_reduction (c * mb) (drawDesign q n nb) (lweRow χ) (flatRow q n nb) (userRowInner χ F j)
    have h1 : single (PMF.pure ()) Rpair (reduce u Rpair Upair Tpair j) =
        game (c * mb) (drawDesign q n nb) (lweRow χ) (userRowInner χ F j) := by
      simp only [single, game, Rpair, Tpair, PMF.pure_bind, PMF.bind_bind, userRowInner, realUserRows]
      apply congrArg (drawDesign q n nb).bind; funext x
      rw [← unflatten_inds (lweRow χ x), PMF.map_comp, PMF.bind_map]; rfl
    have h2 : single (PMF.pure ()) Upair (reduce u Rpair Upair Tpair j) =
        game (c * mb) (drawDesign q n nb) (flatRow q n nb) (userRowInner χ F j) := by
      simp only [single, game, Upair, Tpair, PMF.pure_bind, PMF.bind_bind, userRowInner, flatUserRows]
      apply congrArg (drawDesign q n nb).bind; funext x
      rw [← unflatten_inds (flatRow q n nb x), PMF.map_comp, PMF.bind_map]; rfl
    rw [h1, h2]; exact hcm
  have houter (R : Unit → PMF (Design q n nb × UserRows q n nb mb c)) :
      single (PMF.pure ()) R (randomReduce u Rpair Upair Tpair) =
      (PMF.uniformOfFintype (Fin u)).bind fun j =>
        single (PMF.pure ()) R (reduce u Rpair Upair Tpair j) := by
    unfold single randomReduce
    simp only [PMF.pure_bind]
    exact PMF.bind_comm (R ()) (PMF.uniformOfFintype (Fin u)) _
  rw [hu, houter, houter, hmix, hmix]
  haveI : NeZero (Fintype.card (Fin u)) := by simpa using ‹NeZero u›
  rw [win_uniform_bind, win_uniform_bind, win_uniform_bind, win_uniform_bind]
  simp only [Fintype.card_fin]
  have hu0 : (u : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (NeZero.ne u)
  rw [← mul_sub, ← mul_assoc, mul_inv_cancel₀ hu0, one_mul, ← Finset.sum_sub_distrib]
  simp_rw [hstep]
  rw [← Finset.mul_sum, Finset.sum_sub_distrib, ← mul_sub, Nat.cast_mul, Nat.cast_mul]
  field_simp [hu0]
  push_cast
  ring

/-- **Sharp single-branch multi-user, multi-challenge reduction to ordinary
one-secret normal-form decision-LWE:** `u * nb` column hybrids and `u * c * mb`
row hybrids (saving a full factor of `c` on public keys vs naive `uc` hybrid). -/
theorem event_gap_single_secret [NeZero u] [NeZero c] [NeZero nb] [NeZero mb]
    (χ : PMF (ZMod q))
    (F : (Fin u → Design q n nb) → (Fin u → UserRows q n nb mb c) → PMF Bool) :
    |win (realMulti χ F) - win (idealMulti F)| ≤
      ((u * nb : ℕ) : ℝ) * ordinaryAdv χ (multiColDistinguisher χ F) +
      ((u * c * mb : ℕ) : ℝ) * ordinaryAdv χ (rowTester (multiRowDistinguisher χ F)) := by
  have hc := signed_multiCol_identity χ F
  have hr := signed_multiRow_identity χ F
  have htri := abs_sub_le (win (realMulti χ F)) (win (middleMulti χ F)) (win (idealMulti F))
  rw [hc, hr, abs_mul, abs_mul,
      abs_of_nonneg (Nat.cast_nonneg (α := ℝ) (u * nb)),
      abs_of_nonneg (Nat.cast_nonneg (α := ℝ) (u * c * mb))] at htri
  have hcol_eq : |win (single (drawA q n) (lweCol χ) (multiColDistinguisher χ F)) -
      win (single (drawA q n) (flatCol q n) (multiColDistinguisher χ F))| =
      ordinaryAdv χ (multiColDistinguisher χ F) := by
    have same : ordinaryLWE (t := n) χ = lweCol χ := by
      funext a
      rw [ordinaryLWE_eq]
      rfl
    unfold ordinaryAdv
    rw [same]
    rfl
  have hrow_eq : |win (single (drawDesign q n nb) (lweRow χ) (multiRowDistinguisher χ F)) -
      win (single (drawDesign q n nb) (flatRow q n nb) (multiRowDistinguisher χ F))| =
      ordinaryAdv χ (rowTester (multiRowDistinguisher χ F)) :=
    row_ordinary χ (multiRowDistinguisher χ F)
  rwa [hcol_eq, hrow_eq] at htri

/-- **Sharp normalized multi-user, multi-challenge `IND_{c, u}-CPA` reduction to
ordinary one-secret normal-form decision-LWE:**
`2 * |win - 1/2| ≤ (2 * u * nb) * ε_col + (2 * u * c * mb) * ε_row`
(for Frodo `nb = mb = 8`: `16 u · ε_col + 16 uc · ε_row`). -/
theorem normalized_single_secret_bound [NeZero u] [NeZero c] [NeZero nb] [NeZero mb]
    (χ : PMF (ZMod q)) (A : MultiAdversary q n nb mb u c Msg St)
    (encode : Msg → Mat q mb nb) :
    2 * |win (multiIndCpaGame χ A encode) - 1 / 2| ≤
      ((2 * u * nb : ℕ) : ℝ) * ordinaryAdv χ (multiColDistinguisher χ (multiJudge A encode)) +
      ((2 * u * c * mb : ℕ) : ℝ) * ordinaryAdv χ (rowTester (multiRowDistinguisher χ (multiJudge A encode))) := by
  rw [← realMulti_eq_multiIndCpaGame, ← idealMulti_win A encode]
  have h := event_gap_single_secret χ (multiJudge A encode)
  push_cast at h ⊢
  linarith

/-! ### Part 4: Composition with Theorem 4 (Uniform-Secret LWE for Every Frodo Profile) -/

/-- Lift a rectangular `ZMod (2^d)` column distinguisher to `PKE.colAdv` over `Residue d`. -/
def frodoColTest (p : Profile) (D : Mat (2 ^ p.d) p.n p.n → Vec (2 ^ p.d) p.n → PMF Bool) :
    Algebraic.Mat p.d p.n p.n → PKE.Vec p.d p.n → PMF Bool :=
  fun a v => D ((LWEBridge.design p.d p.n).symm a) ((LWEBridge.vec p.d p.n).symm v)

/-- Lift a rectangular `ZMod (2^d)` row distinguisher to `PKE.rowAdv` over `Residue d`. -/
def frodoRowTest (p : Profile) (D : Design (2 ^ p.d) p.n 8 → Row (2 ^ p.d) p.n 8 → PMF Bool) :
    PKE.Design p.d p.n → PKE.Row p.d p.n → PMF Bool :=
  fun x r =>
    D ((LWEBridge.design p.d p.n).symm x.1, fun col => (LWEBridge.vec p.d p.n).symm (x.2 col))
      ((LWEBridge.vec p.d p.n).symm r.1, (LWEBridge.vec p.d 8).symm r.2)

private theorem ordinary_eq_normal (d m n : ℕ) (ψ : PMF (LWEBridge.Z d))
    (D : Mat (2 ^ d) m n → Vec (2 ^ d) m → PMF Bool) :
    ordinaryAdv (q := 2 ^ d) (n := n) (t := m) ψ D =
      |win (NormalGame.normalReal ψ (fun p => D p.1 p.2)) -
       win (NormalGame.normalIdeal (fun p => D p.1 p.2))| := by
  have hreal : single (SHAKEMatrix.flat (Mat (2 ^ d) m n)) (ordinaryLWE ψ) D =
      NormalGame.normalReal ψ (fun p => D p.1 p.2) := by
    simp only [single, ordinaryLWE_eq, NormalGame.normalReal_eq]
    unfold NormalGame.noise noiseVec NormalGame.flat SHAKEMatrix.flat
    simp only [PMF.bind_bind, PMF.bind_map]
    rw [PMF.bind_comm (PMF.uniformOfFintype (Mat (2 ^ d) m n)) (inds n (fun _ => ψ))]
    apply congrArg (inds n (fun _ => ψ)).bind; funext s
    apply congrArg (PMF.uniformOfFintype (Mat (2 ^ d) m n)).bind; funext A
    apply congrArg (inds m (fun _ => ψ)).bind; funext e
    simp only [Function.comp_apply]
    have hv : (fun i => dot (A i) s + e i) = Matrix.mulVec A s + e := by
      funext i; simp [Matrix.mulVec, dotProduct, dot]
    rw [hv]
  have hideal : single (SHAKEMatrix.flat (Mat (2 ^ d) m n)) (fun _ => SHAKEMatrix.flat (Vec (2 ^ d) m)) D =
      NormalGame.normalIdeal (fun p => D p.1 p.2) := by
    rw [NormalGame.normalIdeal_eq]
    unfold single NormalGame.flat SHAKEMatrix.flat
    have hprod : PMF.uniformOfFintype (NormalGame.Mtx (LWEBridge.Z d) m n × NormalGame.Col (LWEBridge.Z d) m) =
        (PMF.uniformOfFintype (Mat (2 ^ d) m n)).bind fun A =>
          (PMF.uniformOfFintype (Vec (2 ^ d) m)).map (Prod.mk A) := by
      ext z
      rw [PMF.bind_apply, tsum_eq_single z.1]
      · rw [PMF.map_apply, tsum_eq_single z.2]
        · simp [PMF.uniformOfFintype_apply, Fintype.card_prod, ENNReal.mul_inv]
        · intro y hy; exact if_neg (fun he => hy (congrArg Prod.snd he).symm)
      · intro x hx
        have hn : ∀ y, z ≠ (x, y) := fun y he => hx (congrArg Prod.fst he).symm
        simp [PMF.map_apply, hn]
    rw [hprod, PMF.bind_bind]
    apply congrArg (PMF.uniformOfFintype (Mat (2 ^ d) m n)).bind; funext A
    rw [PMF.bind_map]; rfl
  unfold ordinaryAdv
  dsimp only
  rw [hreal, hideal]

private theorem ordinaryAdv_eq_colAdv (p : Profile) (ψ : PMF (LWEBridge.Z p.d))
    (D : Mat (2 ^ p.d) p.n p.n → Vec (2 ^ p.d) p.n → PMF Bool) :
    ordinaryAdv (q := 2 ^ p.d) (n := p.n) (t := p.n) ψ D =
      PKE.colAdv (LWEBridge.law ψ) (frodoColTest p D) := by
  rw [LWEBridge.column_adv (χ := ψ) (B := frodoColTest p D), ordinary_eq_normal]
  have hfn : LWEBridge.columnTest p.d p.n (frodoColTest p D) = fun z => D z.1 z.2 := by
    funext ⟨A, v⟩
    simp [LWEBridge.columnTest, frodoColTest]
  rw [hfn]

private theorem rowAdv_eq_frodoRowAdv (p : Profile) (ψ : PMF (LWEBridge.Z p.d))
    (D : Design (2 ^ p.d) p.n 8 → Row (2 ^ p.d) p.n 8 → PMF Bool) :
    rowAdv (q := 2 ^ p.d) (n := p.n) (nb := 8) ψ D =
      PKE.rowAdv (LWEBridge.law ψ) (frodoRowTest p D) := by
  rw [LWEBridge.row_adv (χ := ψ) (B := frodoRowTest p D), row_ordinary, ordinary_eq_normal]
  have hfn : LWEBridge.rowTest p.d p.n (frodoRowTest p D) =
      fun z => rowTester D z.1 z.2 := by
    funext ⟨X, y⟩
    simp only [LWEBridge.rowTest, frodoRowTest, rowTester]
    have hblock :
        ((LWEBridge.design p.d p.n).symm (LWEBridge.blocks p.d p.n X).1,
          fun col => (LWEBridge.vec p.d p.n).symm ((LWEBridge.blocks p.d p.n X).2 col)) =
        (joinDesign (2 ^ p.d) p.n 8).symm X := by
      apply (joinDesign (2 ^ p.d) p.n 8).injective
      rw [Equiv.apply_symm_apply]
      funext idx
      refine Fin.addCases (fun i => ?_) (fun i => ?_) idx
      · funext j
        change Fin.append (Matrix.transpose ((LWEBridge.design p.d p.n).symm (LWEBridge.blocks p.d p.n X).1))
          (fun col => (LWEBridge.vec p.d p.n).symm ((LWEBridge.blocks p.d p.n X).2 col)) (Fin.castAdd 8 i) j =
          X (Fin.castAdd 8 i) j
        erw [Fin.append_left]
        change (LWEBridge.residue p.d).symm (LWEBridge.residue p.d (X (Fin.castAdd 8 i) j)) = _
        exact (LWEBridge.residue p.d).symm_apply_apply _
      · funext j
        change Fin.append (Matrix.transpose ((LWEBridge.design p.d p.n).symm (LWEBridge.blocks p.d p.n X).1))
          (fun col => (LWEBridge.vec p.d p.n).symm ((LWEBridge.blocks p.d p.n X).2 col)) (Fin.natAdd p.n i) j =
          X (Fin.natAdd p.n i) j
        erw [Fin.append_right]
        change (LWEBridge.residue p.d).symm (LWEBridge.residue p.d (X (Fin.natAdd p.n i) j)) = _
        exact (LWEBridge.residue p.d).symm_apply_apply _
    have hlab :
        ((LWEBridge.vec p.d p.n).symm (LWEBridge.labels p.d p.n y).1,
          (LWEBridge.vec p.d 8).symm (LWEBridge.labels p.d p.n y).2) =
        (joinRows (2 ^ p.d) p.n 8).symm y := by
      apply Prod.ext
      · funext i
        change (LWEBridge.residue p.d).symm (LWEBridge.residue p.d (y (Fin.castAdd 8 i))) = _
        rw [(LWEBridge.residue p.d).symm_apply_apply]; rfl
      · funext i
        change (LWEBridge.residue p.d).symm (LWEBridge.residue p.d (y (Fin.natAdd p.n i))) = _
        rw [(LWEBridge.residue p.d).symm_apply_apply]; rfl
    rw [hblock, hlab]
  rw [hfn]

/-- **Multi-user, multi-challenge FrodoPKE single-branch event gap to uniform-secret
decision-LWE (Theorems 3 + 4):**
`|win (realMulti) - win (idealMulti)| ≤ (8u) · ε_col^unif + (8uc) · ε_row^unif + (8u + 8uc) / 2^t`. -/
theorem frodo_multiuser_uniform_secret_event [NeZero u] [NeZero c]
    (p : Profile) (t : ℕ) (ψ : PMF (LWEBridge.Z p.d))
    (F : (Fin u → Design (2 ^ p.d) p.n 8) → (Fin u → UserRows (2 ^ p.d) p.n 8 8 c) → PMF Bool) :
    let sel := Figure5IdealGenUniformSecret.selector p t
    let C := LWEBridge.columnTest p.d p.n (frodoColTest p (multiColDistinguisher ψ F))
    let R := LWEBridge.rowTest p.d p.n (frodoRowTest p (multiRowDistinguisher ψ F))
    |win (realMulti (q := 2 ^ p.d) ψ F) - win (idealMulti (q := 2 ^ p.d) F)| ≤
      ((8 * u : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel C +
      ((8 * u * c : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel R +
      ((8 * u + 8 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ t := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  let sel := Figure5IdealGenUniformSecret.selector p t
  let C := LWEBridge.columnTest p.d p.n (frodoColTest p (multiColDistinguisher ψ F))
  let R := LWEBridge.rowTest p.d p.n (frodoRowTest p (multiRowDistinguisher ψ F))
  have hbase := event_gap_single_secret (q := 2 ^ p.d) (n := p.n) (nb := 8) (mb := 8) ψ F
  rw [ordinaryAdv_eq_colAdv p ψ, ← row_ordinary, rowAdv_eq_frodoRowAdv p ψ] at hbase
  have hc := NormalGame.reduction_bound ψ sel C
  have hr := NormalGame.reduction_bound ψ sel R
  rw [← LWEBridge.column_adv] at hc
  rw [← LWEBridge.row_adv] at hr
  have hab := Figure5IdealGenUniformSecret.selector_abort p t
  change NormalGame.abort sel ≤ 1 / (2 : ℝ) ^ t at hab
  have hc' : PKE.colAdv (LWEBridge.law ψ) (frodoColTest p (multiColDistinguisher ψ F)) ≤
      LWEBridge.uniformSecretAdv ψ sel C + 1 / (2 : ℝ) ^ t := by
    unfold LWEBridge.uniformSecretAdv; linarith
  have hr' : PKE.rowAdv (LWEBridge.law ψ) (frodoRowTest p (multiRowDistinguisher ψ F)) ≤
      LWEBridge.uniformSecretAdv ψ sel R + 1 / (2 : ℝ) ^ t := by
    unfold LWEBridge.uniformSecretAdv; linarith
  have h1 := mul_le_mul_of_nonneg_left hc' (show (0 : ℝ) ≤ (u * 8 : ℕ) by positivity)
  have h2 := mul_le_mul_of_nonneg_left hr' (show (0 : ℝ) ≤ (u * c * 8 : ℕ) by positivity)
  have h3 : ((u * 8 : ℕ) : ℝ) * (1 / (2 : ℝ) ^ t) + ((u * c * 8 : ℕ) : ℝ) * (1 / (2 : ℝ) ^ t) =
      ((8 * u + 8 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ t := by
    push_cast; ring
  have h4 : ((u * 8 : ℕ) : ℝ) = ((8 * u : ℕ) : ℝ) := by push_cast; ring
  have h5 : ((u * c * 8 : ℕ) : ℝ) = ((8 * u * c : ℕ) : ℝ) := by push_cast; ring
  calc
    |win (realMulti (q := 2 ^ p.d) ψ F) - win (idealMulti (q := 2 ^ p.d) F)|
        ≤ ((u * 8 : ℕ) : ℝ) * PKE.colAdv (LWEBridge.law ψ) (frodoColTest p (multiColDistinguisher ψ F)) +
          ((u * c * 8 : ℕ) : ℝ) * PKE.rowAdv (LWEBridge.law ψ) (frodoRowTest p (multiRowDistinguisher ψ F)) := hbase
    _ ≤ ((u * 8 : ℕ) : ℝ) * (LWEBridge.uniformSecretAdv ψ sel C + 1 / (2 : ℝ) ^ t) +
        ((u * c * 8 : ℕ) : ℝ) * (LWEBridge.uniformSecretAdv ψ sel R + 1 / (2 : ℝ) ^ t) := add_le_add h1 h2
    _ = ((8 * u : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel C +
        ((8 * u * c : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel R +
        ((8 * u + 8 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ t := by
      rw [mul_add, mul_add, ← h3, h4, h5]; ring

/-- **Multi-user, multi-challenge FrodoPKE normalized `IND_{c, u}-CPA` to
uniform-secret decision-LWE (Theorems 3 + 4):**
`2 |win - 1/2| ≤ (16u) · ε_col^unif + (16uc) · ε_row^unif + (16u + 16uc) / 2^t`. -/
theorem frodo_multiuser_uniform_secret [NeZero u] [NeZero c]
    (p : Profile) (t : ℕ) (ψ : PMF (LWEBridge.Z p.d))
    (A : MultiAdversary (2 ^ p.d) p.n 8 8 u c Msg St)
    (encode : Msg → Mat (2 ^ p.d) 8 8) :
    let sel := Figure5IdealGenUniformSecret.selector p t
    let C := LWEBridge.columnTest p.d p.n (frodoColTest p (multiColDistinguisher ψ (multiJudge A encode)))
    let R := LWEBridge.rowTest p.d p.n (frodoRowTest p (multiRowDistinguisher ψ (multiJudge A encode)))
    2 * |win (multiIndCpaGame (q := 2 ^ p.d) ψ A encode) - 1 / 2| ≤
      ((16 * u : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel C +
      ((16 * u * c : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel R +
      ((16 * u + 16 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ t := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  rw [← realMulti_eq_multiIndCpaGame, ← idealMulti_win A encode]
  have h := frodo_multiuser_uniform_secret_event p t ψ (multiJudge A encode)
  have h2 := mul_le_mul_of_nonneg_left h (by norm_num : (0 : ℝ) ≤ 2)
  refine h2.trans_eq ?_
  push_cast; ring

/-! ### Part 5: Fully Adaptive Interactive Multi-User, Multi-Challenge `IND_{c, u}-CPA`

An adaptive adversary receives all `u` public keys `(A_j, B_j)` and interacts
with a Left-or-Right challenge oracle taking `(j, m₀, m₁)` (up to `c` queries
per user `j : Fin u`, interleaved arbitrarily with private randomness and
chosen adaptively after seeing earlier ciphertexts). Because `realMulti` and
`idealMulti` take an arbitrary kernel `F`, both the tight multi-instance matrix
LWE reduction and the sharp `16u + 16uc` uniform-secret LWE reduction extend
directly to fully adaptive `IND_{c, u}-CPA`. -/

/-- Interactive multi-user LR challenge tree: at each step the adversary either
outputs its Boolean guess, draws from an arbitrary PMF `d` of private coins, or
submits an adaptive LR query `(j, m₀, m₁)` to user `j : Fin u` (answered by the
next unused slot of user `j`, up to `c` per user). -/
inductive AdaptiveTree (q n nb mb u : ℕ) (Msg : Type) : Type 1
  | done (out : Bool)
  | sample {α : Type} (d : PMF α) (k : α → AdaptiveTree q n nb mb u Msg)
  | challenge (j : Fin u) (m₀ m₁ : Msg) (k : Body q n nb mb → AdaptiveTree q n nb mb u Msg)

/-- Execute an adaptive tree on bit `b` using pre-sampled encryption blocks `rs`,
tracking the per-user query counter `used : Fin u → ℕ` (queries past `c` return `false`). -/
def runAdaptive (encode : Msg → Mat q mb nb) (b : Bool)
    (rs : Fin u → UserRows q n nb mb c) (used : Fin u → ℕ) :
    AdaptiveTree q n nb mb u Msg → PMF Bool
  | .done out => PMF.pure out
  | .sample d k => d.bind fun a => runAdaptive encode b rs used (k a)
  | .challenge j m₀ m₁ k =>
    if h : used j < c then
      let ct := body (rs j ⟨used j, h⟩) (encode (if b then m₁ else m₀))
      runAdaptive encode b rs (Function.update used j (used j + 1)) (k ct)
    else PMF.pure false

/-- Fully adaptive multi-user `IND_{c, u}-CPA` adversary. -/
abbrev AdaptiveAdversary (q n nb mb u : ℕ) (Msg : Type) :=
  (Fin u → Mat q n n) → (Fin u → Mat q n nb) → AdaptiveTree q n nb mb u Msg

/-- Fixed-bit kernel for an adaptive adversary. -/
def adaptiveBranch (A : AdaptiveAdversary q n nb mb u Msg) (encode : Msg → Mat q mb nb)
    (b : Bool) (X : Fin u → Design q n nb) (rs : Fin u → UserRows q n nb mb c) : PMF Bool :=
  runAdaptive encode b rs (fun _ => 0) (A (fun j => (X j).1) (fun j => columns (X j).2))

/-- Scored adaptive `IND_{c, u}-CPA` kernel (`b ← {0, 1}`, win iff `out == b`). -/
def adaptiveJudge (A : AdaptiveAdversary q n nb mb u Msg) (encode : Msg → Mat q mb nb)
    (X : Fin u → Design q n nb) (rs : Fin u → UserRows q n nb mb c) : PMF Bool :=
  PKE.coin.bind fun b => (adaptiveBranch A encode b X rs).map (fun g => g == b)

/-- Adaptive blinding: shifting only the *unconsumed* uniform row blocks `(j, k)`
with `k ≥ used j` preserves the uniform distribution while eliminating the
message `encode(m_b)` at every adaptive query. -/
private theorem runAdaptive_blind (X : Fin u → Design q n nb) (encode : Msg → Mat q mb nb)
    (b : Bool) (used : Fin u → ℕ) (tree : AdaptiveTree q n nb mb u Msg) :
    (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
      (fun rs => runAdaptive encode b rs used tree) =
    (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
      (fun rs => runAdaptive encode false rs used tree) := by
  induction tree generalizing used with
  | done out => rfl
  | sample d k ih =>
    simp only [runAdaptive]
    rw [PMF.bind_comm _ d, PMF.bind_comm _ d]
    exact congrArg d.bind (funext fun a => ih a used)
  | challenge j m₀ m₁ k ih =>
    simp only [runAdaptive]
    by_cases h : used j < c
    · simp only [dif_pos h]
      let idx : Fin c := ⟨used j, h⟩
      let Δ : Mat q mb nb := encode (if b then m₁ else m₀) - encode m₀
      let setCell (rs : Fin u → UserRows q n nb mb c) (v : Fin mb → Row q n nb) :
          Fin u → UserRows q n nb mb c :=
        fun j' k' => if j' = j ∧ k' = idx then v else rs j' k'
      have hrest : ∀ (rs : Fin u → UserRows q n nb mb c) (v₁ v₂ : Fin mb → Row q n nb)
          (b' : Bool) (t' : AdaptiveTree q n nb mb u Msg) (u' : Fin u → ℕ),
          (∀ j', used j' ≤ u' j') → used j < u' j →
          runAdaptive encode b' (setCell rs v₁) u' t' = runAdaptive encode b' (setCell rs v₂) u' t' := by
        intro rs v₁ v₂ b' t'
        induction t' with
        | done _ => intro _ _ _; rfl
        | sample d k' ih' =>
          intro u' hge hlt
          simp only [runAdaptive]
          exact congrArg d.bind (funext fun a => ih' a u' hge hlt)
        | challenge j' m₀' m₁' k' ih' =>
          intro u' hge hlt
          simp only [runAdaptive]
          by_cases h' : u' j' < c
          · simp only [dif_pos h']
            have hne : ¬ (j' = j ∧ (⟨u' j', h'⟩ : Fin c) = idx) := by
              rintro ⟨rfl, hfin⟩
              have : u' j' = used j' := congrArg Fin.val hfin
              omega
            have hcell : setCell rs v₁ j' ⟨u' j', h'⟩ = setCell rs v₂ j' ⟨u' j', h'⟩ := by
              simp [setCell, hne]
            rw [hcell]
            apply ih' _ (Function.update u' j' (u' j' + 1))
            · intro i; by_cases hi : i = j'
              · subst hi; simp; have := hge i; omega
              · simp [Function.update_of_ne hi, hge i]
            · by_cases hi : j = j'
              · subst hi; simp; omega
              · simp [Function.update_of_ne hi, hlt]
          · simp only [dif_neg h']
      have hdraw (F : (Fin u → UserRows q n nb mb c) → PMF Bool) :
          (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind F =
          (inds mb (fun _ => flatRow q n nb (X j))).bind fun slot =>
            (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind fun rs =>
              F (setCell rs slot) := by
        have h1 : (inds u (fun j' => flatUserRows q n nb mb c (X j'))) =
            (inds mb (fun _ => flatRow q n nb (X j))).bind fun slot =>
              (inds u (fun j' => flatUserRows q n nb mb c (X j'))).map (fun rs => setCell rs slot) := by
          ext rs
          rw [PMF.bind_apply, tsum_eq_single (rs j idx)]
          · rw [PMF.map_apply]
            have hflat_all : inds u (fun j' => flatUserRows q n nb mb c (X j')) =
                PMF.uniformOfFintype (Fin u → UserRows q n nb mb c) := by
              simp only [flatUserRows, flatRow, inds_uniform]
            have hcard : inds mb (fun _ => flatRow q n nb (X j)) (rs j idx) =
                ((Fintype.card (Fin mb → Row q n nb) : ENNReal))⁻¹ := by
              rw [flatRow, inds_uniform, PMF.uniformOfFintype_apply]
            have hset_card : (Finset.univ.filter fun a : Fin u → UserRows q n nb mb c =>
                rs = setCell a (rs j idx)).card = Fintype.card (Fin mb → Row q n nb) := by
              let e : (Fin mb → Row q n nb) ≃
                  {a : Fin u → UserRows q n nb mb c // rs = setCell a (rs j idx)} :=
                { toFun := fun v => ⟨setCell rs v, by
                    funext j' k'; by_cases hjk : j' = j ∧ k' = idx
                    · rcases hjk with ⟨rfl, rfl⟩; simp [setCell]
                    · simp [setCell, hjk]⟩
                  invFun := fun a => a.1 j idx
                  left_inv := fun v => by simp [setCell]
                  right_inv := fun a => by
                    apply Subtype.ext; funext j' k'
                    by_cases hjk : j' = j ∧ k' = idx
                    · rcases hjk with ⟨rfl, rfl⟩; simp [setCell]
                    · have := congrFun (congrFun a.2 j') k'; simp [setCell, hjk] at this ⊢; exact this }
              rw [← Fintype.card_subtype, ← Fintype.card_congr e]
            rw [tsum_fintype, ← Finset.sum_filter]
            simp_rw [hflat_all, PMF.uniformOfFintype_apply, Finset.sum_const, nsmul_eq_mul, hset_card, hcard]
            have hne0 : (Fintype.card (Fin mb → Row q n nb) : ENNReal) ≠ 0 :=
              Nat.cast_ne_zero.mpr Fintype.card_ne_zero
            have hneT : (Fintype.card (Fin mb → Row q n nb) : ENNReal) ≠ ⊤ := ENNReal.natCast_ne_top _
            rw [← mul_assoc, ENNReal.inv_mul_cancel hne0 hneT, one_mul]
          · intro slot hne
            have hall : ∀ a, rs ≠ setCell a slot := fun a heq =>
              hne (by have := congrFun (congrFun heq j) idx; simpa [setCell] using this.symm)
            simp [PMF.map_apply, hall]
        conv_lhs => rw [h1, PMF.bind_bind]
        apply congrArg (inds mb _).bind; funext slot
        rw [PMF.bind_map]; rfl
      rw [hdraw, hdraw]
      have hshift_slot : (inds mb (fun _ => flatRow q n nb (X j))).map
          (fun slot i => shiftRow (Δ i) (slot i)) = inds mb (fun _ => flatRow q n nb (X j)) := by
        refine (inds_map mb (fun _ => flatRow q n nb (X j)) (fun i r => shiftRow (Δ i) r)).trans ?_
        congr 1; funext i; exact PKE.map_uniform_equiv (shiftRow (Δ i))
      conv_rhs => rw [← hshift_slot, PMF.bind_map]
      apply congrArg (inds mb _).bind; funext slot
      dsimp only [Function.comp_apply]
      have hct : body (fun i => shiftRow (Δ i) (slot i)) (encode m₀) =
          body slot (encode (if b then m₁ else m₀)) := by
        simp only [body, shiftRow, Δ]
        apply Prod.ext
        · rfl
        · funext i l
          change ((slot i).2 l + (encode (if b then m₁ else m₀) i l - encode m₀ i l)) + encode m₀ i l =
            (slot i).2 l + encode (if b then m₁ else m₀) i l
          ring
      have hge_upd : ∀ i, used i ≤ Function.update used j (used j + 1) i := fun i => by
        by_cases hi : i = j
        · subst hi; simp
        · simp [Function.update_of_ne hi]
      have hlt_upd : used j < Function.update used j (used j + 1) j := by simp
      have hinner_lhs :
          (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode b (setCell rs slot) (Function.update used j (used j + 1))
              (k (body (setCell rs slot j idx) (encode (if b then m₁ else m₀))))) =
          (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode b rs (Function.update used j (used j + 1))
              (k (body slot (encode (if b then m₁ else m₀))))) := by
        apply congrArg (inds u _).bind; funext rs
        have hsc : setCell rs slot j idx = slot := by simp [setCell]
        rw [hsc]
        have hself : setCell rs (rs j idx) = rs := by
          funext j' k'; by_cases hjk : j' = j ∧ k' = idx
          · rcases hjk with ⟨rfl, rfl⟩; simp [setCell]
          · simp [setCell, hjk]
        conv_rhs => rw [← hself]
        exact hrest rs slot (rs j idx) b _ (Function.update used j (used j + 1)) hge_upd hlt_upd
      have hinner_rhs :
          (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode false (setCell rs (fun i => shiftRow (Δ i) (slot i)))
              (Function.update used j (used j + 1))
              (k (body (setCell rs (fun i => shiftRow (Δ i) (slot i)) j idx) (encode m₀)))) =
          (inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode false rs (Function.update used j (used j + 1))
              (k (body slot (encode (if b then m₁ else m₀))))) := by
        apply congrArg (inds u _).bind; funext rs
        have hsc : setCell rs (fun i => shiftRow (Δ i) (slot i)) j idx = fun i => shiftRow (Δ i) (slot i) := by
          simp [setCell]
        rw [hsc, hct]
        have hself : setCell rs (rs j idx) = rs := by
          funext j' k'; by_cases hjk : j' = j ∧ k' = idx
          · rcases hjk with ⟨rfl, rfl⟩; simp [setCell]
          · simp [setCell, hjk]
        conv_rhs => rw [← hself]
        exact hrest rs (fun i => shiftRow (Δ i) (slot i)) (rs j idx) false _
          (Function.update used j (used j + 1)) hge_upd hlt_upd
      change ((inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode b (setCell rs slot) (Function.update used j (used j + 1))
              (k (body (setCell rs slot j idx) (encode (if b then m₁ else m₀)))))) =
          ((inds u (fun j' => flatUserRows q n nb mb c (X j'))).bind
            (fun rs => runAdaptive encode false (setCell rs (fun i => shiftRow (Δ i) (slot i)))
              (Function.update used j (used j + 1))
              (k (body (setCell rs (fun i => shiftRow (Δ i) (slot i)) j idx) (encode m₀)))))
      rw [hinner_lhs, hinner_rhs]
      exact ih (body slot (encode (if b then m₁ else m₀))) (Function.update used j (used j + 1))
    · simp only [dif_neg h]

theorem idealMulti_adaptive_win (c : ℕ) (A : AdaptiveAdversary q n nb mb u Msg)
    (encode : Msg → Mat q mb nb) :
    win (idealMulti (c := c) (adaptiveJudge (c := c) A encode)) = 1 / 2 := by
  have hcoin : idealMulti (c := c) (adaptiveJudge (c := c) A encode) = PKE.coin := by
    unfold idealMulti adaptiveJudge
    conv_rhs => rw [← PMF.bind_const (inds u (fun _ => drawDesign q n nb)) PKE.coin]
    apply congrArg (inds u _).bind; funext X
    rw [PMF.bind_comm]
    let base := (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
      (fun rs => adaptiveBranch (c := c) A encode false X rs)
    have heq (b : Bool) :
        (inds u (fun j => flatUserRows q n nb mb c (X j))).bind
          (fun rs => (adaptiveBranch (c := c) A encode b X rs).map (fun g => g == b)) =
        base.map (fun g => g == b) := by
      rw [← PMF.map_bind]
      exact congrArg (fun p => p.map (fun g => g == b))
        (runAdaptive_blind (c := c) X encode b (fun _ => 0) _)
    conv_lhs => arg 2; ext b; rw [heq]
    change PKE.coin.bind (fun b => base.bind (fun g => PMF.pure (g == b))) = PKE.coin
    rw [PMF.bind_comm]
    change base.bind (fun g => PKE.coin.map (fun b => g == b)) = PKE.coin
    simp only [PKE.guess_coin, PMF.bind_const]
  rw [hcoin, win, PKE.coin, PMF.uniformOfFintype_apply]; norm_num

/-- **Fully adaptive interactive `IND_{c, u}-CPA` → tight multi-instance matrix
decision-LWE (factor `2 + 2`, ZERO `u`, `c`, `nb`, or `mb` loss).** -/
theorem adaptive_matrix_bound (c : ℕ) (χ : PMF (ZMod q))
    (A : AdaptiveAdversary q n nb mb u Msg) (encode : Msg → Mat q mb nb) :
    2 * |win (realMulti (c := c) χ (adaptiveJudge (c := c) A encode)) - 1 / 2| ≤
      2 * multiMatrixColAdv u nb χ (matrixColTest (c := c) χ (adaptiveJudge (c := c) A encode)) +
      2 * multiMatrixRowAdv u c mb χ (adaptiveJudge (c := c) A encode) := by
  rw [← idealMulti_adaptive_win c A encode]
  linarith [event_gap_matrix (c := c) χ (adaptiveJudge (c := c) A encode)]

/-- **Fully adaptive interactive FrodoPKE `IND_{c, u}-CPA` → uniform-secret
decision-LWE (Theorems 3 + 4, saving a factor of `c` on public keys):**
`2 |win - 1/2| ≤ (16u) · ε_col^unif + (16uc) · ε_row^unif + (16u + 16uc) / 2^t`. -/
theorem adaptive_frodo_uniform_secret [NeZero u] [NeZero c]
    (p : Profile) (t : ℕ) (ψ : PMF (LWEBridge.Z p.d))
    (A : AdaptiveAdversary (2 ^ p.d) p.n 8 8 u Msg)
    (encode : Msg → Mat (2 ^ p.d) 8 8) :
    let sel := Figure5IdealGenUniformSecret.selector p t
    let C := LWEBridge.columnTest p.d p.n (frodoColTest p (multiColDistinguisher ψ (adaptiveJudge (c := c) A encode)))
    let R := LWEBridge.rowTest p.d p.n (frodoRowTest p (multiRowDistinguisher ψ (adaptiveJudge (c := c) A encode)))
    2 * |win (realMulti (q := 2 ^ p.d) (c := c) ψ (adaptiveJudge (c := c) A encode)) - 1 / 2| ≤
      ((16 * u : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel C +
      ((16 * u * c : ℕ) : ℝ) * LWEBridge.uniformSecretAdv ψ sel R +
      ((16 * u + 16 * u * c : ℕ) : ℝ) / (2 : ℝ) ^ t := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  rw [← idealMulti_adaptive_win c A encode]
  have h := frodo_multiuser_uniform_secret_event p t ψ (adaptiveJudge (c := c) A encode)
  have h2 := mul_le_mul_of_nonneg_left h (by norm_num : (0 : ℝ) ≤ 2)
  refine h2.trans_eq ?_
  push_cast; ring

end
end Frodo.Security.Theorem3MultiUser
