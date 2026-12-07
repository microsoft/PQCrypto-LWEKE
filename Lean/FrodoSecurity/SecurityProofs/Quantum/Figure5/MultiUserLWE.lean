import SecurityProofs.Quantum.Figure5.SingleUserLWE
import SecurityProofs.Quantum.SlotCompileCorrect
import SecurityProofs.Quantum.SlotAveraging
import SecurityProofs.Quantum.MultiCoins

/-! # End-to-End Multi-User (`u, c ≥ 1`) Quantum Figure 5 IND-CCA → Uniform-Secret LWE

Closes all four remaining multi-user gaps between Theorem 2 and Theorems 3–4
across all twelve FrodoKEM profiles (both ideal SHAKE and ideal AES matrix
generators):

1. **Full coherent multi-user quantum oracles (`MultiExtController p Z u`):**
   coherent superposition access to ALL SIX FrodoKEM symmetric primitives —
   `G₁`, `G₂`, `F`, `Gen` (ideal SHAKE rows or ideal AES permutations,
   unbounded queries), `0x5F` (`qK` queries), and `0x96` (`qE` queries) —
   alongside adaptive classical `Challenge(j)` (up to `cap` per user) and
   adaptive classical `Decaps(j, ct)` across all `u` users;
2. **Decoupled shared raw-byte noise-expansion table `T`** across all `u` users
   and `cap` slots (with exact budgets `qK' = qK + (u - 1)` and
   `qE' = qE + (u * cap - 1) + qD`);
3. **Exact non-vacuous paper Rényi switch `s = 32n + 64`** (`transfer p 1 1`,
   factor `1.946 / 1.550 / 3.118`, independent of `u, cap, q, qD, qK, qE`),
   keeping all simulated users and slots at exact finite Table 3 noise;
4. **Ideal SHAKE / ideal AES `Gen` → uniform `A` (`1 / acceptance p`) → `8 + 8`
   Theorem 3 + Theorem 4 uniform-secret exact rounded-Gaussian decision-LWE**
   via direct compilation to `Figure5QuantumSingleUser.one_to_lwe`. -/

namespace Frodo.Security.Figure5QuantumMultiUser
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA
open Figure5Expansion hiding Table
open Figure5MixtureSecurity QuantumPuncture QuantumDecapInstrument Sequence SHAKEMatrix
open QuantumSlotCompile QuantumMultiCoins Figure5QuantumSingleUser
open Figure5FreshGenSource (law family)
open Figure5FreshMatrixOracle (Table)
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives Bytes)
open scoped Classical
noncomputable section
local instance (d : ℕ) : CommRing (Algebraic.Residue d) := Fin.instCommRing (2 ^ d)
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
set_option maxRecDepth 7000

open private Figure5CoeffPKE.key_raw Figure5CoeffPKE.enc_raw from SecurityProofs.Figure5.CoeffPKE
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5SlotHybrid.enc Figure5SlotHybrid.raw Figure5SlotHybrid.dec from SecurityProofs.Figure5.SlotHybrid

private local instance matFin (d r c : ℕ) : Fintype (Algebraic.Mat d r c) :=
  inferInstanceAs (Fintype (Fin r → Fin c → Algebraic.Residue d))
private local instance matNonempty (d r c : ℕ) : Nonempty (Algebraic.Mat d r c) := ⟨fun _ _ => 0⟩
private local instance rowKeyNonempty (p : Profile) : Nonempty (Row p .key) := ⟨Vector.replicate _ 0⟩
private local instance rowEncNonempty (p : Profile) : Nonempty (Row p .enc) := ⟨Vector.replicate _ 0⟩
private local instance bytesNonempty (k : ℕ) : Nonempty (Bytes k) := ⟨Vector.replicate k 0⟩
private local instance fieldNonempty (p : Profile) : Nonempty (Field p) := ⟨Vector.replicate _ 0⟩
private local instance pairNonempty (p : Profile) : Nonempty (Pair p) := ⟨(Vector.replicate _ 0, Vector.replicate _ 0)⟩
private local instance localKeyFin (p : Profile) : Fintype (QuantumMultiSource.LocalKey p) :=
  inferInstanceAs (Fintype (Pub p × Algebraic.Mat p.d p.n 8 × Field p))

/-! ### Part 1: Exact Householder State-Preparation Unitary -/

section Householder
variable {Z : Type} [Fintype Z]

/-- Householder reflection linear map about hyperplane orthogonal to `w`. -/
private def householderMap (w : State Z) : State Z →ₗ[ℂ] State Z where
  toFun x := x - (((2 : ℂ) * @inner ℂ _ _ w x) / ((‖w‖ ^ 2 : ℝ) : ℂ)) • w
  map_add' x y := by
    rw [inner_add_right, mul_add, add_div, add_smul]
    abel
  map_smul' c x := by
    rw [inner_smul_right, RingHom.id_apply, smul_sub, smul_smul]
    congr 2; ring

private theorem inner_self_complex (z : State Z) :
    @inner ℂ _ _ z z = ((‖z‖ ^ 2 : ℝ) : ℂ) := by
  have h := inner_self_eq_norm_sq_to_K (𝕜 := ℂ) z
  simpa [Complex.ofReal_pow] using h

private theorem householder_involutive (w : State Z) (hw : w ≠ 0) (x : State Z) :
    householderMap w (householderMap w x) = x := by
  have hw2 : (‖w‖ ^ 2 : ℝ) ≠ 0 := pow_ne_zero 2 (norm_ne_zero_iff.mpr hw)
  have hw2c : (‖w‖ : ℂ) ^ 2 ≠ 0 := pow_ne_zero 2 (Complex.ofReal_ne_zero.mpr (norm_ne_zero_iff.mpr hw))
  have hww : @inner ℂ _ _ w w = ((‖w‖ ^ 2 : ℝ) : ℂ) := inner_self_complex w
  let α : ℂ := ((2 : ℂ) * @inner ℂ _ _ w x) / ((‖w‖ ^ 2 : ℝ) : ℂ)
  change (x - α • w) - (((2 : ℂ) * @inner ℂ _ _ w (x - α • w)) / ((‖w‖ ^ 2 : ℝ) : ℂ)) • w = x
  rw [inner_sub_right, inner_smul_right, hww]
  have hcoeff : ((2 : ℂ) * (@inner ℂ _ _ w x - α * ((‖w‖ ^ 2 : ℝ) : ℂ))) /
      ((‖w‖ ^ 2 : ℝ) : ℂ) = -α := by
    dsimp only [α]
    simp only [Complex.ofReal_pow]
    field_simp [hw2c, Complex.ofReal_ne_zero.mpr (norm_ne_zero_iff.mpr hw)] <;> ring
  rw [hcoeff, neg_smul, sub_neg_eq_add, sub_add_cancel]

private theorem householder_norm (w : State Z) (hw : w ≠ 0) (x : State Z) :
    ‖householderMap w x‖ = ‖x‖ := by
  have hw2c : (‖w‖ : ℂ) ^ 2 ≠ 0 := pow_ne_zero 2 (Complex.ofReal_ne_zero.mpr (norm_ne_zero_iff.mpr hw))
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  have hreal : ∀ z : State Z, (‖z‖ ^ 2 : ℝ) = Complex.re (@inner ℂ _ _ z z) := fun z => by
    rw [inner_self_complex, Complex.ofReal_re]
  rw [hreal, hreal]
  let α : ℂ := ((2 : ℂ) * @inner ℂ _ _ w x) / ((‖w‖ ^ 2 : ℝ) : ℂ)
  have h1 : @inner ℂ _ _ (x - α • w) (x - α • w) =
      @inner ℂ _ _ x x - α * @inner ℂ _ _ x w - starRingEnd ℂ α * @inner ℂ _ _ w x +
      (starRingEnd ℂ α * α) * @inner ℂ _ _ w w := by
    rw [inner_sub_left, inner_sub_right, inner_sub_right, inner_smul_left, inner_smul_right,
      inner_smul_right, inner_smul_left]
    simp only [starRingEnd_apply]
    ring
  have hww : @inner ℂ _ _ w w = ((‖w‖ ^ 2 : ℝ) : ℂ) := inner_self_complex w
  have hxw : @inner ℂ _ _ x w = starRingEnd ℂ (@inner ℂ _ _ w x) := (inner_conj_symm x w).symm
  have hcancel :
      -α * @inner ℂ _ _ x w - starRingEnd ℂ α * @inner ℂ _ _ w x +
      (starRingEnd ℂ α * α) * @inner ℂ _ _ w w = 0 := by
    rw [hww, hxw]
    have hstar : starRingEnd ℂ α =
        ((2 : ℂ) * starRingEnd ℂ (@inner ℂ _ _ w x)) / ((‖w‖ ^ 2 : ℝ) : ℂ) := by
      dsimp only [α]
      rw [map_div₀, map_mul, map_ofNat, Complex.conj_ofReal]
    rw [hstar]
    dsimp only [α]
    simp only [Complex.ofReal_pow]
    field_simp [hw2c]
    ring
  have hinner : @inner ℂ _ _ (householderMap w x) (householderMap w x) = @inner ℂ _ _ x x := by
    change @inner ℂ _ _ (x - α • w) (x - α • w) = _
    rw [h1]
    linear_combination hcancel
  rw [hinner]

/-- Explicit unitary operator mapping unit vector `e₀` to unit vector `v`. -/
def prepareUnit (e₀ v : State Z) (_he : ‖e₀‖ = 1) (_hv : ‖v‖ = 1) : Unitary Z :=
  let ip : ℂ := @inner ℂ _ _ e₀ v
  let φ : ℂ := if ip = 0 then 1 else starRingEnd ℂ ip / (‖ip‖ : ℂ)
  let u : State Z := φ • v
  let w : State Z := e₀ - u
  have hφ : ‖φ‖ = 1 := by
    dsimp only [φ]
    split_ifs with hip
    · simp
    · rw [norm_div, Complex.norm_conj, Complex.norm_real, Real.norm_eq_abs, abs_of_nonneg (norm_nonneg _),
        div_self (norm_ne_zero_iff.mpr hip)]
  have hφ_mul : starRingEnd ℂ φ * φ = 1 := by
    rw [Complex.conj_mul', hφ]; norm_num
  have hφ_mul' : φ * starRingEnd ℂ φ = 1 := by
    rw [Complex.mul_conj', hφ]; norm_num
  let scale : Unitary Z :=
    { toLinearEquiv := LinearEquiv.ofLinear (LinearMap.lsmul ℂ (State Z) (starRingEnd ℂ φ))
        (LinearMap.lsmul ℂ (State Z) φ)
        (LinearMap.ext fun x => by change starRingEnd ℂ φ • (φ • x) = x; rw [smul_smul, hφ_mul, one_smul])
        (LinearMap.ext fun x => by change φ • (starRingEnd ℂ φ • x) = x; rw [smul_smul, hφ_mul', one_smul])
      norm_map' := fun x => by
        change ‖starRingEnd ℂ φ • x‖ = ‖x‖
        rw [norm_smul, Complex.norm_conj, hφ, one_mul] }
  if hw : w = 0 then scale
  else
    let reflU : Unitary Z :=
      { toLinearEquiv := LinearEquiv.ofLinear (householderMap w) (householderMap w)
          (LinearMap.ext fun x => householder_involutive w hw x)
          (LinearMap.ext fun x => householder_involutive w hw x)
        norm_map' := householder_norm w hw }
    reflU.trans scale

theorem prepareUnit_apply (e₀ v : State Z) (he : ‖e₀‖ = 1) (hv : ‖v‖ = 1) :
    prepareUnit e₀ v he hv e₀ = v := by
  let ip : ℂ := @inner ℂ _ _ e₀ v
  let φ : ℂ := if ip = 0 then 1 else starRingEnd ℂ ip / (‖ip‖ : ℂ)
  let u : State Z := φ • v
  let w : State Z := e₀ - u
  have hφ : ‖φ‖ = 1 := by
    dsimp only [φ]
    split_ifs with hip
    · simp
    · rw [norm_div, Complex.norm_conj, Complex.norm_real, Real.norm_eq_abs, abs_of_nonneg (norm_nonneg _),
        div_self (norm_ne_zero_iff.mpr hip)]
  have hφ_inv : starRingEnd ℂ φ * φ = 1 := by
    rw [Complex.conj_mul', hφ]; norm_num
  have hinner_real : @inner ℂ _ _ e₀ u = (‖ip‖ : ℂ) := by
    change @inner ℂ _ _ e₀ (φ • v) = (‖ip‖ : ℂ)
    rw [inner_smul_right]
    dsimp only [φ, ip]
    split_ifs with hip
    · simp [hip]
    · have hn : (‖@inner ℂ _ _ e₀ v‖ : ℂ) ≠ 0 := Complex.ofReal_ne_zero.mpr (norm_ne_zero_iff.mpr hip)
      rw [div_mul_eq_mul_div, Complex.conj_mul', div_eq_iff hn]
      ring
  have hinner_symm : @inner ℂ _ _ u e₀ = (‖ip‖ : ℂ) := by
    rw [← inner_conj_symm, hinner_real, Complex.conj_ofReal]
  have hu_norm : ‖u‖ = 1 := by simp [u, norm_smul, hφ, hv]
  unfold prepareUnit
  dsimp only
  by_cases hw : w = 0
  · rw [dif_pos hw]
    have heu : e₀ = u := sub_eq_zero.mp hw
    change starRingEnd ℂ φ • e₀ = v
    rw [heu, smul_smul, hφ_inv, one_smul]
  · rw [dif_neg hw]
    change starRingEnd ℂ φ • householderMap w e₀ = v
    have hwe : @inner ℂ _ _ w e₀ = (1 - (‖ip‖ : ℂ)) := by
      dsimp only [w]
      rw [inner_sub_left, inner_self_complex, he, hinner_symm]; simp
    have hww : ((‖w‖ ^ 2 : ℝ) : ℂ) = 2 * (1 - (‖ip‖ : ℂ)) := by
      rw [← inner_self_complex w]
      dsimp only [w]
      rw [inner_sub_left, inner_sub_right, inner_sub_right,
        inner_self_complex, inner_self_complex, he, hu_norm,
        hinner_real, hinner_symm]
      simp; ring
    have hw2c : ((‖w‖ ^ 2 : ℝ) : ℂ) ≠ 0 :=
      Complex.ofReal_ne_zero.mpr (pow_ne_zero 2 (norm_ne_zero_iff.mpr hw))
    have hcoeff : ((2 : ℂ) * @inner ℂ _ _ w e₀) / ((‖w‖ ^ 2 : ℝ) : ℂ) = 1 := by
      rw [hwe, hww]
      have hne : (2 : ℂ) * (1 - (‖ip‖ : ℂ)) ≠ 0 := by rwa [← hww]
      exact div_self hne
    have hrefl : householderMap w e₀ = u := by
      change e₀ - (((2 : ℂ) * @inner ℂ _ _ w e₀) / ((‖w‖ ^ 2 : ℝ) : ℂ)) • w = u
      rw [hcoeff, one_smul]
      simp [w]
    rw [hrefl, smul_smul, hφ_inv, one_smul]

end Householder

/-! ### Part 2: Extended Multi-User Quantum Figure 5 Game (All 6 Coherent Oracles) -/

/-- Extended multi-user quantum oracle alphabet: classical ROM/Gen/noise reads
(for honest simulation), plus coherent superposition ports to ALL SIX FrodoKEM
symmetric primitives (`G₁`, `G₂`, `F`, `Gen`, `0x5F`, `0x96`), arbitrary local
unitaries, and projective measurements. -/
inductive ExtOp where
  | rd1 | rd2 | rdF | rdGen | rdKey | rdEnc
  | gate | g1 | g2 | finalHash | genMat | keyNoise | encNoise | observe
deriving DecidableEq

def extSpec (p : Profile) (Z : Type) [Fintype Z] : OracleSpec ExtOp
  | .rd1 => (Pub p, Field p)
  | .rd2 => (Derive p, Pair p)
  | .rdF => (Final p, Field p)
  | .rdGen => (SHAKEMatrix.Seed, Algebraic.Mat p.d p.n p.n)
  | .rdKey => (Seed p, Row p .key)
  | .rdEnc => (Seed p, Row p .enc)
  | .gate => (Unitary Z, Unit)
  | .g1 => (Port (Pub p) (Field p) Z, Unit)
  | .g2 => (Port (Derive p) (Pair p) Z, Unit)
  | .finalHash => (Port (Final p) (Field p) Z, Unit)
  | .genMat => (Port SHAKEMatrix.Seed (Algebraic.Mat p.d p.n p.n) Z, Unit)
  | .keyNoise => (Port (Seed p) (Row p .key) Z, Unit)
  | .encNoise => (Port (Seed p) (Row p .enc) Z, Unit)
  | .observe => (Z → Z, Z)

variable {p : Profile} {Z : Type} [Fintype Z]

abbrev ExtSource (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) :=
  Figure5UserHybrid.Source u (extSpec p Z) (Cipher p) (Field p)

/-- Extended multi-user quantum Figure 5 adversary with coherent access to
`G₁`, `G₂`, `F`, `Gen`, `0x5F`, `0x96`, adaptive `Challenge(j)`, and adaptive
`Decaps(j, ct)` across `u` users. -/
abbrev MultiExtController (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) :=
  Figure5UserHybrid.Attack u (extSpec p Z) (Pub p) (Cipher p) (Field p)

/-- Pure FrodoPKE key reconstruction from matrix `A` and raw `0x5F` noise bytes. -/
def keyFromMatRow (p : Profile) (base : Primitives) (z : Bytes 16)
    (A : Algebraic.Mat p.d p.n p.n) (rawKey : Row p .key) : Pub p × Figure5CoeffPKE.SK p :=
  let o := AlgebraicIetf.ops p base
  let a := o.matrixSeed z
  let row := AdaptiveNoise.readSlots p .key rawKey
  let S : Algebraic.Mat p.d p.n 8 := fun i j => (row (SampleBudget.keyS i j) : Algebraic.Residue p.d)
  let E : Algebraic.Mat p.d p.n 8 := fun i j => (row (SampleBudget.keyE i j) : Algebraic.Residue p.d)
  (⟨a, A * S + E⟩, S)

/-- Pure FrodoPKE encryption from matrix `A` and raw `0x96` noise bytes. -/
def encFromMatRow (p : Profile) (base : Primitives) (pk : Pub p) (m : Field p)
    (A : Algebraic.Mat p.d p.n p.n) (rawEnc : Row p .enc) : Body p :=
  let o := AlgebraicIetf.ops p base
  let row := AdaptiveNoise.readSlots p .enc rawEnc
  let S : Algebraic.Mat p.d 8 p.n := fun i j => (row (SampleBudget.encS' i j) : Algebraic.Residue p.d)
  let E : Algebraic.Mat p.d 8 p.n := fun i j => (row (SampleBudget.encE' i j) : Algebraic.Residue p.d)
  let E₂ : Algebraic.Mat p.d 8 8 := fun i j => (row (SampleBudget.encE'' i j) : Algebraic.Residue p.d)
  ⟨S * A + E, S * pk.B + E₂ + o.encode m⟩

theorem keyFromMatRow_eq (p : Profile) (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (r : Seed p) (z : Bytes 16) :
    let pr := primitives p (family p base G) T
    let sA := (SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)
    keyFromMatRow p base z (G sA) (T .key r) =
      Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) ((AlgebraicIetf.ops p pr).matrixSeed z) r := by
  dsimp only
  rw [Figure5CoeffPKE.key_raw p (family p base G) T r z]
  dsimp only [keyFromMatRow, Figure5CoeffPKE.keyAt]
  rw [Figure5FreshGenSource.matrixSeed_eq p base G z]
  have hg := Figure5FreshGenSource.gen_eq p base G
    ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z))
  erw [Equiv.apply_symm_apply] at hg
  erw [hg]

theorem encFromMatRow_eq (p : Profile) (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (pk : Pub p) (m : Field p) (r : Seed p) :
    let pr := primitives p (family p base G) T
    let sA := (SeededEncryption.bytesEquiv 16).symm pk.seedA
    encFromMatRow p base pk m (G sA) (T .enc r) =
      (pke p pr).encrypt pk m r := by
  dsimp only
  change _ = Algebraic.encrypt (AlgebraicIetf.ops p (primitives p (family p base G) T)) pk m r
  rw [Figure5CoeffPKE.enc_raw p (family p base G) T pk m r]
  dsimp only [encFromMatRow, Figure5CoeffPKE.encAt]
  rw [Figure5FreshGenSource.encode_eq p base G m]
  have hg := Figure5FreshGenSource.gen_eq p base G ((SeededEncryption.bytesEquiv 16).symm pk.seedA)
  erw [Equiv.apply_symm_apply] at hg
  erw [hg]

theorem dec_indep (p : Profile) (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (sk : Figure5CoeffPKE.SK p) (c : Body p) :
    (pke p (primitives p (family p base G) T)).decrypt sk c =
      Algebraic.decrypt (AlgebraicIetf.ops p base) sk c := rfl

def extRead (i : ExtOp) (x : (extSpec p Z).domain i) :
    PublicComp (extSpec p Z) ((extSpec p Z).range i) :=
  Figure5UserHybrid.ask (O := PublicOracles (extSpec p Z)) (.inr i) x

/-- Oracle-based Figure 5 KEM using explicit `.rdGen`, `.rdKey`, `.rdEnc` reads
(completely independent of `G` and `T`!). -/
def extScheme (p : Profile) (base : Primitives) :
    KEM (extSpec p Z) (Pub p) (QuantumMultiSource.LocalKey p) (Cipher p) (Field p) where
  keygen := do
    let r ← liftM (Games.uniform (Seed p))
    let z ← liftM (Games.uniform (Bytes 16))
    let sA := (SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)
    let A ← extRead (Z := Z) .rdGen sA
    let rk ← extRead (Z := Z) .rdKey r
    let (pk, sk) := keyFromMatRow p base z A rk
    let k ← liftM (Games.uniform (Field p))
    return (pk, pk, sk, k)
  encaps pk := do
    let m ← liftM (Games.uniform (Field p))
    let s ← liftM (Games.uniform (Salt p))
    let d ← extRead (Z := Z) .rd1 pk
    let v ← extRead (Z := Z) .rd2 (d, m, s)
    let A ← extRead (Z := Z) .rdGen ((SeededEncryption.bytesEquiv 16).symm pk.seedA)
    let re ← extRead (Z := Z) .rdEnc v.1
    let c := encFromMatRow p base pk m A re
    let z ← extRead (Z := Z) .rdF (c, s, v.2)
    return ((c, s), z)
  decaps ks ct := do
    let d ← extRead (Z := Z) .rd1 ks.1
    let m := Algebraic.decrypt (AlgebraicIetf.ops p base) ks.2.1 ct.1
    let v ← extRead (Z := Z) .rd2 (d, m, ct.2)
    let A ← extRead (Z := Z) .rdGen ((SeededEncryption.bytesEquiv 16).symm ks.1.seedA)
    let re ← extRead (Z := Z) .rdEnc v.1
    let yes ← extRead (Z := Z) .rdF (ct.1, ct.2, v.2)
    let no ← extRead (Z := Z) .rdF (ct.1, ct.2, ks.2.2)
    return if ct.1 = encFromMatRow p base ks.1 m A re then yes else no

def extStep (G : Table p) (T : Figure5Expansion.Table p) (g : G₁ p) (h : G₂ p) (f : F p)
    (i : ExtOp) : (extSpec p Z).domain i → ((extSpec p Z).range i → State Z → ℝ) → State Z → ℝ :=
  match i with
  | .rd1 => fun a k v => k (g a) v
  | .rd2 => fun a k v => k (h a) v
  | .rdF => fun a k v => k (f a) v
  | .rdGen => fun a k v => k (G a) v
  | .rdKey => fun a k v => k (T .key a) v
  | .rdEnc => fun a k v => k (T .enc a) v
  | .gate => fun (U : Unitary Z) k v => k () (U v)
  | .g1 => fun P k v => k () (fixedQuery P g v)
  | .g2 => fun P k v => k () (fixedQuery P h v)
  | .finalHash => fun P k v => k () (fixedQuery P f v)
  | .genMat => fun P k v => k () (fixedQuery P G v)
  | .keyNoise => fun P k v => k () (fixedQuery P (T .key) v)
  | .encNoise => fun P k v => k () (fixedQuery P (T .enc) v)
  | .observe => fun L k v => ∑ o : Z, k o (MeasNoRecord.project L v o)

def extRun {X : Type} (G : Table p) (T : Figure5Expansion.Table p) (g : G₁ p) (h : G₂ p) (f : F p)
    (P : PublicComp (extSpec p Z) X) (endScore : X → State Z → ℝ) : State Z → ℝ :=
  P.construct' (C := fun _ => State Z → ℝ) endScore (fun i => match i with
    | .inl k => fun _ _ next v => (∑ j : Fin (k + 1), next j v) / (k + 1)
    | .inr i => fun x _ next => extStep G T g h f i x next) (fun _ => 0)

theorem extRun_bind {X Y : Type} (G : Table p) (T : Figure5Expansion.Table p)
    (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (extSpec p Z) X)
    (B : X → PublicComp (extSpec p Z) Y) (E : Y → State Z → ℝ) :
    extRun G T g h f (P >>= B) E = extRun G T g h f P (fun x => extRun G T g h f (B x) E) := by
  induction P using OracleComp.inductionOn with
  | pure _ | failure => rfl
  | query_bind i x k ih =>
    rw [bind_assoc]
    rcases i with n | i
    · funext v
      change (∑ j : Fin (n + 1), extRun G T g h f (k j >>= B) E v) / _ = _
      simp_rw [ih]; rfl
    · change extStep G T g h f i x (fun j => extRun G T g h f (k j >>= B) E) = _
      simp_rw [ih]; rfl

/-- Full multi-user quantum world including ideal `Gen` (`G`), ideal noise
expansion (`T`), all `u` users' key coins, and ROM tables (`raw`). -/
abbrev ExtWorld (p : Profile) (u : ℕ) :=
  Table p × (Fin u → QuantumMultiSource.KeyCoins p) × Figure5Expansion.Table p × Raw p

def extKeys (base : Primitives) (w : ExtWorld p u) : Fin u → Pub p × QuantumMultiSource.LocalKey p :=
  fun j => QuantumMultiSource.key (primitives p (family p base w.1) w.2.2.1) (w.2.1 j)

def extScore (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (program : ExtWorld p u → PublicComp (extSpec p Z) Bool) : ℝ :=
  mean (law p) fun G =>
    mean (flat (Fin u → QuantumMultiSource.KeyCoins p)) fun coins =>
      mean (tableLaw p) fun T =>
        mean (flat (Raw p)) fun raw =>
          let w : ExtWorld p u := (G, coins, T, raw)
          let t := restrictions p raw
          extRun G T t.1 t.2.1 t.2.2 (program w) QuantumMultiSource.initialScore
            (ψ fun i => (extKeys base w i).1)

/-- Full multi-user, multi-challenge quantum Figure 5 IND-CCA game with ideal
`Gen` (`law p`), ideal `0x5F`/`0x96` (`tableLaw p`), and coherent access to all
six symmetric oracles. -/
def multiExtGame (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (A : MultiExtController p Z u) (cap : ℕ) (randomKey : Bool) : ℝ :=
  extScore base ψ fun w =>
    QuantumSlotHybrid.multi (extScheme p base) (extKeys base w) A cap (fun _ => randomKey)

def singleExtSlot (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap) (randomKey : Bool) : ℝ :=
  extScore base ψ fun w =>
    QuantumSlotHybrid.one (extScheme p base) (extKeys base w) A j s randomKey

theorem multiExt_to_slots (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (A : MultiExtController p Z u) (cap : ℕ) :
    |multiExtGame base ψ A cap false - multiExtGame base ψ A cap true| ≤
      ∑ j : Fin u, ∑ s : Fin cap,
        |singleExtSlot base ψ A j s false - singleExtSlot base ψ A j s true| :=
  QuantumSlotHybrid.sum_slots _ _ _ cap (extScore base ψ)

/-- Embed any standard `QuantumMultiSource.Controller` into `MultiExtController`
(making zero `Gen`, `0x5F`, and `0x96` queries). -/
def liftOp : QuantumMultiSource.Op → ExtOp
  | .rd1 => .rd1
  | .rd2 => .rd2
  | .rdF => .rdF
  | .gate => .gate
  | .g1 => .g1
  | .g2 => .g2
  | .finalHash => .finalHash
  | .observe => .observe

def embedSourceProg {u : ℕ} (P : OracleComp (QuantumMultiSource.Source p Z u) Bool) :
    OracleComp (ExtSource p Z u) Bool :=
  P.construct' (C := fun _ => OracleComp (ExtSource p Z u) Bool) pure
    (fun i => match i with
      | .inl (.inl n) => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inl n)) x >>= k
      | .inl (.inr op) => match op with
        | .rd1 => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .rd1)) x >>= k
        | .rd2 => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .rd2)) x >>= k
        | .rdF => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .rdF)) x >>= k
        | .gate => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .gate)) x >>= k
        | .g1 => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .g1)) x >>= k
        | .g2 => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .g2)) x >>= k
        | .finalHash => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .finalHash)) x >>= k
        | .observe => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inl (.inr .observe)) x >>= k
      | .inr (.inl ()) => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inr (.inl ())) x >>= k
      | .inr (.inr ()) => fun x _ k => Figure5UserHybrid.ask (O := ExtSource p Z u) (.inr (.inr ())) x >>= k)
    failure

def embedController {u : ℕ} (A : QuantumMultiSource.Controller p Z u) : MultiExtController p Z u :=
  fun pks => embedSourceProg (A pks)

/-! ### Part 3: Compiling One Multi-User Slot to `SingleUserOracles.ExtStrategy` -/

/-- Extended answer register cell holding ROM, coin, `Gen`, `0x5F`, and `0x96` replies. -/
abbrev ExtCell (p : Profile) (N : ℕ) :=
  Field p ⊕ Pair p ⊕ Fin (N + 1) ⊕ Algebraic.Mat p.d p.n p.n ⊕ Row p .key ⊕ Row p .enc

abbrev ExtSpace (p : Profile) (Z : Type) (N : ℕ) := Register (ExtCell p N) Z

private def embField (p : Profile) (N : ℕ) : Field p ↪ ExtCell p N :=
  ⟨Sum.inl, Sum.inl_injective⟩
private def embPair (p : Profile) (N : ℕ) : Pair p ↪ ExtCell p N :=
  ⟨fun x => .inr (.inl x), fun _ _ h => Sum.inl_injective (Sum.inr_injective h)⟩
private def embCoin (p : Profile) (N : ℕ) (k : ℕ) (hk : k ≤ N) : Fin (k + 1) ↪ ExtCell p N :=
  ⟨fun i => .inr (.inr (.inl ⟨i.val, Nat.lt_of_lt_of_le i.isLt (Nat.add_le_add_right hk 1)⟩)),
    fun a b h => by
      have h1 : (⟨a.val, Nat.lt_of_lt_of_le a.isLt (Nat.add_le_add_right hk 1)⟩ : Fin (N + 1)) =
          ⟨b.val, Nat.lt_of_lt_of_le b.isLt (Nat.add_le_add_right hk 1)⟩ :=
        Sum.inl_injective (Sum.inr_injective (Sum.inr_injective h))
      exact Fin.ext (Fin.mk.inj h1)⟩
private def embMat (p : Profile) (N : ℕ) : Algebraic.Mat p.d p.n p.n ↪ ExtCell p N :=
  ⟨fun x => .inr (.inr (.inr (.inl x))),
    fun _ _ h => Sum.inl_injective (Sum.inr_injective (Sum.inr_injective (Sum.inr_injective h)))⟩
private def embKey (p : Profile) (N : ℕ) : Row p .key ↪ ExtCell p N :=
  ⟨fun x => .inr (.inr (.inr (.inr (.inl x)))),
    fun _ _ h => Sum.inl_injective (Sum.inr_injective (Sum.inr_injective (Sum.inr_injective (Sum.inr_injective h))))⟩
private def embEnc (p : Profile) (N : ℕ) : Row p .enc ↪ ExtCell p N :=
  ⟨fun x => .inr (.inr (.inr (.inr (.inr x)))),
    fun _ _ h => Sum.inr_injective (Sum.inr_injective (Sum.inr_injective (Sum.inr_injective (Sum.inr_injective h))))⟩

/-- Measure the answer register and immediately reset it back to `none`. -/
def extMeasure {A : Type} [Fintype A] (w : Z) (t : A → ExtProgram p (Register A Z) b) :
    ExtProgram p (Register A Z) b :=
  .observe (fun x => (x.1, w)) fun o => match o.1 with
    | none => .done ∅
    | some i => .gate (reset (some i)) (t i)

/-- Perform one classical read of any oracle port in `ExtProgram`. -/
def extClassicalRead {A D Y : Type} [Fintype A] [Nonempty Y] (w : Z) (e : Y ↪ A) (a : D)
    (call : Port D Y (Register A Z) → ExtProgram p (Register A Z) b → ExtProgram p (Register A Z) b)
    (t : Y → ExtProgram p (Register A Z) b) : ExtProgram p (Register A Z) b :=
  call (answerPort e a) (extMeasure w fun i => t (Function.invFun e i))

/-- Sample a uniform coin in `ExtProgram` (reusing `QuantumSlotCoins.gate`). -/
def extSample {A : Type} [Fintype A] (w : Z) (U : Unitary (Option A)) (e : Y ↪ A) [Nonempty Y]
    (t : Y → ExtProgram p (Register A Z) b) : ExtProgram p (Register A Z) b :=
  .gate (ancGate U) (extMeasure w fun a => t (Function.invFun e a))

def compileExtOp (N : ℕ) (w : Z) (i : ExtOp) :
    (extSpec p Z).domain i → ((extSpec p Z).range i → ExtProgram p (ExtSpace p Z N) b) →
      ExtProgram p (ExtSpace p Z N) b :=
  match i with
  | .rd1 => fun x t => extClassicalRead w (embField p N) x .g1 t
  | .rd2 => fun x t => extClassicalRead w (embPair p N) x .g2 t
  | .rdF => fun x t => extClassicalRead w (embField p N) x .finalHash t
  | .rdGen => fun x t => extClassicalRead w (embMat p N) x .genMat t
  | .rdKey => fun x t => extClassicalRead w (embKey p N) x .keyNoise t
  | .rdEnc => fun x t => extClassicalRead w (embEnc p N) x .encNoise t
  | .gate => fun x t => .gate (gate x) (t ())
  | .g1 => fun x t => .g1 (port x) (t ())
  | .g2 => fun x t => .g2 (port x) (t ())
  | .finalHash => fun x t => .finalHash (port x) (t ())
  | .genMat => fun x t => .genMat (port x) (t ())
  | .keyNoise => fun x t => .keyNoise (port x) (t ())
  | .encNoise => fun x t => .encNoise (port x) (t ())
  | .observe => fun l t => .observe (fun v => (none, l v.2)) (fun j => t j.2)

/-- Compile a one-receiver `ExtSource p Z 1` program into `ExtProgram`. -/
def compileExt (N : ℕ) (w : Z) (P : OracleComp (ExtSource p Z 1) Bool) :
    (b : Bool) → ExtProgram p (ExtSpace p Z N) b :=
  P.construct' (C := fun _ => (b : Bool) → ExtProgram p (ExtSpace p Z N) b)
    (fun r _ => .done (if r then Finset.univ else ∅))
    (fun i => match i with
      | .inl (.inl k) => fun _ _ next b =>
        if hk : k ≤ N then extSample w (QuantumSlotCoins.gate (embCoin p N k hk)) (embCoin p N k hk)
          (fun j => next j b)
        else .done ∅
      | .inl (.inr op) => fun x _ next b => compileExtOp N w op x (fun j => next j b)
      | .inr (.inl ()) => fun _ _ next b => match b with
        | true => .challenge (fun ct k => next (ct, k) false)
        | false => .done ∅
      | .inr (.inr ()) => fun x _ next b => .decap x.2 (fun k => next k b))
    (fun _ => .done ∅)

/-- Maximum classical coin modulus along any path of an `ExtSource p Z 1` tree. -/
def extCoinCap : OracleComp (ExtSource p Z 1) Bool → ℕ :=
  OracleComp.construct' (C := fun _ => ℕ) (fun _ => 0)
    (fun i => match i with
      | .inl (.inl k) => fun _ _ next => max k ((Finset.univ : Finset (Fin (k + 1))).sup next)
      | .inl (.inr .rd1) => fun _ _ next => (Finset.univ : Finset (Field p)).sup next
      | .inl (.inr .rd2) => fun _ _ next => (Finset.univ : Finset (Pair p)).sup next
      | .inl (.inr .rdF) => fun _ _ next => (Finset.univ : Finset (Field p)).sup next
      | .inl (.inr .rdGen) => fun _ _ next => (Finset.univ : Finset (Algebraic.Mat p.d p.n p.n)).sup next
      | .inl (.inr .rdKey) => fun _ _ next => (Finset.univ : Finset (Row p .key)).sup next
      | .inl (.inr .rdEnc) => fun _ _ next => (Finset.univ : Finset (Row p .enc)).sup next
      | .inl (.inr .gate) => fun _ _ next => next ()
      | .inl (.inr .g1) => fun _ _ next => next ()
      | .inl (.inr .g2) => fun _ _ next => next ()
      | .inl (.inr .finalHash) => fun _ _ next => next ()
      | .inl (.inr .genMat) => fun _ _ next => next ()
      | .inl (.inr .keyNoise) => fun _ _ next => next ()
      | .inl (.inr .encNoise) => fun _ _ next => next ()
      | .inl (.inr .observe) => fun _ _ next => (Finset.univ : Finset Z).sup next
      | .inr (.inl ()) => fun _ _ next => (Finset.univ : Finset (Cipher p × Field p)).sup next
      | .inr (.inr ()) => fun _ _ next => (Finset.univ : Finset (Option (Field p))).sup next)
    0

/-- Read the `u - 1` non-target keypairs via classical `.genMat` and `.keyNoise`
ports, without depending on `G` or `T` in the program definition! -/
def buildOtherKeys {u : ℕ} (base : Primitives) (N : ℕ) (w : Z) (j : Fin u)
    (os : OtherCoins p j) :
    (xs : List {i : Fin u // i ≠ j}) →
    ((∀ i : {i : Fin u // i ≠ j}, i ∈ xs → Pub p × QuantumMultiSource.LocalKey p) →
      ExtProgram p (ExtSpace p Z N) true) →
    ExtProgram p (ExtSpace p Z N) true
  | [], k => k (fun _ h => absurd h List.not_mem_nil)
  | x :: xs, k =>
    let sA := (SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed (os x).2.1)
    extClassicalRead w (embMat p N) sA .genMat fun A =>
      extClassicalRead w (embKey p N) (os x).1 .keyNoise fun rk =>
        let (pk, sk) := keyFromMatRow p base (os x).2.1 A rk
        let pair : Pub p × QuantumMultiSource.LocalKey p := (pk, pk, sk, (os x).2.2)
        buildOtherKeys base N w j os xs fun rest =>
          k (fun y hy => if h : y = x then pair else rest y (by
            rcases List.mem_cons.mp hy with rfl | ht
            · exact (h rfl).elim
            · exact ht))

/-- Complete single-slot `ExtProgram`: builds the `u - 1` other keypairs from
`os` via `.genMat`/`.keyNoise`, prepares `ψ (fill j pks pk)` via Householder
unitary from fixed `|none, w₀⟩`, and runs the compiled slot controller. -/
def slotExtProg {u cap : ℕ} (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀ pks, ‖ψ pks‖ = 1) (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap)
    (os : OtherCoins p j) (N : ℕ) (w₀ : Z) (pk : Pub p) : ExtProgram p (ExtSpace p Z N) true :=
  let allOther : List {i : Fin u // i ≠ j} := (Finset.univ : Finset {i : Fin u // i ≠ j}).toList
  buildOtherKeys base N w₀ j os allOther fun otherFn =>
    let osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p) :=
      fun i hi => otherFn ⟨i, hi⟩ (Finset.mem_toList.mpr (Finset.mem_univ _))
    let pks : Fin u → Pub p := Figure5UserSetup.insert j pk fun i hi => (osKeys i hi).1
    let prep : Unitary Z :=
      prepareUnit (EuclideanSpace.single w₀ 1) (ψ pks) (by simp) (unit pks)
    .gate (gate prep)
      (compileExt N w₀ (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys pk A) true)

private def maxWidth {I : Type} [Fintype I] (f : I → ℕ) : ℕ := Finset.univ.sup f

private theorem le_maxWidth {I : Type} [Fintype I] (f : I → ℕ) (i : I) : f i ≤ maxWidth f :=
  Finset.le_sup (Finset.mem_univ i)

private def extCoinWidth {u cap : ℕ} (base : Primitives) (A : MultiExtController p Z u)
    (j : Fin u) (s : Fin cap)
    (x : (Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p)) × Pub p) : ℕ :=
  extCoinCap (QuantumSlotHybrid.localSlot (extScheme p base) j s x.1 x.2 A)

/-- Maximum coin cap over all possible other-key assignments and target `pk`. -/
def extSlotWidth {u cap : ℕ} (base : Primitives) (A : MultiExtController p Z u)
    (j : Fin u) (s : Fin cap) : ℕ :=
  maxWidth (extCoinWidth base A j s)

private theorem extSlotWidth_ge {u cap : ℕ} (base : Primitives) (A : MultiExtController p Z u)
    (j : Fin u) (s : Fin cap)
    (osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p)) (pk : Pub p) :
    extCoinCap (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys pk A) ≤
      extSlotWidth base A j s :=
  le_maxWidth (extCoinWidth base A j s) (osKeys, pk)

/-- Arbitrary witness element of `Z` extracted from the unit-norm assumption `unit`. -/
def extWitness {u : ℕ} (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀ pks, ‖ψ pks‖ = 1) : Z := by
  apply Classical.choice
  by_contra empty
  letI : IsEmpty Z := ⟨fun z => empty ⟨z⟩⟩
  let pk : Pub p := Classical.choose (seededKeys p base).support_nonempty
  have zero : ψ (fun _ => pk) = 0 := by ext i; exact isEmptyElim i
  simpa [zero] using unit (fun _ => pk)

/-- Parameterized `ExtStrategy` for slot `(j, s)` and other-user coins `os` at
explicit coin register capacity `N`. -/
def slotExtStrategyN {u cap : ℕ} (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀ pks, ‖ψ pks‖ = 1) (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap)
    (os : OtherCoins p j) (N : ℕ) : ExtStrategy p (ExtSpace p Z N) where
  initial _ := tagged none (EuclideanSpace.single (extWitness base ψ unit) 1)
  unit _ := by rw [tagged_norm]; simp
  play pk := slotExtProg base ψ unit A j s os N (extWitness base ψ unit) pk

/-- Concrete `SingleUserOracles.ExtStrategy` for slot `(j, s)` and other-user
coins `os`, ready for direct black-box invocation of `SingleUserLWE.one_to_lwe`! -/
abbrev slotExtStrategy {u cap : ℕ} (base : Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀ pks, ‖ψ pks‖ = 1) (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap)
    (os : OtherCoins p j) : ExtStrategy p (ExtSpace p Z (extSlotWidth base A j s)) :=
  slotExtStrategyN base ψ unit A j s os (extSlotWidth base A j s)

/-! ### Part 4: Semantic Preservation & Budget Verification -/

private theorem extMeasure_law {A : Type} [Fintype A] (base : Primitives) (G : Table p)
    (T : Figure5Expansion.Table p) (u₀ : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (a : A) (t : A → ExtProgram p (Register A Z) b) (hist : Option (Cipher p)) (v : State Z) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (extMeasure w t)) hist (tagged (some a) v) =
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (t a)) hist (tagged none v) := by
  simp only [extMeasure, specializeProg, direct, Fintype.sum_prod_type, tagged_measure]
  rw [Finset.sum_eq_single (some a)]
  · rw [Finset.sum_eq_single w]
    · simp only [and_self, ↓reduceIte, specializeProg, direct, tagged_reset]
    · intro z _ hz; simp [hz, direct_zero]
    · intro h; exact absurd (Finset.mem_univ w) h
  · intro i _ hi
    apply Finset.sum_eq_zero; intro z _
    simp [hi, direct_zero]
  · intro h; exact absurd (Finset.mem_univ (some a)) h

private theorem extClassicalRead_law {A D Y : Type} [Fintype A] [Nonempty Y]
    (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p) (u₀ : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (e : Y ↪ A) (a : D) (f : D → Y)
    (call : Port D Y (Register A Z) → ExtProgram p (Register A Z) b → ExtProgram p (Register A Z) b)
    (hcall : ∀ P tail hist state,
      direct (primitives p (family p base G) T) u₀ real h (specializeProg G T (call P tail)) hist state =
      direct (primitives p (family p base G) T) u₀ real h (specializeProg G T tail) hist (fixedQuery P f state))
    (t : Y → ExtProgram p (Register A Z) b) (hist : Option (Cipher p)) (v : State Z) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (extClassicalRead w e a call t)) hist (tagged none v) =
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (t (f a))) hist (tagged none v) := by
  rw [extClassicalRead, hcall, tagged_answer, extMeasure_law, Function.leftInverse_invFun e.injective]

private theorem extSample_uniform_law {A Y : Type} [Fintype A] [Fintype Y] [Nonempty Y]
    (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p) (u₀ : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (e : Y ↪ A) (t : Y → ExtProgram p (Register A Z) b) (hist : Option (Cipher p)) (v : State Z) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (extSample w (QuantumSlotCoins.gate e) e t)) hist (tagged none v) =
    (∑ j : Y, direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (t j)) hist (tagged none v)) / Fintype.card Y := by
  have hspec : specializeProg G T (extSample w (QuantumSlotCoins.gate e) e t) =
      sample w (QuantumSlotCoins.gate e) e (fun y => specializeProg G T (t y)) := by
    unfold extSample sample extMeasure QuantumSlotCompile.measure
    simp only [specializeProg]
    congr 1; congr 1; funext o; cases o.1 <;> simp [specializeProg]
  rw [hspec]
  exact uniform_law (primitives p (family p base G) T) u₀ real h w e _ v hist

private theorem compileExtOp_law (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (real : Bool) (h : G₂ p) (N : ℕ) (w : Z) (i : ExtOp)
    (x : (extSpec p Z).domain i) (t : (extSpec p Z).range i → ExtProgram p (ExtSpace p Z N) b)
    (hist : Option (Cipher p)) (v : State Z) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (compileExtOp N w i x t)) hist (tagged none v) =
    extStep G T u₀.g h u₀.f i x
      (fun j v' => direct (primitives p (family p base G) T) u₀ real h
        (specializeProg G T (t j)) hist (tagged none v')) v := by
  cases i with
  | rd1 =>
    exact extClassicalRead_law base G T u₀ real h w (embField p N) x u₀.g .g1 (fun _ _ _ _ => rfl) t hist v
  | rd2 =>
    exact extClassicalRead_law base G T u₀ real h w (embPair p N) x h .g2 (fun _ _ _ _ => rfl) t hist v
  | rdF =>
    exact extClassicalRead_law base G T u₀ real h w (embField p N) x u₀.f .finalHash (fun _ _ _ _ => rfl) t hist v
  | rdGen =>
    exact extClassicalRead_law base G T u₀ real h w (embMat p N) x G .genMat (fun _ _ _ _ => rfl) t hist v
  | rdKey =>
    exact extClassicalRead_law base G T u₀ real h w (embKey p N) x (T .key) .keyNoise (fun _ _ _ _ => rfl) t hist v
  | rdEnc =>
    exact extClassicalRead_law base G T u₀ real h w (embEnc p N) x (T .enc) .encNoise (fun _ _ _ _ => rfl) t hist v
  | gate =>
    simp only [compileExtOp, specializeProg, direct, extStep]
    erw [tagged_gate]
  | g1 | g2 | finalHash | genMat | keyNoise | encNoise =>
    simp only [compileExtOp, specializeProg, direct, extStep, tagged_port] <;> rfl
  | observe =>
    simp only [compileExtOp, specializeProg, direct, extStep, Fintype.sum_prod_type, tagged_observe]
    rw [Finset.sum_eq_single (none : Option (ExtCell p N))]
    · apply Finset.sum_congr rfl; intro z _
      erw [tagged_observe]
      rw [if_pos rfl]
    · intro i _ hi; apply Finset.sum_eq_zero; intro z _; erw [tagged_observe]; simp [hi, direct_zero]
    · intro h; exact absurd (Finset.mem_univ _) h

/-- Direct evaluation of a one-receiver `ExtSource p Z 1` tree on `(G, T, u₀, real, h)`. -/
def extExternal (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (real : Bool) (h : G₂ p)
    (P : OracleComp (ExtSource p Z 1) Bool) (hist : Option (Cipher p)) (v : State Z) : ℝ :=
  P.construct' (C := fun _ => Option (Cipher p) → State Z → ℝ)
    (fun r _ s => QuantumMultiSource.initialScore r s)
    (fun i => match i with
      | .inl (.inl k) => fun _ _ next hist s => (∑ j : Fin (k + 1), next j hist s) / (k + 1)
      | .inl (.inr op) => fun x _ next hist s => extStep G T u₀.g h u₀.f op x (fun j s' => next j hist s') s
      | .inr (.inl ()) => fun _ _ next hist s => match hist with
        | none =>
          let pub := Figure5MeasuredCCA.publication (primitives p (family p base G) T) u₀ real (h (targetAddress u₀))
          next pub (some pub.1) s
        | some _ => 0
      | .inr (.inr ()) => fun x _ next hist s =>
        let pr := primitives p (family p base G) T
        let reply := if hist = some x.2 then none else
          some (Figure5ChallengeFirstNoF.dec pr (u₀.pk, u₀.sk, u₀.fallback) u₀.g h u₀.f x.2)
        next reply hist s)
    (fun _ _ => 0) hist v

private theorem compileExt_correct (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (real : Bool) (h : G₂ p) (N : ℕ) (w : Z)
    (P : OracleComp (ExtSource p Z 1) Bool) (b : Bool) (hist : Option (Cipher p)) (v : State Z)
    (coins : extCoinCap P ≤ N) (consistent : b = hist.isNone) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (compileExt N w P b)) hist (tagged none v) =
    extExternal base G T u₀ real h P hist v := by
  induction P using OracleComp.inductionOn generalizing b hist v with
  | pure val =>
    cases val
    · change QROM.acceptMass (∅ : Finset (ExtSpace p Z N)) _ = 0
      simp [QROM.acceptMass, extExternal, QuantumMultiSource.initialScore]
    · change QROM.acceptMass Finset.univ (tagged none v : State (ExtSpace p Z N)) = ‖v‖ ^ 2
      rw [← tagged_norm (none : Option (ExtCell p N)) v, PiLp.norm_sq_eq_of_L2]; rfl
  | failure =>
    change QROM.acceptMass (∅ : Finset (ExtSpace p Z N)) _ = 0
    simp [QROM.acceptMass, extExternal]
  | query_bind i x k ih =>
    rcases i with (n | op) | (⟨⟩ | ⟨⟩)
    · have hn : n ≤ N := (le_max_left ..).trans coins
      have child (j : Fin (n + 1)) : extCoinCap (k j) ≤ N :=
        (Finset.le_sup (f := fun j => extCoinCap (k j)) (Finset.mem_univ j)).trans ((le_max_right ..).trans coins)
      change direct (primitives p (family p base G) T) u₀ real h
        (specializeProg G T (if hk : n ≤ N then extSample w (QuantumSlotCoins.gate (embCoin p N n hk))
          (embCoin p N n hk) (fun j => compileExt N w (k j) b) else .done ∅)) hist (tagged none v) = _
      rw [dif_pos hn, extSample_uniform_law]
      simp only [Fintype.card_fin, Nat.cast_add, Nat.cast_one]
      change (∑ j : Fin (n + 1), direct _ u₀ real h (specializeProg G T (compileExt N w (k j) b)) hist (tagged none v)) / _ =
        (∑ j : Fin (n + 1), extExternal base G T u₀ real h (k j) hist v) / _
      congr 1; apply Finset.sum_congr rfl; intro j _
      exact ih j b hist v (child j) consistent
    · have child (j : (extSpec p Z).range op) : extCoinCap (k j) ≤ N := by
        cases op with
        | rd1 =>
          change Field p at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Field p))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | rd2 =>
          change Pair p at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Pair p))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | rdF =>
          change Field p at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Field p))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | rdGen =>
          change Algebraic.Mat p.d p.n p.n at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Algebraic.Mat p.d p.n p.n))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | rdKey =>
          change Row p .key at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Row p .key))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | rdEnc =>
          change Row p .enc at j
          exact (Finset.le_sup (s := (Finset.univ : Finset (Row p .enc))) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | observe =>
          change Z at j
          exact (Finset.le_sup (s := (Finset.univ : Finset Z)) (f := fun y => extCoinCap (k y)) (Finset.mem_univ j)).trans coins
        | gate | g1 | g2 | finalHash | genMat | keyNoise | encNoise => exact coins
      change direct _ u₀ real h (specializeProg G T (compileExtOp N w op x fun j => compileExt N w (k j) b)) hist (tagged none v) = _
      rw [compileExtOp_law]
      change extStep G T u₀.g h u₀.f op x _ v =
        extStep G T u₀.g h u₀.f op x (fun j s' => extExternal base G T u₀ real h (k j) hist s') v
      exact congrFun (congrArg (extStep G T u₀.g h u₀.f op x)
        (funext fun j => funext fun s' => ih j b hist s' (child j) consistent)) v
    · have child (j : Cipher p × Field p) : extCoinCap (k j) ≤ N :=
        (Finset.le_sup (s := (Finset.univ : Finset (Cipher p × Field p))) (f := fun j => extCoinCap (k j)) (Finset.mem_univ j)).trans coins
      cases hist with
      | none =>
        subst b
        exact ih _ false _ v (child _) rfl
      | some ct =>
        subst b
        change QROM.acceptMass (∅ : Finset (ExtSpace p Z N)) _ = 0
        simp [QROM.acceptMass]
    · have child (j : Option (Field p)) : extCoinCap (k j) ≤ N :=
        (Finset.le_sup (s := (Finset.univ : Finset (Option (Field p)))) (f := fun j => extCoinCap (k j)) (Finset.mem_univ j)).trans coins
      change direct (primitives p (family p base G) T) u₀ real h
        (.decap x.2 fun reply => specializeProg G T (compileExt N w (k reply) b)) hist (tagged none v) = _
      exact ih _ b hist v (child _) consistent

private theorem buildOtherKeys_law {u : ℕ} (base : Primitives) (G : Table p)
    (T : Figure5Expansion.Table p) (u₀ : Setup p) (real : Bool) (h : G₂ p)
    (N : ℕ) (w : Z) (j : Fin u) (os : OtherCoins p j)
    (xs : List {i : Fin u // i ≠ j})
    (k : (∀ i : {i : Fin u // i ≠ j}, i ∈ xs → Pub p × QuantumMultiSource.LocalKey p) →
      ExtProgram p (ExtSpace p Z N) true)
    (hist : Option (Cipher p)) (v : State Z) :
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (buildOtherKeys base N w j os xs k)) hist (tagged none v) =
    direct (primitives p (family p base G) T) u₀ real h
      (specializeProg G T (k (fun y _ =>
        QuantumMultiSource.key (primitives p (family p base G) T) (os y)))) hist (tagged none v) := by
  induction xs with
  | nil =>
    unfold buildOtherKeys
    apply congrArg (fun P => direct (primitives p (family p base G) T) u₀ real h (specializeProg G T P) hist (tagged none v))
    congr 1; funext y hy; exact absurd hy List.not_mem_nil
  | cons x xs ih =>
    unfold buildOtherKeys
    rw [extClassicalRead_law base G T u₀ real h w (embMat p N) _ G .genMat (fun _ _ _ _ => rfl)]
    rw [extClassicalRead_law base G T u₀ real h w (embKey p N) _ (T .key) .keyNoise (fun _ _ _ _ => rfl)]
    rw [ih]
    apply congrArg (fun P => direct (primitives p (family p base G) T) u₀ real h (specializeProg G T P) hist (tagged none v))
    congr 1; funext y hy
    by_cases he : y = x
    · subst he
      simp only [↓reduceDIte]
      have hkey := keyFromMatRow_eq p base G T (os y).1 (os y).2.1
      unfold QuantumMultiSource.key
      simp only [hkey]
    · simp only [dif_neg he]

private theorem extRun_uniform {X : Type} [Fintype X] [Nonempty X] (G : Table p)
    (T : Figure5Expansion.Table p) (g : G₁ p) (h : G₂ p) (f : F p)
    (E : X → State Z → ℝ) (v : State Z) :
    extRun G T g h f (liftM (Games.uniform X) : PublicComp (extSpec p Z) X) E v =
      mean (flat X) (fun x => E x v) := by
  classical
  rw [QuantumMultiSource.mean_flat_sum]
  unfold Games.uniform
  rw [uniformSelectFinset_def]
  generalize he : (Finset.univ : Finset X).toList = l
  have every (x : X) : x ∈ l := by rw [← he]; simp
  have nod : l.Nodup := he ▸ Finset.univ.nodup_toList
  have card : l.length = Fintype.card X := by rw [← he]; simp
  cases l with
  | nil => exact (List.not_mem_nil (every (Classical.choice (inferInstance : Nonempty X)))).elim
  | cons a xs =>
    let e : Fin (xs.length + 1) ≃ X := Equiv.ofBijective (fun i => (a :: xs).get i)
      ⟨fun _ _ h => nod.get_inj_iff.mp h, fun x => by
        obtain ⟨i, hi, hx⟩ := List.getElem_of_mem (every x); exact ⟨⟨i, hi⟩, hx⟩⟩
    change (∑ i : Fin (xs.length + 1), E (e i) v) / (xs.length + 1) = _
    rw [e.sum_comp (fun x => E x v)]
    congr 1; exact_mod_cast card

private def extPublicStep (G : Table p) (T : Figure5Expansion.Table p)
    (g : G₁ p) (h : G₂ p) (f : F p) (op : ℕ ⊕ ExtOp) :
    (PublicOracles (extSpec p Z)).domain op →
    ((PublicOracles (extSpec p Z)).range op → State Z → ℝ) → State Z → ℝ :=
  match op with
  | .inl n => fun _ next s => (∑ j : Fin (n + 1), next j s) / (n + 1)
  | .inr o => extStep G T g h f o

private theorem ext_mean_public {I : Type} [Fintype I] (μ : PMF I) (G : Table p)
    (T : Figure5Expansion.Table p) (g : G₁ p) (h : G₂ p) (f : F p) (op : ℕ ⊕ ExtOp)
    (x : (PublicOracles (extSpec p Z)).domain op)
    (E : I → (PublicOracles (extSpec p Z)).range op → State Z → ℝ) (v : State Z) :
    extPublicStep G T g h f op x (fun y s => mean μ (fun i => E i y s)) v =
      mean μ (fun i => extPublicStep G T g h f op x (E i) v) := by
  rcases op with n | o
  · simp only [extPublicStep, mean, div_eq_mul_inv, Finset.sum_mul, Finset.mul_sum]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro i _; apply Finset.sum_congr rfl; intro j _; ring
  · cases o with
    | rd1 | rd2 | rdF | rdGen | rdKey | rdEnc | gate | g1 | g2 | finalHash | genMat | keyNoise | encNoise => rfl
    | observe =>
      simp only [extPublicStep, extStep, mean, Finset.mul_sum]
      rw [Finset.sum_comm]

private theorem ext_issue_score (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (h : G₂ p) (b : Bool) (E : Cipher p × Field p → State Z → ℝ) (v : State Z) :
    extRun G T u₀.g h u₀.f (Figure5SlotHybrid.issue (extScheme p base) u₀.pk b) E v =
      mean (flat (QuantumMultiSource.ChallengeCoins p)) fun c =>
        E (Figure5MeasuredCCA.publication (primitives p (family p base G) T)
          (QuantumMultiSource.withChallenge u₀ c) (!b)
          (h (targetAddress (QuantumMultiSource.withChallenge u₀ c)))) v := by
  rw [Figure5MeasuredCCA.avg_pair]
  simp_rw [Figure5MeasuredCCA.avg_pair (I := Salt p) (J := Field p)]
  unfold Figure5SlotHybrid.issue extScheme
  simp only [extRun_bind, extRun_uniform]
  apply congrArg (mean (flat (Field p))); funext m
  apply congrArg (mean (flat (Salt p))); funext s
  change extRun G T u₀.g h u₀.f (liftM (Games.uniform (Field p))) (fun z =>
    E ((encFromMatRow p base u₀.pk m (G ((SeededEncryption.bytesEquiv 16).symm u₀.pk.seedA))
        (T .enc (h (u₀.g u₀.pk, m, s)).1), s),
      if b then z else u₀.f (encFromMatRow p base u₀.pk m
        (G ((SeededEncryption.bytesEquiv 16).symm u₀.pk.seedA))
        (T .enc (h (u₀.g u₀.pk, m, s)).1), s, (h (u₀.g u₀.pk, m, s)).2))) v = _
  rw [extRun_uniform, encFromMatRow_eq p base G T]
  apply congrArg (mean (flat (Field p))); funext z
  cases b <;> rfl

private theorem ext_used (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (h : G₂ p) (real : Bool) (A : OracleComp (ExtSource p Z 1) Bool) (c : Cipher p) :
    extRun G T u₀.g h u₀.f
      (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) (!real) A
        (QuantumMultiSource.singleton c))
      QuantumMultiSource.initialScore =
    extExternal base G T u₀ real h A (some c) := by
  induction A using OracleComp.inductionOn with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with op | (⟨⟩ | ⟨⟩)
    · erw [Figure5SlotHybrid.raw (extScheme p base) (QuantumMultiSource.targetKeys u₀)]
      rcases op with n | o
      · funext v
        change (∑ j : Fin (n + 1), extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) (!real)
            (k j) (QuantumMultiSource.singleton c)) QuantumMultiSource.initialScore v) / _ = _
        simp_rw [ih]; rfl
      · change extStep G T u₀.g h u₀.f o x (fun j => extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) (!real)
            (k j) (QuantumMultiSource.singleton c)) QuantumMultiSource.initialScore) = _
        simp_rw [ih]; rfl
    · erw [Figure5SlotHybrid.enc (extScheme p base) (QuantumMultiSource.targetKeys u₀),
        dif_neg (by simp [QuantumMultiSource.singleton])]
      rfl
    · rcases x with ⟨j0, ct⟩
      erw [Figure5SlotHybrid.dec (extScheme p base) (QuantumMultiSource.targetKeys u₀), extRun_bind]
      unfold Games.allowedDecaps
      by_cases eq : ct = c
      · subst ct
        simp only [QuantumMultiSource.singleton, List.mem_singleton, ↓reduceIte]
        change extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) (!real)
            (k none) (QuantumMultiSource.singleton c)) QuantumMultiSource.initialScore =
          extExternal base G T u₀ real h (k (if some c = some c then none else _)) (some c)
        rw [if_pos rfl]; exact ih none
      · have ne : (some c : Option (Cipher p)) ≠ some ct := by simpa using Ne.symm eq
        simp only [QuantumMultiSource.singleton, List.mem_singleton, eq, ↓reduceIte]
        change extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) (!real)
            (k (some (if ct.1 = encFromMatRow p base u₀.pk
              (Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1)
              (G ((SeededEncryption.bytesEquiv 16).symm u₀.pk.seedA))
              (T .enc (h (u₀.g u₀.pk, Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1, ct.2)).1)
              then u₀.f (ct.1, ct.2, (h (u₀.g u₀.pk, Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1, ct.2)).2)
              else u₀.f (ct.1, ct.2, u₀.fallback)))) (QuantumMultiSource.singleton c))
          QuantumMultiSource.initialScore =
          extExternal base G T u₀ real h (k (if some c = some ct then none else _)) (some c)
        erw [if_neg ne, encFromMatRow_eq p base G T, ← dec_indep p base G T]
        exact ih _

private theorem ext_fresh (base : Primitives) (G : Table p) (T : Figure5Expansion.Table p)
    (u₀ : Setup p) (h : G₂ p) (b : Bool) (A : OracleComp (ExtSource p Z 1) Bool) (v : State Z) :
    extRun G T u₀.g h u₀.f
      (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) b A
        (Hist.empty : Hist 1 1 _))
      QuantumMultiSource.initialScore v =
    mean (flat (QuantumMultiSource.ChallengeCoins p)) fun c =>
      extExternal base G T (QuantumMultiSource.withChallenge u₀ c) (!b) h A none v := by
  induction A using OracleComp.inductionOn generalizing v with
  | pure x => exact (const_mean _ _).symm
  | failure => exact (const_mean _ _).symm
  | query_bind i x k ih =>
    rcases i with op | (⟨⟩ | ⟨⟩)
    · erw [Figure5SlotHybrid.raw (extScheme p base) (QuantumMultiSource.targetKeys u₀)]
      rcases op with n | o
      · change (∑ j : Fin (n + 1), extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) b
            (k j) (Hist.empty : Hist 1 1 _)) QuantumMultiSource.initialScore v) / _ = _
        simp_rw [ih]
        exact ext_mean_public (flat (QuantumMultiSource.ChallengeCoins p)) G T u₀.g h u₀.f (.inl n) x
          (fun c j s => extExternal base G T (QuantumMultiSource.withChallenge u₀ c) (!b) h (k j) none s) v
      · change extStep G T u₀.g h u₀.f o x (fun j s => extRun G T u₀.g h u₀.f
          (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) b
            (k j) (Hist.empty : Hist 1 1 _)) QuantumMultiSource.initialScore s) v = _
        simp_rw [funext (ih _)]
        exact ext_mean_public (flat (QuantumMultiSource.ChallengeCoins p)) G T u₀.g h u₀.f (.inr o) x
          (fun c j s => extExternal base G T (QuantumMultiSource.withChallenge u₀ c) (!b) h (k j) none s) v
    · change Fin 1 at x
      have eq : x = 0 := Subsingleton.elim _ _
      subst x
      erw [Figure5SlotHybrid.enc (extScheme p base) (QuantumMultiSource.targetKeys u₀),
        dif_pos (by simp [Hist.empty]), extRun_bind, ext_issue_score]
      apply congrArg (mean (flat (QuantumMultiSource.ChallengeCoins p))); funext c
      erw [QuantumMultiSource.new_history]
      let e := Figure5MeasuredCCA.publication (primitives p (family p base G) T)
        (QuantumMultiSource.withChallenge u₀ c) (!b)
        (h (targetAddress (QuantumMultiSource.withChallenge u₀ c)))
      have done := congrFun (ext_used base G T (QuantumMultiSource.withChallenge u₀ c) h (!b) (k e) e.1) v
      simpa only [Bool.not_not] using! done
    · rcases x with ⟨j0, ct⟩
      erw [Figure5SlotHybrid.dec (extScheme p base) (QuantumMultiSource.targetKeys u₀), extRun_bind]
      unfold Games.allowedDecaps
      simp only [Hist.empty, List.not_mem_nil, ↓reduceIte]
      change extRun G T u₀.g h u₀.f
        (Figure5SlotHybrid.eval (extScheme p base) (QuantumMultiSource.targetKeys u₀) b
          (k (some (if ct.1 = encFromMatRow p base u₀.pk
            (Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1)
            (G ((SeededEncryption.bytesEquiv 16).symm u₀.pk.seedA))
            (T .enc (h (u₀.g u₀.pk, Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1, ct.2)).1)
            then u₀.f (ct.1, ct.2, (h (u₀.g u₀.pk, Algebraic.decrypt (AlgebraicIetf.ops p base) u₀.sk ct.1, ct.2)).2)
            else u₀.f (ct.1, ct.2, u₀.fallback)))) (Hist.empty : Hist 1 1 _))
        QuantumMultiSource.initialScore v = _
      erw [encFromMatRow_eq p base G T, ← dec_indep p base G T]
      exact ih _ v

private theorem singleExtSlot_pointwise {u cap : ℕ} (base : Primitives)
    (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap) (os : OtherCoins p j)
    (N : ℕ) (hN : ∀ osKeys pk, extCoinCap (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys pk A) ≤ N)
    (G : Table p) (T : Figure5Expansion.Table p) (c : Figure5MeasuredCCA.Coins p) (raw : Raw p) (b : Bool) :
    let pr := primitives p (family p base G) T
    let t := restrictions p raw
    let u₀ := setup pr c t.1 t.2.2
    let osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p) :=
      fun i hi => QuantumMultiSource.key pr (os ⟨i, hi⟩)
    let pks : Fin u → Pub p := Figure5UserSetup.insert j u₀.pk fun i hi => (osKeys i hi).1
    direct pr u₀ (!b) t.2.1
      ((specialize G T (slotExtStrategyN base ψ unit A j s os N)).play u₀.pk)
      none ((specialize G T (slotExtStrategyN base ψ unit A j s os N)).initial u₀.pk) =
    extExternal base G T u₀ (!b) t.2.1
      (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys u₀.pk A) none (ψ pks) := by
  dsimp only [specialize, slotExtStrategyN, slotExtProg]
  rw [buildOtherKeys_law]
  let pr := primitives p (family p base G) T
  let t := restrictions p raw
  let u₀ := setup pr c t.1 t.2.2
  let osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p) :=
    fun i hi => QuantumMultiSource.key pr (os ⟨i, hi⟩)
  let pks : Fin u → Pub p := Figure5UserSetup.insert j u₀.pk fun i hi => (osKeys i hi).1
  change direct pr u₀ (!b) t.2.1
    (.gate (gate (prepareUnit (EuclideanSpace.single (extWitness base ψ unit) 1) (ψ pks) _ _))
      (specializeProg G T (compileExt N (extWitness base ψ unit)
        (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys u₀.pk A) true)))
    none (tagged none (EuclideanSpace.single (extWitness base ψ unit) 1)) = _
  simp only [direct, tagged_gate, prepareUnit_apply]
  exact compileExt_correct base G T u₀ (!b) t.2.1 N (extWitness base ψ unit)
    _ true none (ψ pks) (hN osKeys u₀.pk) rfl

/-- **Exact semantic bridge:** each slot of `multiExtGame` equals the mean over
non-target user coins `os : OtherCoins p j` of `Figure5QuantumSingleUser.extSourceGame`
running our compiled single-user `slotExtStrategy base ψ unit A j s os`! -/
theorem singleExtSlot_eq_extSource_N {u cap : ℕ} (base : Primitives)
    (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap) (b : Bool)
    (N : ℕ) (hN : ∀ osKeys pk, extCoinCap (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys pk A) ≤ N) :
    singleExtSlot base ψ A j s b =
      mean (flat (OtherCoins p j)) fun os =>
        extSourceGame base (slotExtStrategyN base ψ unit A j s os N) (!b) := by
  unfold singleExtSlot extScore extSourceGame
  erw [mean_switch (flat (OtherCoins p j)) (law p)]
  apply congrArg (mean (law p)); funext G
  have heval (coins : Fin u → QuantumMultiSource.KeyCoins p) (T : Figure5Expansion.Table p) (raw : Raw p) :
      let pr := primitives p (family p base G) T
      let t := restrictions p raw
      let ks := extKeys base (G, coins, T, raw)
      let B := QuantumSlotHybrid.localSlot (extScheme p base) j s (fun i _ => ks i) (ks j).1 A
      extRun G T t.1 t.2.1 t.2.2
        (QuantumSlotHybrid.one (extScheme p base) ks A j s b)
        QuantumMultiSource.initialScore (ψ fun i => (ks i).1) =
      mean (flat (QuantumMultiSource.ChallengeCoins p)) fun v =>
        extExternal base G T
          (QuantumMultiSource.withChallenge (QuantumMultiSource.initialSetup pr (coins j) t.1 t.2.2) v)
          (!b) t.2.1 B none (ψ fun i => (ks i).1) :=
    ext_fresh base G T (QuantumMultiSource.initialSetup _ (coins j) _ _) _ b _ _
  simp_rw [heval]
  let f := fun (os : OtherCoins p j) (k : QuantumMultiSource.KeyCoins p)
      (T : Figure5Expansion.Table p) (raw : Raw p) (v : QuantumMultiSource.ChallengeCoins p) =>
    let pr := primitives p (family p base G) T
    let t := restrictions p raw
    let u₀ := QuantumMultiSource.withChallenge (QuantumMultiSource.initialSetup pr k t.1 t.2.2) v
    let osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p) :=
      fun i hi => QuantumMultiSource.key pr (os ⟨i, hi⟩)
    let pks : Fin u → Pub p := Figure5UserSetup.insert j u₀.pk fun i hi => (osKeys i hi).1
    extExternal base G T u₀ (!b) t.2.1
      (QuantumSlotHybrid.localSlot (extScheme p base) j s osKeys u₀.pk A) none (ψ pks)
  have hre :
      mean (flat (Fin u → QuantumMultiSource.KeyCoins p)) (fun coins =>
        mean (tableLaw p) fun T =>
          mean (flat (Raw p)) fun raw =>
            mean (flat (QuantumMultiSource.ChallengeCoins p)) fun v =>
              let pr := primitives p (family p base G) T
              let t := restrictions p raw
              let ks := extKeys base (G, coins, T, raw)
              let B := QuantumSlotHybrid.localSlot (extScheme p base) j s (fun i _ => ks i) (ks j).1 A
              extExternal base G T
                (QuantumMultiSource.withChallenge (QuantumMultiSource.initialSetup pr (coins j) t.1 t.2.2) v)
                (!b) t.2.1 B none (ψ fun i => (ks i).1)) =
      mean (flat (OtherCoins p j)) (fun os =>
        mean (tableLaw p) fun T =>
          mean (flat (Figure5MeasuredCCA.Coins p)) fun c =>
            mean (flat (Raw p)) fun raw =>
              f os (targetKey c) T raw (targetChallenge c)) := by
    apply Eq.trans _ (reindex j f)
    apply congrArg (mean _); funext coins
    apply congrArg (mean _); funext T
    apply congrArg (mean _); funext raw
    apply congrArg (mean _); funext v
    have hpks : (fun i => (extKeys base (G, coins, T, raw) i).1) =
        Figure5UserSetup.insert j (QuantumMultiSource.key (primitives p (family p base G) T) (coins j)).1
          (fun i hi => (QuantumMultiSource.key (primitives p (family p base G) T) (coins i)).1) := by
      funext i; by_cases hi : i = j
      · subst hi; simp [extKeys]
      · simp [extKeys, hi]
    dsimp only [f]
    rw [hpks]
    rfl
  rw [hre]
  apply congrArg (mean (flat (OtherCoins p j))); funext os
  apply congrArg (mean (tableLaw p)); funext T
  unfold Figure5MeasuredCCA.Loose.Context.frozenSource
  apply congrArg (mean (flat (Figure5MeasuredCCA.Coins p))); funext c
  apply congrArg (mean (flat (Raw p))); funext raw
  exact (singleExtSlot_pointwise base ψ unit A j s os N hN G T c raw b).symm

theorem singleExtSlot_eq_extSource {u cap : ℕ} (base : Primitives)
    (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap) (b : Bool) :
    singleExtSlot base ψ A j s b =
      mean (flat (OtherCoins p j)) fun os =>
        extSourceGame base (slotExtStrategy base ψ unit A j s os) (!b) :=
  singleExtSlot_eq_extSource_N base ψ unit A j s b (extSlotWidth base A j s)
    (extSlotWidth_ge base A j s)

/-! ### Part 5: Pathwise Query Budgets & End-to-End Multi-User Quantum Theorem 2 → LWE -/

/-- Query weight selectors for `ExtSource p Z u`. -/
def gWeight : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr .rd1) | .inl (.inr .rd2) | .inl (.inr .g1) | .inl (.inr .g2) => 1
  | _ => 0

def fWeight : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr .rdF) | .inl (.inr .finalHash) => 1
  | _ => 0

def kWeight : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr .rdKey) | .inl (.inr .keyNoise) => 1
  | _ => 0

def eWeight : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr .rdEnc) | .inl (.inr .encNoise) => 1
  | _ => 0

def dWeight : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

/-- Multi-user query budgets for a `MultiExtController p Z u`. Coherent `Gen`
queries are completely unbounded. -/
structure MultiExtCaps {u : ℕ} (A : MultiExtController p Z u) (qG qF qD qK qE : ℕ) : Prop where
  g : ∀ view, USimulation.Within gWeight (A view) qG
  f : ∀ view, USimulation.Within fWeight (A view) qF
  d : ∀ view, USimulation.Within dWeight (A view) qD
  k : ∀ view, USimulation.Within kWeight (A view) qK
  e : ∀ view, USimulation.Within eWeight (A view) qE

private theorem compileExt_fits (N : ℕ) (w : Z) (P : OracleComp (ExtSource p Z 1) Bool)
    (b : Bool) (g f d qK qE : ℕ)
    (hg : USimulation.Within gWeight P g) (hf : USimulation.Within fWeight P f)
    (hd : USimulation.Within dWeight P d) (hk : USimulation.Within kWeight P qK)
    (he : USimulation.Within eWeight P qE) :
    extFits (compileExt N w P b) g f d qK qE := by
  induction P using OracleComp.inductionOn generalizing b g f d qK qE with
  | pure _ | failure => trivial
  | query_bind i x k ih =>
    rcases i with (n | op) | (⟨⟩ | ⟨⟩)
    · change extFits (if hk' : n ≤ N then _ else .done ∅) g f d qK qE
      split_ifs with hle
      · dsimp only [extSample, extMeasure, extFits]
        intro o; cases ho : o.1 with
        | none => simp [extFits]
        | some idx =>
          simp only [extFits]
          exact ih _ b g f d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      · trivial
    · cases op with
      | rd1 | rd2 =>
        refine ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hg.1, ?_⟩
        dsimp only [extClassicalRead, extMeasure, extFits]
        intro o; cases o.1 with
        | none => trivial
        | some idx =>
          exact ih _ b (g - 1) f d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      | rdF =>
        refine ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hf.1, ?_⟩
        dsimp only [extClassicalRead, extMeasure, extFits]
        intro o; cases o.1 with
        | none => trivial
        | some idx =>
          exact ih _ b g (f - 1) d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      | rdGen =>
        intro o; cases ho : o.1 with
        | none => simp [compileExtOp, extClassicalRead, extMeasure, extFits, ho]
        | some idx =>
          simp only [compileExtOp, extClassicalRead, extMeasure, extFits, ho]
          exact ih _ b g f d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      | rdKey =>
        refine ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hk.1, ?_⟩
        dsimp only [extClassicalRead, extMeasure, extFits]
        intro o; cases o.1 with
        | none => trivial
        | some idx =>
          exact ih _ b g f d (qK - 1) qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      | rdEnc =>
        refine ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one he.1, ?_⟩
        dsimp only [extClassicalRead, extMeasure, extFits]
        intro o; cases o.1 with
        | none => trivial
        | some idx =>
          exact ih _ b g f d qK (qE - 1) (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
      | gate | genMat =>
        exact ih () b g f d qK qE (hg.2 ()) (hf.2 ()) (hd.2 ()) (hk.2 ()) (he.2 ())
      | g1 | g2 =>
        exact ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hg.1, ih () b (g - 1) f d qK qE (hg.2 ()) (hf.2 ()) (hd.2 ()) (hk.2 ()) (he.2 ())⟩
      | finalHash =>
        exact ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hf.1, ih () b g (f - 1) d qK qE (hg.2 ()) (hf.2 ()) (hd.2 ()) (hk.2 ()) (he.2 ())⟩
      | keyNoise =>
        exact ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hk.1, ih () b g f d (qK - 1) qE (hg.2 ()) (hf.2 ()) (hd.2 ()) (hk.2 ()) (he.2 ())⟩
      | encNoise =>
        exact ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one he.1, ih () b g f d qK (qE - 1) (hg.2 ()) (hf.2 ()) (hd.2 ()) (hk.2 ()) (he.2 ())⟩
      | observe =>
        intro o; exact ih o.2 b g f d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
    · cases b with
      | false => trivial
      | true => intro ch z; exact ih (ch, z) false g f d qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)
    · exact ⟨Nat.lt_of_lt_of_le Nat.zero_lt_one hd.1, fun o => ih o b g f (d - 1) qK qE (hg.2 _) (hf.2 _) (hd.2 _) (hk.2 _) (he.2 _)⟩

private theorem buildOtherKeys_fits {u : ℕ} (base : Primitives) (N : ℕ) (w : Z) (j : Fin u)
    (os : OtherCoins p j) (xs : List {i : Fin u // i ≠ j})
    (k : (∀ i : {i : Fin u // i ≠ j}, i ∈ xs → Pub p × QuantumMultiSource.LocalKey p) →
      ExtProgram p (ExtSpace p Z N) true)
    (g f d qK qE : ℕ)
    (hk : ∀ fn, extFits (k fn) g f d qK qE) :
    extFits (buildOtherKeys base N w j os xs k) g f d (qK + xs.length) qE := by
  induction xs with
  | nil => simpa using! hk _
  | cons x xs ih =>
    unfold buildOtherKeys
    intro o1; cases ho1 : o1.1 with
    | none => simp [extClassicalRead, extMeasure, extFits, ho1]
    | some idx1 =>
      simp only [extClassicalRead, extMeasure, extFits, ho1]
      refine ⟨by simp, fun o2 => ?_⟩
      cases ho2 : o2.1 with
      | none => simp [extFits]
      | some idx2 =>
        have hsub : qK + (x :: xs).length - 1 = qK + xs.length := by simp
        rw [hsub]
        exact ih _ (fun fn => hk _)

private theorem free_ext_coins {X : Type} (w : (ℕ ⊕ ExtOp) → ℕ) (hw : ∀ n, w (.inl n) = 0)
    (D : ProbComp X) : USimulation.Within w (liftM D : PublicComp (extSpec p Z) X) 0 := by
  induction D using OracleComp.inductionOn with
  | pure _ | failure => trivial
  | query_bind n t k ih =>
    change USimulation.Within w
      ((liftM (query (spec := PublicOracles (extSpec p Z)) (.inl n) t) : PublicComp (extSpec p Z) _) >>=
        fun y => (liftM (k y) : PublicComp (extSpec p Z) X)) 0
    exact ⟨by simp [hw], fun y => by simpa [hw] using! ih y⟩

private theorem bind_ext_coins {X Y : Type} (w : (ℕ ⊕ ExtOp) → ℕ) (hw : ∀ n, w (.inl n) = 0)
    (D : ProbComp X) (k : X → PublicComp (extSpec p Z) Y) (q : ℕ)
    (ok : ∀ x, USimulation.Within w (k x) q) :
    USimulation.Within w (liftM D >>= k) q := by
  simpa using USimulation.Within.bind (free_ext_coins w hw D) ok

private theorem localSlot_ext_within {u cap : ℕ} (base : Primitives)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap)
    (os : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p)) (pk : Pub p)
    (w : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ)
    (w_ch : w (.inr (.inl ())) = 0) (_w_unif : ∀ n, w (.inl (.inl n)) = 0)
    (ce cd q qD : ℕ)
    (henc : ∀ pk' b, USimulation.Within (fun i => w (.inl i))
      (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) ce)
    (hdec : ∀ ks ct, USimulation.Within (fun i => w (.inl i))
      ((extScheme (Z := Z) p base).decaps ks ct) cd)
    (hA : ∀ view, USimulation.Within w (A view) q)
    (hD : ∀ view, USimulation.Within dWeight (A view) qD) :
    USimulation.Within w (QuantumSlotHybrid.localSlot (extScheme (Z := Z) p base) j s os pk A)
      (q + ce * (u * cap - 1) + cd * qD) := by
  let view := Figure5UserSetup.insert j pk (fun i hi => (os i hi).1)
  have hD' : USimulation.Within Figure5UserBudget.countDecaps (A view) qD := by
    have heq : (Figure5UserBudget.countDecaps : (ℕ ⊕ ExtOp) ⊕ (Unit ⊕ Unit) → ℕ) = dWeight := by
      funext i; rcases i with (_ | _) | (⟨⟩ | ⟨⟩) <;> rfl
    rw [heq]; exact hD view
  have ha := Figure5UserBudget.emulate_bound (extScheme p base) j os w w_ch ce cd
    (fun i hi b => henc (os i hi).1 b) (fun i hi ct => hdec (os i hi).2 ct)
    (A view) (Hist.empty : Hist u cap _) q qD (hA view) hD'
  have hb := Figure5SlotBudget.embed_bound (extScheme p base) (fun _ => pk) s.val w w_ch ce
    (fun pk' b => henc pk' b) _ (Hist.empty : Hist 1 cap _) _ ha
  apply hb.mono
  rw [Figure5UserBudget.slots_empty]
  simp only [Figure5SlotBudget.localSlots, Hist.empty, List.length_nil, Nat.sub_zero, Nat.zero_le,
    s.isLt, and_self, ↓reduceIte]
  have hu1 : u - 1 + 1 = u := by have := j.isLt; omega
  have he := congrArg (fun t => t * cap) hu1
  simp only [Nat.add_mul, Nat.one_mul] at he
  have hs := s.isLt
  have h1 : (u - 1) * cap + (cap - 1) = u * cap - 1 := by omega
  have hmul : ce * ((u - 1) * cap) + ce * (cap - 1) = ce * (u * cap - 1) := by
    rw [← Nat.mul_add, h1]
  omega

/-- Target single-slot QROM budget derived from multi-user budgets `(qG, qF, qD)`. -/
def slotExtBudget (p : Profile) (qG qF qD u cap : ℕ) : QROM.Budget where
  users := 1
  challenges := 1
  q := qG + 2 * (u * cap - 1) + 2 * qD
  qF := qF + (u * cap - 1) + 2 * qD
  qD := qD
  depth := qG + 2 * (u * cap - 1) + 2 * qD
  saltBits := 8 * p.saltBytes
  lambda := 8 * p.secBytes
  gamma := 8 * p.seedSEBytes
  messages := ⟨Fintype.card (Field p), Fintype.card_pos⟩
  delta := table4 p

theorem slotExtStrategy_bounded {u cap : ℕ} (base : Primitives)
    (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (j : Fin u) (s : Fin cap) (os : OtherCoins p j)
    (qG qF qD qK qE : ℕ) (caps : MultiExtCaps A qG qF qD qK qE) :
    boundedExtStrategy (slotExtStrategy base ψ unit A j s os)
      (slotExtBudget p qG qF qD u cap) (qK + (u - 1)) (qE + (u * cap - 1) + qD) := by
  intro pk
  unfold slotExtStrategy slotExtStrategyN slotExtProg
  dsimp only
  have hlen : ((Finset.univ : Finset {i : Fin u // i ≠ j}).toList).length = u - 1 := by
    rw [Finset.length_toList, Finset.card_univ, Fintype.card_subtype_compl, Fintype.card_fin]
    have h1 : Fintype.card {i : Fin u // i = j} = 1 := Fintype.card_unique
    omega
  rw [← hlen]
  apply buildOtherKeys_fits
  intro fn
  let osKeys : Figure5UserSetup.Others j (Pub p × QuantumMultiSource.LocalKey p) :=
    fun i hi => fn ⟨i, hi⟩ (Finset.mem_toList.mpr (Finset.mem_univ _))
  have hg_enc (pk' : Pub p) (b : Bool) :
      USimulation.Within (fun i => gWeight (.inl i)) (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) 2 := by
    unfold Figure5SlotHybrid.issue extScheme
    apply USimulation.Within.bind (m := 0)
    · apply bind_ext_coins _ (fun _ => rfl); intro _
      apply bind_ext_coins _ (fun _ => rfl); intro _
      exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩
    · intro _; apply bind_ext_coins _ (fun _ => rfl); intro _; trivial
  have hg_dec (ks : QuantumMultiSource.LocalKey p) (ct : Cipher p) :
      USimulation.Within (fun i => gWeight (.inl i)) ((extScheme (Z := Z) p base).decaps ks ct) 2 :=
    ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩⟩
  have hf_enc (pk' : Pub p) (b : Bool) :
      USimulation.Within (fun i => fWeight (.inl i)) (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) 1 := by
    unfold Figure5SlotHybrid.issue extScheme
    apply USimulation.Within.bind (m := 0)
    · apply bind_ext_coins _ (fun _ => rfl); intro _
      apply bind_ext_coins _ (fun _ => rfl); intro _
      exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩
    · intro _; apply bind_ext_coins _ (fun _ => rfl); intro _; trivial
  have hf_dec (ks : QuantumMultiSource.LocalKey p) (ct : Cipher p) :
      USimulation.Within (fun i => fWeight (.inl i)) ((extScheme (Z := Z) p base).decaps ks ct) 2 :=
    ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩⟩
  have hk_enc (pk' : Pub p) (b : Bool) :
      USimulation.Within (fun i => kWeight (.inl i)) (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) 0 := by
    unfold Figure5SlotHybrid.issue extScheme
    apply USimulation.Within.bind (m := 0)
    · apply bind_ext_coins _ (fun _ => rfl); intro _
      apply bind_ext_coins _ (fun _ => rfl); intro _
      exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩
    · intro _; apply bind_ext_coins _ (fun _ => rfl); intro _; trivial
  have hk_dec (ks : QuantumMultiSource.LocalKey p) (ct : Cipher p) :
      USimulation.Within (fun i => kWeight (.inl i)) ((extScheme (Z := Z) p base).decaps ks ct) 0 :=
    ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩⟩
  have he_enc (pk' : Pub p) (b : Bool) :
      USimulation.Within (fun i => eWeight (.inl i)) (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) 1 := by
    unfold Figure5SlotHybrid.issue extScheme
    apply USimulation.Within.bind (m := 0)
    · apply bind_ext_coins _ (fun _ => rfl); intro _
      apply bind_ext_coins _ (fun _ => rfl); intro _
      exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩
    · intro _; apply bind_ext_coins _ (fun _ => rfl); intro _; trivial
  have he_dec (ks : QuantumMultiSource.LocalKey p) (ct : Cipher p) :
      USimulation.Within (fun i => eWeight (.inl i)) ((extScheme (Z := Z) p base).decaps ks ct) 1 :=
    ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩⟩
  have hd_enc (pk' : Pub p) (b : Bool) :
      USimulation.Within (fun i => dWeight (.inl i)) (Figure5SlotHybrid.issue (extScheme (Z := Z) p base) pk' b) 0 := by
    unfold Figure5SlotHybrid.issue extScheme
    apply USimulation.Within.bind (m := 0)
    · apply bind_ext_coins _ (fun _ => rfl); intro _
      apply bind_ext_coins _ (fun _ => rfl); intro _
      exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩
    · intro _; apply bind_ext_coins _ (fun _ => rfl); intro _; trivial
  have hd_dec (ks : QuantumMultiSource.LocalKey p) (ct : Cipher p) :
      USimulation.Within (fun i => dWeight (.inl i)) ((extScheme (Z := Z) p base).decaps ks ct) 0 :=
    ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩⟩⟩⟩
  have bg := localSlot_ext_within base A j s osKeys pk gWeight rfl (fun _ => rfl) 2 2 qG qD hg_enc hg_dec caps.g caps.d
  have bf := localSlot_ext_within base A j s osKeys pk fWeight rfl (fun _ => rfl) 1 2 qF qD hf_enc hf_dec caps.f caps.d
  have bd := localSlot_ext_within base A j s osKeys pk dWeight rfl (fun _ => rfl) 0 0 qD qD hd_enc hd_dec caps.d caps.d
  have bk := localSlot_ext_within base A j s osKeys pk kWeight rfl (fun _ => rfl) 0 0 qK qD hk_enc hk_dec caps.k caps.d
  have be := localSlot_ext_within base A j s osKeys pk eWeight rfl (fun _ => rfl) 1 1 qE qD he_enc he_dec caps.e caps.d
  simp only [one_mul, zero_mul, add_zero] at bf bd bk be
  exact compileExt_fits _ _ _ true _ _ _ _ _ bg bf bd bk be

/-- **End-to-End Multi-User (`u, cap ≥ 1`) Quantum Figure 5 IND-CCA → Uniform-Secret
Exact Rounded-Gaussian Decision-LWE (Sum Form, All 12 Profiles).** -/
theorem multi_ext_to_lwe_sum {u cap : ℕ} [LinearOrder (Derive p)] (base : Primitives)
    (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (qG qF qD qK qE t : ℕ)
    (caps : MultiExtCaps A qG qF qD qK qE) :
    let B := slotExtBudget p qG qF qD u cap
    |multiExtGame base ψ A cap false - multiExtGame base ψ A cap true| ≤
      ∑ j : Fin u, ∑ s : Fin cap,
        mean (flat (OtherCoins p j)) fun os =>
          quantumLweBound p B (qK + (u - 1)) (qE + (u * cap - 1) + qD)
            (quantumUniformLwe base (slotExtStrategy base ψ unit A j s os) t) := by
  apply (multiExt_to_slots base ψ A cap).trans
  apply Finset.sum_le_sum; intro j _
  apply Finset.sum_le_sum; intro s _
  rw [singleExtSlot_eq_extSource base ψ unit A j s false,
      singleExtSlot_eq_extSource base ψ unit A j s true]
  simp only [Bool.not_false, Bool.not_true]
  have habs : ∀ {α : Type} [Fintype α] (μ : PMF α) (f g : α → ℝ),
      |mean μ f - mean μ g| ≤ mean μ (fun x => |f x - g x|) := fun μ f g => by
    unfold mean; rw [← Finset.sum_sub_distrib]
    refine (Finset.abs_sum_le_sum_abs ..).trans (Finset.sum_le_sum fun x _ => ?_)
    rw [← mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]
  apply (habs _ _ _).trans
  apply mean_mono; intro os _
  exact one_to_lwe base (slotExtStrategy base ψ unit A j s os)
    (slotExtBudget p qG qF qD u cap) (qK + (u - 1)) (qE + (u * cap - 1) + qD) t
    (slotExtStrategy_bounded base ψ unit A j s os qG qF qD qK qE caps) le_rfl le_rfl

/-- **End-to-End Multi-User (`u, cap ≥ 1`) Quantum Figure 5 IND-CCA → Uniform-Secret
Exact Rounded-Gaussian Decision-LWE (Single Concrete Witness, All 12 Profiles).**

Closes ALL FOUR remaining multi-user gaps between Theorem 2 and Theorems 3–4:
- Coherent quantum access to `G₁`, `G₂`, `F`, `Gen` (unbounded), `0x5F` (`qK`),
  and `0x96` (`qE`), plus adaptive classical `Decaps(j, ct)` across all `u` users;
- Decoupled raw-byte noise expansion table `T` with exact budgets `qK + (u - 1)`
  and `qE + (u * cap - 1) + qD`;
- Exact non-vacuous paper Rényi divergence switch at `s = 32n + 64`;
- Ideal SHAKE / ideal AES `Gen` → uniform `A` (`1 / acceptance p`) → `8 + 8`
  Theorem 3 + Theorem 4 uniform-secret exact rounded-Gaussian decision-LWE. -/
theorem multi_ext_to_lwe {u cap : ℕ} [NeZero u] [NeZero cap] [LinearOrder (Derive p)]
    (base : Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀ pks, ‖ψ pks‖ = 1)
    (A : MultiExtController p Z u) (qG qF qD qK qE t : ℕ)
    (caps : MultiExtCaps A qG qF qD qK qE) :
    let B := slotExtBudget p qG qF qD u cap
    ∃ (j : Fin u) (s : Fin cap) (os : OtherCoins p j),
      |multiExtGame base ψ A cap false - multiExtGame base ψ A cap true| ≤
        ((u * cap : ℕ) : ℝ) *
          quantumLweBound p B (qK + (u - 1)) (qE + (u * cap - 1) + qD)
            (quantumUniformLwe base (slotExtStrategy base ψ unit A j s os) t) := by
  let B := slotExtBudget p qG qF qD u cap
  let qK' := qK + (u - 1)
  let qE' := qE + (u * cap - 1) + qD
  let scoreOf (j : Fin u) (s : Fin cap) (os : OtherCoins p j) : ℝ :=
    quantumLweBound p B qK' qE' (quantumUniformLwe base (slotExtStrategy base ψ unit A j s os) t)
  have hex_os (j : Fin u) (s : Fin cap) :
      ∃ os : OtherCoins p j, mean (flat (OtherCoins p j)) (scoreOf j s) ≤ scoreOf j s os := by
    obtain ⟨os, _, hmax⟩ := Finset.exists_max_image Finset.univ (scoreOf j s) Finset.univ_nonempty
    exact ⟨os, (mean_mono _ fun x _ => hmax x (Finset.mem_univ _)).trans_eq (const_mean ..)⟩
  choose osMax hosMax using hex_os
  let bestSlot (x : Fin u × Fin cap) : ℝ := scoreOf x.1 x.2 (osMax x.1 x.2)
  have hne : (Finset.univ : Finset (Fin u × Fin cap)).Nonempty := by
    exact ⟨(⟨0, Nat.pos_of_ne_zero (NeZero.ne u)⟩, ⟨0, Nat.pos_of_ne_zero (NeZero.ne cap)⟩), Finset.mem_univ _⟩
  obtain ⟨⟨j₀, s₀⟩, _, hmaxSlot⟩ := Finset.exists_max_image Finset.univ bestSlot hne
  refine ⟨j₀, s₀, osMax j₀ s₀, ?_⟩
  have hsum := multi_ext_to_lwe_sum (cap := cap) base ψ unit A qG qF qD qK qE t caps
  refine hsum.trans ?_
  calc
    ∑ j : Fin u, ∑ s : Fin cap, mean (flat (OtherCoins p j)) (scoreOf j s)
        ≤ ∑ j : Fin u, ∑ s : Fin cap, scoreOf j s (osMax j s) :=
          Finset.sum_le_sum fun j _ => Finset.sum_le_sum fun s _ => hosMax j s
    _ ≤ ∑ _j : Fin u, ∑ _s : Fin cap, scoreOf j₀ s₀ (osMax j₀ s₀) :=
          Finset.sum_le_sum fun j _ => Finset.sum_le_sum fun s _ => hmaxSlot (j, s) (Finset.mem_univ _)
    _ = ((u * cap : ℕ) : ℝ) * scoreOf j₀ s₀ (osMax j₀ s₀) := by
          simp [Finset.sum_const, nsmul_eq_mul, Nat.cast_mul, mul_assoc]

end
end Frodo.Security.Figure5QuantumMultiUser
