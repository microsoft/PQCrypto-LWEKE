import SecurityProofs.Quantum.Figure5.SingleUserOracles
import SecurityProofs.Quantum.SparseCapacity
import SecurityProofs.Quantum.DecapSequenceGrowth

/-! Decouple the shared raw-byte noise-expansion table `T` from the
challenger's two independent seeds `(rk, re)` in the single-user quantum
Figure 5 monitor hit probability.

The challenger's key and encryption noise rows `(bk, be)` are resampled via
`Figure5Expansion.swap_row` into a patched table `patchTable T rk re bk be`.
Averaging over the hidden uniform seeds `(rk, re)` — which are independent of
`(pk, c)` and of the unpatched reference execution — bounds the distinguishing
gap across:
- `qK` coherent `0x5F` queries: `4 * qK * √(seedMass p)`
- `qE` coherent `0x96` queries: `4 * qE * √(seedMass p)`
- `qD` classical decapsulations (with sparse compressed-DB capacity `M = q + qD`):
  `8 * qD * √(M + 1) * √(seedMass p)`
- unbounded coherent `Gen` queries: `0`. -/
namespace Frodo.Security.Figure5QuantumSingleUser
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose Figure5Expansion Figure5MixtureSecurity
open SHAKEMatrix QuantumAdaptiveLoose QuantumSparseStorage
open QuantumExtract hiding flat
open Figure5MeasuredCompiler (changeDB)
open Figure5FreshGenSource (law family)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
set_option maxRecDepth 7000

open private Figure5Expansion.Address Figure5Expansion.FlatTable Figure5Expansion.flatLaw
  Figure5Expansion.byteLaw Figure5Expansion.swap_row from SecurityProofs.Figure5.ExpansionLaw
open private QuantumExtract.project_sub QuantumExtract.project_smul QuantumExtract.project_inner
  from SecurityProofs.Quantum.ExtractCell
open private QuantumExtract.splitAt from SecurityProofs.Quantum.ExtractTransparency
open private QuantumExtract.complement from SecurityProofs.Quantum.ExtractSelected
open private QuantumDecapInstrument.Measured.transfer
  from SecurityProofs.Quantum.ClassicalDecapCoupling
open private QuantumDecapInstrument.Measured.diff_sum
  from SecurityProofs.Quantum.ClassicalDecapTree
open private QuantumSparseStorage.sameNorm from SecurityProofs.Quantum.SparseRun
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5CoeffPKE.key_raw Figure5CoeffPKE.enc_raw from SecurityProofs.Figure5.CoeffPKE
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

/-- Patch a raw-byte expansion table at one key seed `rk` and one encryption
seed `re`. The two domains `.key` and `.enc` are always disjoint. -/
def patchTable (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc) : Table p
  | .key, s => if s = rk then bk else T .key s
  | .enc, s => if s = re then be else T .enc s

@[simp] theorem patchTable_key_self (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc) :
    patchTable T rk re bk be .key rk = bk := by simp [patchTable]

@[simp] theorem patchTable_enc_self (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc) :
    patchTable T rk re bk be .enc re = be := by simp [patchTable]

theorem patchTable_key_ne (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc)
    {s : Seed p} (hs : s ≠ rk) :
    patchTable T rk re bk be .key s = T .key s := by simp [patchTable, hs]

theorem patchTable_enc_ne (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc)
    {s : Seed p} (hs : s ≠ re) :
    patchTable T rk re bk be .enc s = T .enc s := by simp [patchTable, hs]

/-- Exact resampling of two distinct domain rows (`(.key, rk)` and `(.enc, re)`)
from the shared ideal raw-byte table `tableLaw p`. -/
theorem tableLaw_resample_pair (p : Profile) (rk re : Seed p)
    (f : Table p → Row p .key → Row p .enc → ℝ) :
    mean (tableLaw p) (fun T => f T (T .key rk) (T .enc re)) =
      mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
        mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
          mean (tableLaw p) fun T => f (patchTable T rk re bk be) bk be := by
  let a : Figure5Expansion.Address p := (.key, rk)
  let b : Figure5Expansion.Address p := (.enc, re)
  have hab : a ≠ b := by simp [a, b]
  let toTab : Figure5Expansion.FlatTable p → Table p := fun t d s => t (d, s)
  have h1 := Figure5Expansion.swap_row p a (fun t bk => PMF.pure (toTab t, bk, t b))
  have h2 (bk : Row p .key) :
      (Figure5Expansion.flatLaw p).bind (fun t =>
        PMF.pure (toTab (Function.update t a bk), bk, Function.update t a bk b)) =
      (Figure5Expansion.byteLaw p b).bind fun be =>
        (Figure5Expansion.flatLaw p).bind fun t =>
          PMF.pure (patchTable (toTab t) rk re bk be, bk, be) := by
    have hswap := Figure5Expansion.swap_row p b
      (fun t be => PMF.pure (toTab (Function.update t a bk), bk, be))
    have heq : (fun t : Figure5Expansion.FlatTable p =>
        PMF.pure (toTab (Function.update t a bk), bk, Function.update t a bk b)) =
        (fun t => PMF.pure (toTab (Function.update t a bk), bk, t b)) := by
      funext t; simp [Function.update_of_ne hab.symm]
    rw [heq, hswap]
    apply congrArg (Figure5Expansion.byteLaw p b).bind; funext be
    apply congrArg (Figure5Expansion.flatLaw p).bind; funext t
    congr 1; apply Prod.ext
    · funext d s
      cases d with
      | key =>
        by_cases hs : s = rk
        · subst hs; simp [patchTable, toTab, a, b, Function.update_self]
        · have h1' : (AdaptiveNoise.Domain.key, s) ≠ a := by simp [a, hs]
          have h2' : (AdaptiveNoise.Domain.key, s) ≠ b := by simp [b]
          simp [patchTable, toTab, hs, Function.update_of_ne h1', Function.update_of_ne h2']
      | enc =>
        by_cases hs : s = re
        · subst hs
          have h1' : b ≠ a := hab.symm
          simp [patchTable, toTab, a, b, Function.update_of_ne h1', Function.update_self]
        · have h1' : (AdaptiveNoise.Domain.enc, s) ≠ a := by simp [a]
          have h2' : (AdaptiveNoise.Domain.enc, s) ≠ b := by simp [b, hs]
          simp [patchTable, toTab, hs, Function.update_of_ne h1', Function.update_of_ne h2']
    · rfl
  have hlaw :
      (tableLaw p).bind (fun T => PMF.pure (T, T .key rk, T .enc re)) =
      (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))).bind fun bk =>
        (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))).bind fun be =>
          (tableLaw p).bind fun T => PMF.pure (patchTable T rk re bk be, bk, be) := by
    unfold tableLaw
    rw [PMF.bind_map]
    change (Figure5Expansion.flatLaw p).bind (fun t => PMF.pure (toTab t, t a, t b)) = _
    rw [h1]
    apply congrArg (Figure5Expansion.byteLaw p a).bind; funext bk
    rw [h2 bk]
    apply congrArg (Figure5Expansion.byteLaw p b).bind; funext be
    simp only [PMF.bind_map, Function.comp_def, toTab]
  have hm := congrArg (fun D => mean D (fun x => f x.1 x.2.1 x.2.2)) hlaw
  simpa only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure] using hm

/-- Bad `G₂` answer set matching a fixed encryption seed `re`. -/
def seedBad (p : Profile) (re : Seed p) : Derive p → Finset (G2Answer p) :=
  fun _ => Finset.univ.filter fun y : Pair p => y.1 = re

theorem seedBad_density (p : Profile) (re : Seed p) (x : Derive p) :
    ((seedBad p re x).card : ℝ) / (Fintype.card (G2Answer p) : ℝ) = seedMass p := by
  have hcard : (seedBad p re x).card = Fintype.card (Field p) := by
    let e : Field p ≃ {y : Pair p // y ∈ seedBad p re x} :=
      { toFun := fun k => ⟨(re, k), by simp [seedBad]⟩
        invFun := fun y => y.1.2
        left_inv := fun _ => rfl
        right_inv := fun ⟨⟨s, k⟩, hy⟩ => by
          have hs : s = re := (Finset.mem_filter.mp hy).2
          subst hs; rfl }
    have := Fintype.card_congr e
    simpa [Fintype.card_coe] using this.symm
  rw [hcard, show Fintype.card (G2Answer p) = Fintype.card (Seed p) * Fintype.card (Field p) from
    Fintype.card_prod _ _, Nat.cast_mul]
  have hfp : (Fintype.card (Field p) : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_ne_zero
  have hsp : (Fintype.card (Seed p) : ℝ) = (2 : ℝ)^(8 * p.seedSEBytes) := by
    rw [Figure5ExpansionAtom.byte_card p.seedSEBytes, Nat.cast_pow, Nat.cast_ofNat]
  unfold seedMass
  rw [← hsp]
  field_simp <;> ring

/-- Mirror of `ExtractSelected.reject_of_selected`: projecting onto `S` after
decompression of a cell orthogonal to `S` has squared norm at most `2 * |S|/|Y| * ‖u‖²`. -/
private theorem verify_of_complement {Y : Type} [Fintype Y] [Nonempty Y]
    (S : Finset Y) (u : Cell Y) (hzero : project S u = 0) :
    ‖verifyCell S u‖^2 ≤ 2 * ((S.card : ℝ) / Fintype.card Y) * ‖u‖^2 := by
  have form : project S (decompress Y u) = -(inner (𝕜 := ℂ) (axis Y) u • project S (axis Y)) := by
    rw [decompress_apply, QuantumExtract.project_sub, QuantumExtract.project_smul, hzero, zero_sub]
  rw [verifyCell, LinearIsometryEquiv.norm_map, form, norm_neg, norm_smul]
  have h := mul_le_mul_of_nonneg_right (norm_inner_le_norm (𝕜 := ℂ) (axis Y) u) (norm_nonneg (project S (axis Y)))
  apply (pow_le_pow_left₀ (mul_nonneg (norm_nonneg _) (norm_nonneg _)) h 2).trans
  rw [mul_pow, mul_pow, axis_sq, project_axis_sq]
  apply le_of_eq; ring

private theorem verify_contract {Y : Type} [Fintype Y] [Nonempty Y]
    (S : Finset Y) (v : Cell Y) : ‖verifyCell S v‖ ≤ ‖v‖ := by
  rw [verifyCell, LinearIsometryEquiv.norm_map]
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [← LinearIsometryEquiv.norm_map (decompress Y) v]
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ), PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  apply Finset.sum_le_sum; intro o _
  cases o with
  | none => simp [project, sq_nonneg]
  | some y => by_cases h : y ∈ S <;> simp [project, h, sq_nonneg]

private theorem verifyCell_sq_le {Y : Type} [Fintype Y] [Nonempty Y]
    (S : Finset Y) (c : Cell Y) :
    ‖verifyCell S c‖^2 ≤ 2 * ‖project S c‖^2 + 4 * ((S.card : ℝ) / Fintype.card Y) * ‖c‖^2 := by
  let pS := project S c
  let u := c - pS
  have hu : project S u = 0 := by
    ext o
    cases o with
    | none => simp [u, pS, project]
    | some y => by_cases hy : y ∈ S <;> simp [u, pS, project, hy]
  have hsplit : verifyCell S c = verifyCell S pS + verifyCell S u := by
    have hadd : c = pS + u := by simp [u]
    conv_lhs => rw [hadd]
    unfold verifyCell
    rw [map_add]
    have hpadd : project S (decompress Y pS + decompress Y u) =
        project S (decompress Y pS) + project S (decompress Y u) := by
      ext o; cases o with
      | none => simp [project]
      | some y => by_cases hy : y ∈ S <;> simp [project, hy]
    rw [hpadd, map_add]
  have htri : ‖verifyCell S c‖ ≤ ‖verifyCell S pS‖ + ‖verifyCell S u‖ := by
    rw [hsplit]; exact norm_add_le _ _
  have hsq : ‖verifyCell S c‖^2 ≤ 2 * ‖verifyCell S pS‖^2 + 2 * ‖verifyCell S u‖^2 := by
    have h1 := pow_le_pow_left₀ (norm_nonneg _) htri 2
    nlinarith [sq_nonneg (‖verifyCell S pS‖ - ‖verifyCell S u‖)]
  have h1 : ‖verifyCell S pS‖^2 ≤ ‖pS‖^2 :=
    pow_le_pow_left₀ (norm_nonneg _) (verify_contract S pS) 2
  have hu_le : ‖u‖^2 ≤ ‖c‖^2 := by
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ), PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
    apply Finset.sum_le_sum; intro o _
    cases o with
    | none => simp [u, pS, project]
    | some y => by_cases hy : y ∈ S <;> simp [u, pS, project, hy, sq_nonneg]
  have h2 := (verify_of_complement S u hu).trans
    (mul_le_mul_of_nonneg_left hu_le (by positivity))
  linarith

private theorem encrypt_agree_of_enc_ne (base : Ietf.Primitives) (T₁ T₂ : Table p) (re : Seed p)
    (hagree : ∀ s ≠ re, T₁ .enc s = T₂ .enc s) (pk : Pub p) (m : Field p) {s : Seed p} (hs : s ≠ re) :
    (pke p (primitives p base T₁)).encrypt pk m s = (pke p (primitives p base T₂)).encrypt pk m s := by
  rw [← Figure5CoeffPKE.frozen_raw p base T₁, ← Figure5CoeffPKE.frozen_raw p base T₂]
  change Figure5CoeffPKE.encAt p base pk m (AdaptiveNoise.readSlots p .enc (T₁ .enc s)) =
         Figure5CoeffPKE.encAt p base pk m (AdaptiveNoise.readSlots p .enc (T₂ .enc s))
  rw [hagree s hs]

private theorem fiber_agree_of_ne (base : Ietf.Primitives) (T₁ T₂ : Table p) (re : Seed p)
    (hagree : ∀ s ≠ re, T₁ .enc s = T₂ .enc s) (r : Request p (Derive p)) (x : Derive p)
    {y : G2Answer p} (hy : y.1 ≠ re) :
    (y ∈ targetFiber (primitives p base T₁) r x) ↔ (y ∈ targetFiber (primitives p base T₂) r x) := by
  unfold targetFiber decapFiber
  cases hdec : QuantumDecapInstrument.decode r x with
  | none => simp [hdec]
  | some m => simp [hdec, encrypt_agree_of_enc_ne base T₁ T₂ re hagree r.pk m hy]

/-- Squared mass of basis states whose compressed database contains an entry
with encryption seed `re`. -/
def markedSq (re : Seed p) (v : Ket (Derive p) (G2Answer p) Z) : ℝ :=
  ∑ z : Z, ∑ db : DB (Derive p) (G2Answer p),
    if MarkedDB.marked (seedBad p re) db then ‖compress v db z‖^2 else 0

/-- Key decapsulation decoupling lemma: if `T₁` and `T₂` agree on `.enc`
everywhere except at one seed `re`, then the L² branch discrepancy of
`Measured.branch .sim` is bounded by `12 * markedSq + 16 * seedMass * ‖v‖²`. -/
theorem branch_patch_sq (base : Ietf.Primitives) (T₁ T₂ : Table p) (re : Seed p)
    (hagree : ∀ s ≠ re, T₁ .enc s = T₂ .enc s)
    (r : Request p (Derive p)) (v : Ket (Derive p) (G2Answer p) Z) :
    (∑ o : Option (Derive p) × Field p,
      ‖Measured.branch .sim (primitives p base T₁) r v o.1 o.2 -
       Measured.branch .sim (primitives p base T₂) r v o.1 o.2‖^2) ≤
      12 * markedSq re v + 16 * seedMass p * ‖v‖^2 := by
  let pr₁ := primitives p base T₁
  let pr₂ := primitives p base T₂
  let S₁ := fun _ : Z => targetFiber pr₁ r
  let S₂ := fun _ : Z => targetFiber pr₂ r
  let w₁ := decompressed S₁ (compress v)
  let w₂ := decompressed S₂ (compress v)
  let f₁ := fun (_ : Z) t h => simulatedReply pr₁ r t h
  let f₂ := fun (_ : Z) t h => simulatedReply pr₂ r t h
  have hexpand :
      (∑ o : Option (Derive p) × Field p,
        ‖Measured.branch .sim pr₁ r v o.1 o.2 - Measured.branch .sim pr₂ r v o.1 o.2‖^2) =
      ‖writeKey w₁ f₁ - writeKey w₂ f₂‖^2 := by
    have sqcoords : ∀ u : Ket (Derive p) (G2Answer p) Z, ‖u‖^2 = ∑ z, ∑ h, ‖u (z, h)‖^2 := fun u => by
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB (Derive p) (G2Answer p) => ℂ), Fintype.sum_prod_type]
    simp_rw [sqcoords]
    rw [Finset.sum_comm]
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : QuantumDecapInstrument.Registers (Derive p) (G2Answer p) Z (Field p) => ℂ)]
    simp only [QuantumDecapInstrument.Registers, Fintype.sum_prod_type]
    apply Finset.sum_congr rfl; intro z _
    apply Finset.sum_congr rfl; intro t _
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro db _
    apply Finset.sum_congr rfl; intro k _
    by_cases a : k = f₁ z t db <;> by_cases b : k = f₂ z t db <;>
      simp [Measured.branch, Measured.projected, Measured.key, writeKey, w₁, w₂, f₁, f₂, S₁, S₂] at a b ⊢ <;> rfl
  rw [hexpand]
  have hsplit : ‖writeKey w₁ f₁ - writeKey w₂ f₂‖^2 ≤
      2 * ‖writeKey w₁ f₁ - writeKey w₂ f₁‖^2 + 2 * ‖writeKey w₂ f₁ - writeKey w₂ f₂‖^2 := by
    have htri : ‖writeKey w₁ f₁ - writeKey w₂ f₂‖ ≤
        ‖writeKey w₁ f₁ - writeKey w₂ f₁‖ + ‖writeKey w₂ f₁ - writeKey w₂ f₂‖ := by
      have : writeKey w₁ f₁ - writeKey w₂ f₂ =
          (writeKey w₁ f₁ - writeKey w₂ f₁) + (writeKey w₂ f₁ - writeKey w₂ f₂) := by abel
      rw [this]; exact norm_add_le _ _
    have hsq := pow_le_pow_left₀ (norm_nonneg _) htri 2
    nlinarith [sq_nonneg (‖writeKey w₁ f₁ - writeKey w₂ f₁‖ - ‖writeKey w₂ f₁ - writeKey w₂ f₂‖)]
  -- Term 1: ‖writeKey w₁ f₁ - writeKey w₂ f₁‖² ≤ 2 * markedSq re v
  have hterm1 : ‖writeKey w₁ f₁ - writeKey w₂ f₁‖^2 ≤ 2 * markedSq re v := by
    have hiso : ‖writeKey w₁ f₁ - writeKey w₂ f₁‖^2 =
        ∑ z : Z, ∑ t : Option (Derive p), ∑ db : DB (Derive p) (G2Answer p),
          ‖recordBranch S₁ (compress v) t db z - recordBranch S₂ (compress v) t db z‖^2 := by
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : QuantumDecapInstrument.Registers (Derive p) (G2Answer p) Z (Field p) => ℂ)]
      simp only [QuantumDecapInstrument.Registers, Fintype.sum_prod_type]
      apply Finset.sum_congr rfl; intro z _
      apply Finset.sum_congr rfl; intro t _
      have hk : (∑ h : DB (Derive p) (G2Answer p), ∑ k : Field p,
          ‖(writeKey w₁ f₁ - writeKey w₂ f₁) (z, t, h, k)‖^2) =
          ∑ h : DB (Derive p) (G2Answer p), ‖w₁ t h z - w₂ t h z‖^2 := by
        apply Finset.sum_congr rfl; intro h _
        rw [Finset.sum_eq_single (f₁ z t h)]
        · simp [writeKey]
        · intro k _ hne; simp [writeKey, hne]
        · simp
      rw [hk]
      have hsub : ∀ h, w₁ t h z - w₂ t h z =
          basisChange (Finset.univ : Finset (Derive p)).toList
            (fun db w => recordBranch S₁ (compress v) t db w - recordBranch S₂ (compress v) t db w) h z := by
        intro h
        exact (congrFun (congrFun (Sequence.change_sub (Finset.univ : Finset (Derive p)).toList
          (recordBranch S₁ (compress v) t) (recordBranch S₂ (compress v) t)) h) z).symm
      simp_rw [hsub]
      exact marginal _ _ z
    rw [hiso, markedSq, Finset.mul_sum]
    apply Finset.sum_le_sum; intro z _
    rw [Finset.sum_comm, Finset.mul_sum]
    apply Finset.sum_le_sum; intro db _
    by_cases hm : MarkedDB.marked (seedBad p re) db
    · rw [if_pos hm]
      let t₁ := extraction (S₁ z) db
      let t₂ := extraction (S₂ z) db
      have hpt : ∀ t : Option (Derive p),
          ‖recordBranch S₁ (compress v) t db z - recordBranch S₂ (compress v) t db z‖^2 ≤
          (if t = t₁ then ‖compress v db z‖^2 else 0) +
          (if t = t₂ then ‖compress v db z‖^2 else 0) := by
        intro t
        by_cases h1 : extraction (S₁ z) db = t <;> by_cases h2 : extraction (S₂ z) db = t
        · simp [recordBranch, t₁, t₂, h1, h2, sq_nonneg]
        · simp [recordBranch, t₁, t₂, h1, h2, Ne.symm h2, sq_nonneg]
        · simp [recordBranch, t₁, t₂, h1, h2, Ne.symm h1, sq_nonneg]
        · simp [recordBranch, t₁, t₂, h1, h2, Ne.symm h1, Ne.symm h2, sq_nonneg]
      calc
        _ ≤ ∑ t : Option (Derive p),
              ((if t = t₁ then ‖compress v db z‖^2 else 0) +
               (if t = t₂ then ‖compress v db z‖^2 else 0)) :=
          Finset.sum_le_sum fun t _ => hpt t
        _ = 2 * ‖compress v db z‖^2 := by
          rw [Finset.sum_add_distrib, Finset.sum_ite_eq', Finset.sum_ite_eq']
          simp; ring
    · rw [if_neg hm, mul_zero]
      have hext : extraction (S₁ z) db = extraction (S₂ z) db := by
        unfold extraction
        apply congrArg QuantumExtract.first
        apply Finset.filter_congr; intro x _
        cases hdb : db x with
        | none => simp [inFiber]
        | some y =>
          have hne : y.1 ≠ re := by
            intro heq
            apply hm
            refine ⟨x, ?_⟩
            simp [hdb, inFiber, seedBad, heq]
          simp only [inFiber, S₁, S₂, Option.elim_some, decide_eq_true_eq]
          exact fiber_agree_of_ne base T₁ T₂ re hagree r x hne
      have hsum0 : (∑ t : Option (Derive p),
          ‖recordBranch S₁ (compress v) t db z - recordBranch S₂ (compress v) t db z‖^2) = 0 := by
        apply Finset.sum_eq_zero; intro t _
        have hEq : recordBranch S₁ (compress v) t db z = recordBranch S₂ (compress v) t db z := by
          unfold recordBranch; rw [hext]
        rw [hEq, sub_self, norm_zero, zero_pow (by norm_num)]
      rw [hsum0]
  -- Term 2: ‖writeKey w₂ f₁ - writeKey w₂ f₂‖² ≤ 4 * markedSq re v + 8 * seedMass p * ‖v‖²
  have hterm2 : ‖writeKey w₂ f₁ - writeKey w₂ f₂‖^2 ≤ 4 * markedSq re v + 8 * seedMass p * ‖v‖^2 := by
    rw [write_distance]
    have hspec : spectralMass w₂ (fun z t h => f₁ z t h ≠ f₂ z t h) ≤
        ∑ z : Z, ∑ x : Derive p, ∑ h : DB (Derive p) (G2Answer p),
          if inFiber (seedBad p re x) (h x) then ‖w₂ (some x) h z‖^2 else 0 := by
      unfold spectralMass
      apply Finset.sum_le_sum; intro z _
      simp only [Fintype.sum_option, f₁, f₂, simulatedReply, Option.elim_none, ne_eq,
        not_true_eq_false, if_false, Finset.sum_const_zero, zero_add]
      apply Finset.sum_le_sum; intro x _
      apply Finset.sum_le_sum; intro h _
      by_cases hbad : inFiber (seedBad p re x) (h x)
      · rw [if_pos hbad]
        have le_piece (P : Prop) (dec : Decidable P) (y : ℝ) (nonneg : 0 ≤ y) :
            @ite ℝ P dec y 0 ≤ y := by
          cases dec with
          | isTrue _ => exact le_rfl
          | isFalse _ => exact nonneg
        exact le_piece _ _ _ (sq_nonneg _)
      · rw [if_neg hbad]
        have heq : replyAt pr₁ r x (h x) = replyAt pr₂ r x (h x) := by
          cases hh : h x with
          | none => rfl
          | some y =>
            have hne : y.1 ≠ re := by
              intro hyeq; apply hbad; simp [hh, inFiber, seedBad, hyeq]
            dsimp only [pr₁, pr₂]
            simp only [replyAt, fiber_agree_of_ne base T₁ T₂ re hagree r x hne]
        simp [heq]
    have hmarg :
        (∑ z : Z, ∑ x : Derive p, ∑ h : DB (Derive p) (G2Answer p),
          if inFiber (seedBad p re x) (h x) then ‖w₂ (some x) h z‖^2 else 0) ≤
        2 * markedSq re v + 4 * seedMass p * ‖v‖^2 := by
      have hcell (z : Z) (x : Derive p) :
          (∑ h : DB (Derive p) (G2Answer p),
            if inFiber (seedBad p re x) (h x) then ‖w₂ (some x) h z‖^2 else 0) ≤
          2 * (∑ db : DB (Derive p) (G2Answer p),
            if extraction (S₂ z) db = some x ∧ inFiber (seedBad p re x) (db x)
            then ‖compress v db z‖^2 else 0) +
          4 * seedMass p * (∑ db : DB (Derive p) (G2Answer p),
            if extraction (S₂ z) db = some x then ‖compress v db z‖^2 else 0) := by
        have hw : w₂ (some x) = basisChange (Finset.univ : Finset (Derive p)).toList
            (chosen S₂ (compress v) x) := rfl
        rw [hw, Spectral.hit_marginal _ (Finset.nodup_toList _) x (by simp)]
        have hstep := Finset.sum_le_sum (s := Finset.univ) (fun rr _ =>
          verifyCell_sq_le (seedBad p re x) (Spectral.slice (chosen S₂ (compress v) x) x rr z))
        rw [Finset.sum_add_distrib, ← Finset.mul_sum, ← Finset.mul_sum] at hstep
        simp_rw [seedBad_density p re x] at hstep
        refine hstep.trans (add_le_add ?_ ?_)
        · apply mul_le_mul_of_nonneg_left _ (by norm_num)
          have h1 : (∑ rr : {i : Derive p // i ≠ x} → Option (G2Answer p),
              ‖project (seedBad p re x) (Spectral.slice (chosen S₂ (compress v) x) x rr z)‖^2) =
              ∑ db : DB (Derive p) (G2Answer p),
                if extraction (S₂ z) db = some x ∧ inFiber (seedBad p re x) (db x)
                then ‖compress v db z‖^2 else 0 := by
            rw [← (QuantumExtract.splitAt x).sum_comp (fun db =>
              if extraction (S₂ z) db = some x ∧ inFiber (seedBad p re x) (db x)
              then ‖compress v db z‖^2 else 0), Fintype.sum_prod_type]
            apply Finset.sum_congr rfl; intro rr _
            rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option (G2Answer p) => ℂ)]
            apply Finset.sum_congr rfl; intro o _
            change ‖project (seedBad p re x) (Spectral.slice (chosen S₂ (compress v) x) x rr z) o‖^2 =
              if extraction (S₂ z) (table ⟨x, rr⟩ o) = some x ∧ inFiber (seedBad p re x) (table ⟨x, rr⟩ o x)
              then ‖compress v (table ⟨x, rr⟩ o) z‖^2 else 0
            cases o with
            | none => simp [project, table, inFiber]
            | some y =>
              by_cases hy : y ∈ seedBad p re x <;>
                by_cases he : extraction (S₂ z) (table ⟨x, rr⟩ (some y)) = some x <;>
                simp [project, Spectral.slice, chosen, table, inFiber, hy, he]
          exact h1.le
        · apply mul_le_mul_of_nonneg_left _ (by unfold seedMass; positivity)
          have h2 := Spectral.slice_mass (chosen S₂ (compress v) x) x z
          rw [h2]
          apply Finset.sum_le_sum; intro db _
          by_cases he : extraction (S₂ z) db = some x <;> simp [chosen, he]
      calc
        _ ≤ ∑ z : Z, ∑ x : Derive p,
              (2 * (∑ db, if extraction (S₂ z) db = some x ∧ inFiber (seedBad p re x) (db x)
                    then ‖compress v db z‖^2 else 0) +
               4 * seedMass p * (∑ db, if extraction (S₂ z) db = some x
                    then ‖compress v db z‖^2 else 0)) :=
          Finset.sum_le_sum fun z _ => Finset.sum_le_sum fun x _ => hcell z x
        _ = 2 * (∑ z : Z, ∑ db : DB (Derive p) (G2Answer p), ∑ x : Derive p,
              if extraction (S₂ z) db = some x ∧ inFiber (seedBad p re x) (db x)
              then ‖compress v db z‖^2 else 0) +
            4 * seedMass p * (∑ z : Z, ∑ db : DB (Derive p) (G2Answer p), ∑ x : Derive p,
              if extraction (S₂ z) db = some x then ‖compress v db z‖^2 else 0) := by
          simp_rw [Finset.sum_add_distrib, ← Finset.mul_sum]
          congr 1 <;> congr 1 <;> (apply Finset.sum_congr rfl; intro z _; exact Finset.sum_comm)
        _ ≤ 2 * markedSq re v + 4 * seedMass p * ‖v‖^2 := by
          apply add_le_add
          · apply mul_le_mul_of_nonneg_left _ (by norm_num)
            unfold markedSq
            apply Finset.sum_le_sum; intro z _
            apply Finset.sum_le_sum; intro db _
            cases he : extraction (S₂ z) db with
            | none => simp [apply_ite, sq_nonneg]
            | some x₀ =>
              rw [Finset.sum_eq_single x₀]
              · by_cases hbad : inFiber (seedBad p re x₀) (db x₀)
                · have hm : MarkedDB.marked (seedBad p re) db := ⟨x₀, hbad⟩
                  simp [hbad, hm]
                · simp [hbad, apply_ite, sq_nonneg]
              · intro x _ hne; simp [hne.symm]
              · simp
          · apply mul_le_mul_of_nonneg_left _ (by unfold seedMass; positivity)
            rw [← Sequence.compress_weight v]
            unfold bornWeight
            apply Finset.sum_le_sum; intro z _
            apply Finset.sum_le_sum; intro db _
            cases he : extraction (S₂ z) db with
            | none => simp [sq_nonneg]
            | some x₀ =>
              rw [Finset.sum_eq_single x₀]
              · simp
              · intro x _ hne; simp [hne.symm]
              · simp
    linarith [mul_le_mul_of_nonneg_left (hspec.trans hmarg) (by norm_num : (0 : ℝ) ≤ 2)]
  linarith

/-- Sparse-basis version of `markedSq`. -/
def sparseMarkedSq (re : Seed p) (v : Sim p Z) : ℝ :=
  ∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
    if MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg) then ‖v (z, reg)‖^2 else 0

theorem sparseMarkedSq_eq (re : Seed p) (v : Sim p Z) :
    sparseMarkedSq re v = markedSq re (changeDB (X := Derive p) (Y := Pair p) (Z := Z) (asTable v)) := by
  unfold sparseMarkedSq markedSq
  apply Finset.sum_congr rfl; intro z _
  rw [← (QuantumSparseStorage.tableEquiv (X := Derive p) (Y := Pair p)).sum_comp
    (fun reg => if MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg) then ‖v (z, reg)‖^2 else 0)]
  apply Finset.sum_congr rfl; intro db _
  have hcomp : compress (changeDB (X := Derive p) (Y := Pair p) (Z := Z) (asTable v)) db z = asTable v (z, db) :=
    congrArg (fun s : Ket (Derive p) (Pair p) Z => s (z, db)) (Figure5MeasuredCompiler.change_twice_ket (asTable v))
  have hdec : QuantumSparseStorage.decode (QuantumSparseStorage.tableEquiv (X := Derive p) (Y := Pair p) db) = db :=
    QuantumSparseStorage.decode_encode db
  have hval : v (z, QuantumSparseStorage.tableEquiv (X := Derive p) (Y := Pair p) db) = asTable v (z, db) := rfl
  rw [hdec, hcomp, hval]

theorem mean_sparseMarkedSq (M : ℕ) (v : Sim p Z) (hsup : supported M v) :
    mean (flat (Seed p)) (fun re => sparseMarkedSq re v) ≤ (M : ℝ) * seedMass p * ‖v‖^2 := by
  unfold sparseMarkedSq
  simp_rw [mean, flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
    ← Finset.mul_sum]
  rw [Finset.sum_comm]
  have hswap : (∑ z : Z, ∑ re : Seed p, ∑ reg : Register (Derive p) (Pair p),
      if MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg) then ‖v (z, reg)‖^2 else 0) =
      ∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
        ((Finset.univ.filter fun re : Seed p =>
          MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg)).card : ℝ) * ‖v (z, reg)‖^2 := by
    apply Finset.sum_congr rfl; intro z _
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro reg _
    rw [← Finset.sum_filter, Finset.sum_const, nsmul_eq_mul]
  rw [hswap]
  have hcard (reg : Register (Derive p) (Pair p)) (hlen : reg.val.length ≤ M) :
      ((Finset.univ.filter fun re : Seed p =>
        MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg)).card : ℝ) ≤ (M : ℝ) := by
    let seeds : Finset (Seed p) := (reg.val.filterMap fun row => row.2.map Prod.fst).toFinset
    have hsub : (Finset.univ.filter fun re : Seed p =>
        MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg)) ⊆ seeds := by
      intro re hre
      obtain ⟨x, hx⟩ := (Finset.mem_filter.mp hre).2
      cases hdx : QuantumSparseStorage.decode reg x with
      | none => simp [hdx, inFiber] at hx
      | some y =>
        have hy : y ∈ seedBad p re x := by simpa [hdx, inFiber] using hx
        have hyeq : y.1 = re := (Finset.mem_filter.mp hy).2
        have hmem : (x, some y) ∈ reg.val := by
          have heq : encode (QuantumSparseStorage.decode reg) = reg :=
            QuantumSparseStorage.decode_injective (QuantumSparseStorage.decode_encode (QuantumSparseStorage.decode reg))
          rw [← heq]
          exact (QuantumSparseStorage.rows_mem (QuantumSparseStorage.decode reg) x (some y)).mpr
            ⟨by simp [hdx], hdx⟩
        exact List.mem_toFinset.mpr (List.mem_filterMap.mpr ⟨(x, some y), hmem, by simp [hyeq]⟩)
    have hle : seeds.card ≤ M := by
      calc seeds.card
          ≤ (reg.val.filterMap fun row => row.2.map Prod.fst).length := List.toFinset_card_le _
        _ ≤ reg.val.length := List.length_filterMap_le _ _
        _ ≤ M := hlen
    exact_mod_cast (Finset.card_le_card hsub).trans hle
  have hsum : (∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
      ((Finset.univ.filter fun re : Seed p =>
        MarkedDB.marked (seedBad p re) (QuantumSparseStorage.decode reg)).card : ℝ) * ‖v (z, reg)‖^2) ≤
      (M : ℝ) * ‖v‖^2 := by
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ),
      Fintype.sum_prod_type, Finset.mul_sum]
    apply Finset.sum_le_sum; intro z _
    rw [Finset.mul_sum]
    apply Finset.sum_le_sum; intro reg _
    by_cases hlen : reg.val.length ≤ M
    · exact mul_le_mul_of_nonneg_right (hcard reg hlen) (sq_nonneg _)
    · have hz : v (z, reg) = 0 := hsup z reg (Nat.lt_of_not_ge hlen)
      simp [hz]
  have hsp : (Fintype.card (Seed p) : ℝ)⁻¹ = seedMass p := by
    unfold seedMass
    rw [Figure5ExpansionAtom.byte_card p.seedSEBytes, Nat.cast_pow, Nat.cast_ofNat, one_div]
  rw [hsp]
  calc
    seedMass p * _ ≤ seedMass p * ((M : ℝ) * ‖v‖^2) :=
      mul_le_mul_of_nonneg_left hsum (by unfold seedMass; positivity)
    _ = (M : ℝ) * seedMass p * ‖v‖^2 := by ring

theorem sparseBranch_patch_sq (base : Ietf.Primitives) (T₁ T₂ : Table p) (re : Seed p)
    (hagree : ∀ s ≠ re, T₁ .enc s = T₂ .enc s)
    (u : Setup p) (ct : Cipher p) (v : Sim p Z) :
    (∑ o : Option (Derive p) × Field p,
      ‖sparseBranch (primitives p base T₁) u ct v o.1 o.2 -
       sparseBranch (primitives p base T₂) u ct v o.1 o.2‖^2) ≤
      12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2 := by
  let w : Ket (Derive p) (Pair p) Z := changeDB (X := Derive p) (Y := Pair p) (Z := Z) (asTable v)
  have hnorm : ‖w‖ = ‖v‖ := by
    dsimp [w]; rw [Sparse.compressed_norm, QuantumSparseStorage.sameNorm]
  have hterm (o : Option (Derive p) × Field p) :
      ‖sparseBranch (primitives p base T₁) u ct v o.1 o.2 -
       sparseBranch (primitives p base T₂) u ct v o.1 o.2‖ =
      ‖Measured.branch .sim (primitives p base T₁) (request u ct) w o.1 o.2 -
       Measured.branch .sim (primitives p base T₂) (request u ct) w o.1 o.2‖ := by
    rw [← QuantumSparseStorage.sameNorm]
    have hsub : asTable (sparseBranch (primitives p base T₁) u ct v o.1 o.2 -
        sparseBranch (primitives p base T₂) u ct v o.1 o.2) =
        asTable (sparseBranch (primitives p base T₁) u ct v o.1 o.2) -
        asTable (sparseBranch (primitives p base T₂) u ct v o.1 o.2) := rfl
    rw [hsub, sparseBranch_refines, sparseBranch_refines]
    change ‖changeDB (X := Derive p) (Y := Pair p) (Z := Z)
              (Measured.branch .sim (primitives p base T₁) (request u ct) w o.1 o.2) -
            changeDB (X := Derive p) (Y := Pair p) (Z := Z)
              (Measured.branch .sim (primitives p base T₂) (request u ct) w o.1 o.2)‖ = _
    rw [← Figure5MeasuredCompiler.change_sub_ket, Sparse.compressed_norm]
  simp_rw [hterm]
  rw [sparseMarkedSq_eq, ← hnorm]
  exact branch_patch_sq base T₁ T₂ re hagree (request u ct) w

private theorem onWork_norm (U : Unitary Z) (v : Sim p Z) : ‖onWork U v‖ = ‖v‖ := by
  rw [← QuantumSparseStorage.sameNorm, work_eq, compute_norm, QuantumSparseStorage.sameNorm]

private theorem onWork_sub (U : Unitary Z) (v w : Sim p Z) :
    onWork U (v - w) = onWork U v - onWork U w := by
  ext ⟨z, reg⟩
  change U ((WithLp.equiv 2 _).symm fun w' => v (w', reg) - w (w', reg)) z =
    U ((WithLp.equiv 2 _).symm fun w' => v (w', reg)) z -
    U ((WithLp.equiv 2 _).symm fun w' => w (w', reg)) z
  have hsub : ((WithLp.equiv 2 _).symm fun w' => v (w', reg) - w (w', reg)) =
      ((WithLp.equiv 2 _).symm fun w' => v (w', reg)) -
      ((WithLp.equiv 2 _).symm fun w' => w (w', reg)) := rfl
  rw [hsub, U.map_sub]; rfl

private theorem sparseRead_norm (P : Port (Derive p) (Pair p) Z) (v : Sim p Z) :
    ‖sparseRead P v‖ = ‖v‖ := by
  rw [← QuantumSparseStorage.sameNorm, sparseRead_refines]
  unfold Figure5MeasuredCompiler.compressedRead Figure5MeasuredCompiler.changeDB MeasNoRecord.applyPort
  rw [Sparse.compressed_norm, LinearIsometryEquiv.norm_map, Sparse.compressed_norm, QuantumSparseStorage.sameNorm]

private theorem sparseRead_sub {W : Type} [Fintype W] (P : Port (Derive p) (Pair p) W)
    (v w : SparseKet (Derive p) (Pair p) W) :
    sparseRead P (v - w) = sparseRead P v - sparseRead P w := by
  have heq : asTable (sparseRead P (v - w)) = asTable (sparseRead P v) - asTable (sparseRead P w) := by
    have hsub : asTable (v - w) = asTable v - asTable w := rfl
    rw [sparseRead_refines, sparseRead_refines, sparseRead_refines, hsub]
    unfold Figure5MeasuredCompiler.compressedRead MeasNoRecord.applyPort
    rw [Figure5MeasuredCompiler.change_sub_ket, map_sub, Figure5MeasuredCompiler.change_sub_ket]
  ext ⟨z, reg⟩
  have hreg : encode (QuantumSparseStorage.decode reg) = reg :=
    QuantumSparseStorage.decode_injective (QuantumSparseStorage.decode_encode _)
  have := congrArg (fun s : Ket (Derive p) (Pair p) W => s (z, QuantumSparseStorage.decode reg)) heq
  change sparseRead P (v - w) (z, encode (QuantumSparseStorage.decode reg)) =
    sparseRead P v (z, encode (QuantumSparseStorage.decode reg)) -
    sparseRead P w (z, encode (QuantumSparseStorage.decode reg)) at this
  rwa [hreg] at this

private theorem selectWork_total (L : Z → Z) (v : Sim p Z) :
    ∑ o : Z, ‖selectWork (fun z => L z = o) v‖^2 = ‖v‖^2 := by
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro ⟨z, reg⟩ _
  simp [selectWork, apply_ite]

private theorem selectWork_sub (pred : Z → Prop) (v w : Sim p Z) :
    selectWork pred (v - w) = selectWork pred v - selectWork pred w := by
  ext ⟨z, reg⟩; by_cases h : pred z <;> simp [selectWork, h]

private theorem sparseBranch_total (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (v : Sim p Z) :
    ∑ o : Option (Derive p) × Field p, ‖sparseBranch pr u ct v o.1 o.2‖^2 = ‖v‖^2 := by
  have hnorm (o : Option (Derive p) × Field p) :
      ‖sparseBranch pr u ct v o.1 o.2‖ =
      ‖Measured.branch .sim pr (request u ct) (changeDB (X := Derive p) (Y := Pair p) (Z := Z) (asTable v)) o.1 o.2‖ := by
    rw [← QuantumSparseStorage.sameNorm, sparseBranch_refines]
    exact Sparse.compressed_norm _
  simp_rw [hnorm]
  rw [Measured.branch_total, Sparse.compressed_norm, QuantumSparseStorage.sameNorm]

private theorem ready_sub (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (v w : Sim p Z) :
    ready pr u ct (v - w) = ready pr u ct v - ready pr u ct w := by
  ext ⟨⟨z, t, k⟩, reg⟩
  by_cases h : k = fallbackKey (request u ct) ∧ (lookupTarget pr u ct reg).1 = t <;>
    simp [ready, h]

private theorem sparseBranch_sub (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (v w : Sim p Z)
    (t : Option (Derive p)) (k : Field p) :
    sparseBranch pr u ct (v - w) t k = sparseBranch pr u ct v t k - sparseBranch pr u ct w t k := by
  ext ⟨z, reg⟩
  change sparseRead (Growth.simPort pr (fun _ => request u ct)) (ready pr u ct (v - w)) ((z, t, k), reg) =
    sparseRead (Growth.simPort pr (fun _ => request u ct)) (ready pr u ct v) ((z, t, k), reg) -
    sparseRead (Growth.simPort pr (fun _ => request u ct)) (ready pr u ct w) ((z, t, k), reg)
  rw [ready_sub, sparseRead_sub]; rfl

private theorem check_split_total (a : Z → Addr p) (k : Figure5QuantumMonitor.Secrets p) (v : Sim p Z) :
    ‖v - unmarked a k v‖^2 + ‖unmarked a k v‖^2 = ‖v‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ),
      PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ),
      PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ),
      ← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl; intro ⟨z, reg⟩ _
  by_cases h : Figure5QuantumMonitor.marksAddress (a z) k <;> simp [unmarked, selectWork, h]

/-- Unnormalized Lipschitz stability of `QuantumSparseStorage.run`. -/
theorem run_stable (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (pub : Field p)
    (k : Figure5QuantumMonitor.Secrets p) {b : Bool} (P : Program p Z b) (watch : Bool)
    (v w : Sim p Z) :
    |QuantumSparseStorage.run pr u ch pub k P watch v -
     QuantumSparseStorage.run pr u ch pub k P watch w| ≤ (‖v‖ + ‖w‖) * ‖v - w‖ := by
  induction P generalizing watch v w with
  | done => simp [QuantumSparseStorage.run_done]; positivity
  | gate U t ih =>
    simpa only [QuantumSparseStorage.run_gate, onWork_norm, ← onWork_sub] using ih watch (onWork U v) (onWork U w)
  | g1 Q t ih =>
    simpa only [QuantumSparseStorage.run_g1, onWork_norm, ← onWork_sub] using
      ih watch (onWork (fixedQuery Q u.g) v) (onWork (fixedQuery Q u.g) w)
  | g2 Q t ih =>
    cases watch with
    | false =>
      simpa only [QuantumSparseStorage.run_g2, Bool.false_eq_true, if_false, sparseRead_norm, ← sparseRead_sub] using
        ih false (sparseRead Q v) (sparseRead Q w)
    | true =>
      let a : Z → Addr p := fun z => .inr (.inl (Q.address z))
      let bv : Bool → Sim p Z := fun flag => if flag then v - unmarked a k v else sparseRead Q (unmarked a k v)
      let bw : Bool → Sim p Z := fun flag => if flag then w - unmarked a k w else sparseRead Q (unmarked a k w)
      let fv : Bool → ℝ := fun flag => if flag then ‖bv true‖^2 else QuantumSparseStorage.run pr u ch pub k t true (bv false)
      let fw : Bool → ℝ := fun flag => if flag then ‖bw true‖^2 else QuantumSparseStorage.run pr u ch pub k t true (bw false)
      have hsum_v : ∑ flag, fv flag = QuantumSparseStorage.run pr u ch pub k (.g2 Q t) true v := by
        simp [Fintype.sum_bool, fv, bv, QuantumSparseStorage.run_g2, check, a]
      have hsum_w : ∑ flag, fw flag = QuantumSparseStorage.run pr u ch pub k (.g2 Q t) true w := by
        simp [Fintype.sum_bool, fw, bw, QuantumSparseStorage.run_g2, check, a]
      rw [← hsum_v, ← hsum_w]
      apply QuantumDecapInstrument.Measured.transfer bv bw fv fw ‖v‖ ‖w‖ ‖v - w‖
        (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      · simp [Fintype.sum_bool, bv, sparseRead_norm, check_split_total]
      · simp [Fintype.sum_bool, bw, sparseRead_norm, check_split_total]
      · have hsub1 : bv true - bw true = (v - w) - unmarked a k (v - w) := by
          simp only [bv, bw, if_true, unmarked, selectWork_sub]; abel
        have hsub0 : bv false - bw false = sparseRead Q (unmarked a k (v - w)) := by
          simp only [bv, bw, Bool.false_eq_true, if_false, ← sparseRead_sub, unmarked, selectWork_sub]
        simp only [Fintype.sum_bool, hsub1, hsub0, sparseRead_norm, check_split_total, le_refl]
      · intro flag; cases flag with
        | false => exact ih true (bv false) (bw false)
        | true =>
          change |‖bv true‖^2 - ‖bw true‖^2| ≤ _
          rw [sq_sub_sq, abs_mul, abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
          exact mul_le_mul_of_nonneg_left (abs_norm_sub_norm_le ..) (by positivity)
  | finalHash Q t ih =>
    cases watch with
    | false =>
      simpa only [QuantumSparseStorage.run_f, Bool.false_eq_true, if_false, onWork_norm, ← onWork_sub] using
        ih false (onWork (fixedQuery Q u.f) v) (onWork (fixedQuery Q u.f) w)
    | true =>
      let a : Z → Addr p := fun z => .inr (.inr (Q.address z))
      let U := fixedQuery Q u.f
      let bv : Bool → Sim p Z := fun flag => if flag then v - unmarked a k v else onWork U (unmarked a k v)
      let bw : Bool → Sim p Z := fun flag => if flag then w - unmarked a k w else onWork U (unmarked a k w)
      let fv : Bool → ℝ := fun flag => if flag then ‖bv true‖^2 else QuantumSparseStorage.run pr u ch pub k t true (bv false)
      let fw : Bool → ℝ := fun flag => if flag then ‖bw true‖^2 else QuantumSparseStorage.run pr u ch pub k t true (bw false)
      have hsum_v : ∑ flag, fv flag = QuantumSparseStorage.run pr u ch pub k (.finalHash Q t) true v := by
        simp [Fintype.sum_bool, fv, bv, QuantumSparseStorage.run_f, check, a, U]
      have hsum_w : ∑ flag, fw flag = QuantumSparseStorage.run pr u ch pub k (.finalHash Q t) true w := by
        simp [Fintype.sum_bool, fw, bw, QuantumSparseStorage.run_f, check, a, U]
      rw [← hsum_v, ← hsum_w]
      apply QuantumDecapInstrument.Measured.transfer bv bw fv fw ‖v‖ ‖w‖ ‖v - w‖
        (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      · simp [Fintype.sum_bool, bv, onWork_norm, check_split_total]
      · simp [Fintype.sum_bool, bw, onWork_norm, check_split_total]
      · have hsub1 : bv true - bw true = (v - w) - unmarked a k (v - w) := by
          simp only [bv, bw, if_true, unmarked, selectWork_sub]; abel
        have hsub0 : bv false - bw false = onWork U (unmarked a k (v - w)) := by
          simp only [bv, bw, Bool.false_eq_true, if_false, ← onWork_sub, unmarked, selectWork_sub]
        simp only [Fintype.sum_bool, hsub1, hsub0, onWork_norm, check_split_total, le_refl]
      · intro flag; cases flag with
        | false => exact ih true (bv false) (bw false)
        | true =>
          change |‖bv true‖^2 - ‖bw true‖^2| ≤ _
          rw [sq_sub_sq, abs_mul, abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
          exact mul_le_mul_of_nonneg_left (abs_norm_sub_norm_le ..) (by positivity)
  | observe L t ih =>
    apply QuantumDecapInstrument.Measured.transfer
      (fun o => selectWork (fun z => L z = o) v)
      (fun o => selectWork (fun z => L z = o) w)
      _ _ ‖v‖ ‖w‖ ‖v - w‖ (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (selectWork_total L v) (selectWork_total L w)
      (by simp_rw [← selectWork_sub, selectWork_total]; exact le_rfl)
      (fun o => ih o watch _ _)
  | decap ct t ih =>
    simp only [QuantumSparseStorage.run_decap]
    split
    · exact ih none watch v w
    · apply QuantumDecapInstrument.Measured.transfer
        (fun o : Option (Derive p) × Field p => sparseBranch pr u ct v o.1 o.2)
        (fun o : Option (Derive p) × Field p => sparseBranch pr u ct w o.1 o.2)
        _ _ ‖v‖ ‖w‖ ‖v - w‖ (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
        (sparseBranch_total pr u ct v) (sparseBranch_total pr u ct w)
        (by simp_rw [← sparseBranch_sub, sparseBranch_total]; exact le_rfl)
        (fun o => ih (some o.2) watch _ _)
  | challenge t ih => exact ih ch pub true v w

private theorem port_patch_mean {Y : Type} (Q : Port (Seed p) Y Z) (f : Seed p → Y) (val : Y)
    (v : Sim p Z) :
    mean (flat (Seed p)) (fun s =>
      ‖onWork (fixedQuery Q (fun x => if x = s then val else f x)) v -
       onWork (fixedQuery Q f) v‖) ≤
    2 * Real.sqrt (seedMass p) * ‖v‖ := by
  have hpt (s : Seed p) :
      ‖onWork (fixedQuery Q (fun x => if x = s then val else f x)) v -
       onWork (fixedQuery Q f) v‖^2 ≤
      4 * ∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
        if Q.address z = s then ‖v (z, reg)‖^2 else 0 := by
    let U' := fixedQuery Q (fun x => if x = s then val else f x)
    let U := fixedQuery Q f
    let p_s := selectWork (fun z => Q.address z = s) v
    let p_ns := selectWork (fun z => Q.address z ≠ s) v
    have hv : v = p_s + p_ns := by
      ext ⟨z, reg⟩; by_cases h : Q.address z = s <;> simp [p_s, p_ns, selectWork, h]
    have hagree : onWork U' p_ns = onWork U p_ns := by
      ext ⟨z, reg⟩
      change U' ((WithLp.equiv 2 _).symm fun w => p_ns (w, reg)) z =
             U ((WithLp.equiv 2 _).symm fun w => p_ns (w, reg)) z
      by_cases hz : Q.address z = s
      · have ha' : Q.address ((Q.write (if Q.address z = s then val else f (Q.address z))).symm z) = s := by
          rw [show Q.address _ = Q.address z from by
            have := Q.fixed (if Q.address z = s then val else f (Q.address z))
              ((Q.write (if Q.address z = s then val else f (Q.address z))).symm z)
            simpa using this.symm, hz]
        have ha : Q.address ((Q.write (f (Q.address z))).symm z) = s := by
          rw [show Q.address _ = Q.address z from by
            have := Q.fixed (f (Q.address z)) ((Q.write (f (Q.address z))).symm z)
            simpa using this.symm, hz]
        simp [U', U, fixedQuery, p_ns, selectWork, ha', ha]
      · simp [U', U, fixedQuery, hz]
    have hdiff : onWork U' v - onWork U v = onWork U' p_s - onWork U p_s := by
      have h1 : onWork U' (p_s + p_ns) = onWork U' p_s + onWork U' p_ns := by
        have := onWork_sub U' (p_s + p_ns) p_ns
        simp only [add_sub_cancel_right] at this
        exact eq_add_of_sub_eq this.symm
      have h2 : onWork U (p_s + p_ns) = onWork U p_s + onWork U p_ns := by
        have := onWork_sub U (p_s + p_ns) p_ns
        simp only [add_sub_cancel_right] at this
        exact eq_add_of_sub_eq this.symm
      rw [hv, h1, h2, hagree]; abel
    have hle : ‖onWork U' v - onWork U v‖ ≤ 2 * ‖p_s‖ := by
      rw [hdiff]
      calc ‖onWork U' p_s - onWork U p_s‖
          ≤ ‖onWork U' p_s‖ + ‖onWork U p_s‖ := norm_sub_le _ _
        _ = 2 * ‖p_s‖ := by rw [onWork_norm, onWork_norm]; ring
    have hsq := pow_le_pow_left₀ (norm_nonneg _) hle 2
    rw [mul_pow] at hsq
    have hps : ‖p_s‖^2 = ∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
        if Q.address z = s then ‖v (z, reg)‖^2 else 0 := by
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ), Fintype.sum_prod_type]
      apply Finset.sum_congr rfl; intro z _
      apply Finset.sum_congr rfl; intro reg _
      by_cases hz : Q.address z = s <;> simp [p_s, selectWork, hz]
    rw [hps] at hsq
    linarith
  have hsq_mean :
      mean (flat (Seed p)) (fun s =>
        ‖onWork (fixedQuery Q (fun x => if x = s then val else f x)) v -
         onWork (fixedQuery Q f) v‖^2) ≤ 4 * seedMass p * ‖v‖^2 := by
    apply (mean_mono (flat (Seed p)) fun s _ => hpt s).trans
    rw [mean_scale]
    have havg : mean (flat (Seed p)) (fun s => ∑ z : Z, ∑ reg : Register (Derive p) (Pair p),
        if Q.address z = s then ‖v (z, reg)‖^2 else 0) = seedMass p * ‖v‖^2 := by
      unfold mean flat
      simp only [PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast, ← Finset.mul_sum]
      rw [Finset.sum_comm]
      have hinner (z : Z) :
          (∑ s : Seed p, ∑ reg : Register (Derive p) (Pair p),
            if Q.address z = s then ‖v (z, reg)‖^2 else 0) =
          ∑ reg : Register (Derive p) (Pair p), ‖v (z, reg)‖^2 := by
        rw [Finset.sum_comm]
        apply Finset.sum_congr rfl; intro reg _
        simp [Finset.sum_ite_eq]
      simp_rw [hinner]
      have hnorm_v : (∑ z : Z, ∑ reg : Register (Derive p) (Pair p), ‖v (z, reg)‖^2) = ‖v‖^2 := by
        rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × Register (Derive p) (Pair p) => ℂ), Fintype.sum_prod_type]
      rw [hnorm_v]
      have hsp : (Fintype.card (Seed p) : ℝ)⁻¹ = seedMass p := by
        unfold seedMass
        rw [Figure5ExpansionAtom.byte_card p.seedSEBytes, Nat.cast_pow, Nat.cast_ofNat, one_div]
      rw [hsp]
    rw [havg]; ring_nf; exact le_rfl
  have hcs := mean_sqrt (flat (Seed p)) (fun s =>
    ‖onWork (fixedQuery Q (fun x => if x = s then val else f x)) v - onWork (fixedQuery Q f) v‖^2)
    (fun _ => sq_nonneg _)
  simp_rw [Real.sqrt_sq (norm_nonneg _)] at hcs
  apply hcs.trans
  apply (Real.sqrt_le_sqrt hsq_mean).trans_eq
  rw [show 4 * seedMass p * ‖v‖^2 = (2 * Real.sqrt (seedMass p) * ‖v‖)^2 by
    rw [mul_pow, mul_pow, Real.sq_sqrt (by unfold seedMass; positivity)]; ring]
  exact Real.sqrt_sq (by positivity)

/-- Decoupling loss of removing the shared noise table `T` from the
challenger's `(rk, re)` across `qK` coherent `0x5F` queries, `qE` coherent
`0x96` queries, and `qD` classical decapsulations (with sparse capacity `M = q + qD`). -/
def decoupleLoss (p : Profile) (B : QROM.Budget) (qK qE : ℕ) : ℝ :=
  (4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (B.qD : ℝ) * Real.sqrt (((B.q + B.qD : ℕ) : ℝ) + 1)) *
    Real.sqrt (seedMass p)

theorem decoupleLoss_nonneg (p : Profile) (B : QROM.Budget) (qK qE : ℕ) :
    0 ≤ decoupleLoss p B qK qE := by
  unfold decoupleLoss; positivity

open private QuantumSparseStorage.support_mono QuantumSparseStorage.support_work
  QuantumSparseStorage.support_select from SecurityProofs.Quantum.SparseBudget

/-- Main inductive decoupling theorem on `QuantumSparseStorage.run`:
replacing `patchTable T rk re bk be` by `T` in `specializeProg G · P` and
in the simulator primitives `primitives p (family p base G) ·`, averaged
over uniform `(rk, re)`, costs at most
`(4*qK + 4*qE + 8*d₀*√(M+1)) * √(seedMass p) * ‖v‖²`. -/
theorem decouple_run (base : Ietf.Primitives) (G : Figure5FreshMatrixOracle.Table p)
    (T : Table p) (bk : Row p .key) (be : Row p .enc)
    (u : Setup p) (ch : Cipher p) (pub : Field p) (k : Figure5QuantumMonitor.Secrets p)
    {b : Bool} (P : ExtProgram p Z b) (watch : Bool) (v : Sim p Z)
    (M q₀ g₀ f₀ d₀ qK qE : ℕ)
    (hfit : extFits P g₀ f₀ d₀ qK qE)
    (hcap : q₀ + g₀ + d₀ ≤ M) (hsup : supported q₀ v) :
    let pr := fun T' => primitives p (family p base G) T'
    mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
      |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
          (specializeProg G (patchTable T rk re bk be) P) watch v -
       QuantumSparseStorage.run (pr T) u ch pub k
          (specializeProg G T P) watch v|) ≤
      ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
        Real.sqrt (seedMass p)) * ‖v‖^2 := by
  intro pr
  induction P generalizing watch v q₀ g₀ f₀ d₀ qK qE with
  | done E =>
    simp only [specializeProg, QuantumSparseStorage.run_done, sub_self, abs_zero, const_mean]
    positivity
  | gate U t ih =>
    simpa only [specializeProg, QuantumSparseStorage.run_gate, onWork_norm] using
      ih watch (onWork U v) q₀ g₀ f₀ d₀ qK qE hfit hcap (QuantumSparseStorage.support_work hsup U)
  | genMat Q t ih =>
    simpa only [specializeProg, QuantumSparseStorage.run_gate, onWork_norm] using
      ih watch (onWork (fixedQuery Q G) v) q₀ g₀ f₀ d₀ qK qE hfit hcap
        (QuantumSparseStorage.support_work hsup _)
  | g1 Q t ih =>
    simpa only [specializeProg, QuantumSparseStorage.run_g1, onWork_norm] using
      ih watch (onWork (fixedQuery Q u.g) v) q₀ (g₀ - 1) f₀ d₀ qK qE hfit.2 (by omega)
        (QuantumSparseStorage.support_work hsup _)
  | g2 Q t ih =>
    cases watch with
    | false =>
      simpa only [specializeProg, QuantumSparseStorage.run_g2, Bool.false_eq_true, if_false, sparseRead_norm] using
        ih false (sparseRead Q v) (q₀ + 1) (g₀ - 1) f₀ d₀ qK qE hfit.2 (by have := hfit.1; omega)
          (sparseRead_supported Q v q₀ hsup)
    | true =>
      let a : Z → Addr p := fun z => .inr (.inl (Q.address z))
      let rest := unmarked a k v
      have hrest_norm : ‖rest‖^2 ≤ ‖v‖^2 := by
        have := check_split_total a k v; linarith [sq_nonneg ‖v - rest‖]
      have hstep := ih true (sparseRead Q rest) (q₀ + 1) (g₀ - 1) f₀ d₀ qK qE hfit.2
        (by have := hfit.1; omega)
        (sparseRead_supported Q rest q₀ (QuantumSparseStorage.support_select hsup _))
      rw [sparseRead_norm] at hstep
      have hcancel (rk re : Seed p) :
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.g2 Q t)) true v -
          QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.g2 Q t)) true v =
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) t) true (sparseRead Q rest) -
          QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T t) true (sparseRead Q rest) := by
        simp [specializeProg, QuantumSparseStorage.run_g2, check, a, rest]
      simp_rw [hcancel]
      exact hstep.trans (mul_le_mul_of_nonneg_left hrest_norm (by positivity))
  | finalHash Q t ih =>
    cases watch with
    | false =>
      simpa only [specializeProg, QuantumSparseStorage.run_f, Bool.false_eq_true, if_false, onWork_norm] using
        ih false (onWork (fixedQuery Q u.f) v) q₀ g₀ (f₀ - 1) d₀ qK qE hfit.2 hcap
          (QuantumSparseStorage.support_work hsup _)
    | true =>
      let a : Z → Addr p := fun z => .inr (.inr (Q.address z))
      let rest := unmarked a k v
      have hrest_norm : ‖rest‖^2 ≤ ‖v‖^2 := by
        have := check_split_total a k v; linarith [sq_nonneg ‖v - rest‖]
      have hstep := ih true (onWork (fixedQuery Q u.f) rest) q₀ g₀ (f₀ - 1) d₀ qK qE hfit.2 hcap
        (QuantumSparseStorage.support_work (QuantumSparseStorage.support_select hsup _) _)
      rw [onWork_norm] at hstep
      have hcancel (rk re : Seed p) :
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.finalHash Q t)) true v -
          QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.finalHash Q t)) true v =
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) t) true (onWork (fixedQuery Q u.f) rest) -
          QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T t) true (onWork (fixedQuery Q u.f) rest) := by
        simp [specializeProg, QuantumSparseStorage.run_f, check, a, rest]
      simp_rw [hcancel]
      exact hstep.trans (mul_le_mul_of_nonneg_left hrest_norm (by positivity))
  | keyNoise Q t ih =>
    let U := fixedQuery Q (T .key)
    let U' := fun rk => fixedQuery Q (fun s => if s = rk then bk else T .key s)
    have htri (rk re : Seed p) :
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.keyNoise Q t)) watch v -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.keyNoise Q t)) watch v| ≤
        2 * ‖v‖ * ‖onWork (U' rk) v - onWork U v‖ +
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v) -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T t) watch (onWork U v)| := by
      simp only [specializeProg, QuantumSparseStorage.run_gate]
      have heq : (patchTable T rk re bk be) .key = fun s => if s = rk then bk else T .key s := rfl
      rw [heq]
      have h1 := run_stable (pr (patchTable T rk re bk be)) u ch pub k
        (specializeProg G (patchTable T rk re bk be) t) watch (onWork (U' rk) v) (onWork U v)
      rw [onWork_norm, onWork_norm] at h1
      have h2 := abs_sub_le
        (QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
          (specializeProg G (patchTable T rk re bk be) t) watch (onWork (U' rk) v))
        (QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
          (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v))
        (QuantumSparseStorage.run (pr T) u ch pub k (specializeProg G T t) watch (onWork U v))
      linarith
    have havg : mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.keyNoise Q t)) watch v -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.keyNoise Q t)) watch v|) ≤
        2 * ‖v‖ * mean (flat (Seed p)) (fun rk => ‖onWork (U' rk) v - onWork U v‖) +
        mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
          |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
              (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v) -
           QuantumSparseStorage.run (pr T) u ch pub k
              (specializeProg G T t) watch (onWork U v)|) := by
      apply (mean_mono (flat (Seed p)) fun rk _ => mean_mono (flat (Seed p)) fun re _ => htri rk re).trans
      simp_rw [mean_add, const_mean, mean_scale]
      exact le_rfl
    have hport := mul_le_mul_of_nonneg_left (port_patch_mean Q (T .key) bk v) (by positivity : (0 : ℝ) ≤ 2 * ‖v‖)
    have htail := ih watch (onWork U v) q₀ g₀ f₀ d₀ (qK - 1) qE hfit.2 hcap
      (QuantumSparseStorage.support_work hsup U)
    rw [onWork_norm] at htail
    have hqK : (qK : ℝ) = ((qK - 1 : ℕ) : ℝ) + 1 := by
      exact_mod_cast (Nat.sub_add_cancel (show 1 ≤ qK from hfit.1)).symm
    linarith [havg, hport, htail, show 2 * ‖v‖ * (2 * Real.sqrt (seedMass p) * ‖v‖) +
      ((4 * ((qK - 1 : ℕ) : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
        Real.sqrt (seedMass p)) * ‖v‖^2 =
      ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
        Real.sqrt (seedMass p)) * ‖v‖^2 by rw [hqK]; ring]
  | encNoise Q t ih =>
    let U := fixedQuery Q (T .enc)
    let U' := fun re => fixedQuery Q (fun s => if s = re then be else T .enc s)
    have htri (rk re : Seed p) :
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.encNoise Q t)) watch v -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.encNoise Q t)) watch v| ≤
        2 * ‖v‖ * ‖onWork (U' re) v - onWork U v‖ +
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v) -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T t) watch (onWork U v)| := by
      simp only [specializeProg, QuantumSparseStorage.run_gate]
      have heq : (patchTable T rk re bk be) .enc = fun s => if s = re then be else T .enc s := rfl
      rw [heq]
      have h1 := run_stable (pr (patchTable T rk re bk be)) u ch pub k
        (specializeProg G (patchTable T rk re bk be) t) watch (onWork (U' re) v) (onWork U v)
      rw [onWork_norm, onWork_norm] at h1
      have h2 := abs_sub_le
        (QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
          (specializeProg G (patchTable T rk re bk be) t) watch (onWork (U' re) v))
        (QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
          (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v))
        (QuantumSparseStorage.run (pr T) u ch pub k (specializeProg G T t) watch (onWork U v))
      linarith
    have havg : mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.encNoise Q t)) watch v -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.encNoise Q t)) watch v|) ≤
        2 * ‖v‖ * mean (flat (Seed p)) (fun re => ‖onWork (U' re) v - onWork U v‖) +
        mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
          |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
              (specializeProg G (patchTable T rk re bk be) t) watch (onWork U v) -
           QuantumSparseStorage.run (pr T) u ch pub k
              (specializeProg G T t) watch (onWork U v)|) := by
      apply (mean_mono (flat (Seed p)) fun rk _ => mean_mono (flat (Seed p)) fun re _ => htri rk re).trans
      simp_rw [mean_add, mean_scale, const_mean]
      exact le_rfl
    have hport := mul_le_mul_of_nonneg_left (port_patch_mean Q (T .enc) be v) (by positivity : (0 : ℝ) ≤ 2 * ‖v‖)
    have htail := ih watch (onWork U v) q₀ g₀ f₀ d₀ qK (qE - 1) hfit.2 hcap
      (QuantumSparseStorage.support_work hsup U)
    rw [onWork_norm] at htail
    have hqE : (qE : ℝ) = ((qE - 1 : ℕ) : ℝ) + 1 := by
      exact_mod_cast (Nat.sub_add_cancel (show 1 ≤ qE from hfit.1)).symm
    linarith [havg, hport, htail, show 2 * ‖v‖ * (2 * Real.sqrt (seedMass p) * ‖v‖) +
      ((4 * (qK : ℝ) + 4 * ((qE - 1 : ℕ) : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
        Real.sqrt (seedMass p)) * ‖v‖^2 =
      ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
        Real.sqrt (seedMass p)) * ‖v‖^2 by rw [hqE]; ring]
  | observe L t ih =>
    have hstep (rk re : Seed p) :
        |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (.observe L t)) watch v -
         QuantumSparseStorage.run (pr T) u ch pub k
            (specializeProg G T (.observe L t)) watch v| ≤
        ∑ o : Z,
          |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
              (specializeProg G (patchTable T rk re bk be) (t o)) watch (selectWork (fun z => L z = o) v) -
           QuantumSparseStorage.run (pr T) u ch pub k
              (specializeProg G T (t o)) watch (selectWork (fun z => L z = o) v)| :=
      QuantumDecapInstrument.Measured.diff_sum _ _
    apply (mean_mono _ fun rk _ => mean_mono _ fun re _ => hstep rk re).trans
    simp_rw [mean_sum]
    have hall := Finset.sum_le_sum (s := Finset.univ) fun o _ =>
      ih o watch (selectWork (fun z => L z = o) v) q₀ g₀ f₀ d₀ qK qE (hfit o) hcap
        (QuantumSparseStorage.support_select hsup _)
    exact hall.trans_eq (by rw [← Finset.mul_sum, selectWork_total])
  | decap ct t ih =>
    by_cases hskip : watch && decide (ch = ct)
    · have htail := ih none watch v q₀ g₀ f₀ (d₀ - 1) qK qE (hfit.2 none) (by omega) hsup
      have hmon : ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * ((d₀ - 1 : ℕ) : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
          Real.sqrt (seedMass p)) * ‖v‖^2 ≤
          ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
            Real.sqrt (seedMass p)) * ‖v‖^2 := by
        have hd : ((d₀ - 1 : ℕ) : ℝ) ≤ (d₀ : ℝ) := Nat.cast_le.mpr (Nat.sub_le d₀ 1)
        gcongr
      simpa only [specializeProg, QuantumSparseStorage.run_decap, hskip, if_true] using htail.trans hmon
    · let w₀ := fun o : Option (Derive p) × Field p => sparseBranch (pr T) u ct v o.1 o.2
      let w' := fun rk re (o : Option (Derive p) × Field p) =>
        sparseBranch (pr (patchTable T rk re bk be)) u ct v o.1 o.2
      have hdist_re (rk re : Seed p) :
          (∑ o : Option (Derive p) × Field p, ‖w' rk re o - w₀ o‖^2) ≤
            (Real.sqrt (12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2))^2 := by
        rw [Real.sq_sqrt (by unfold sparseMarkedSq seedMass; positivity)]
        exact sparseBranch_patch_sq (family p base G) (patchTable T rk re bk be) T re
          (fun s hs => patchTable_enc_ne T rk re bk be hs) u ct v
      have htri (rk re : Seed p) :
          |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
              (specializeProg G (patchTable T rk re bk be) (.decap ct t)) watch v -
           QuantumSparseStorage.run (pr T) u ch pub k
              (specializeProg G T (.decap ct t)) watch v| ≤
          2 * ‖v‖ * Real.sqrt (12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2) +
          ∑ o : Option (Derive p) × Field p,
            |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
                (specializeProg G (patchTable T rk re bk be) (t (some o.2))) watch (w₀ o) -
             QuantumSparseStorage.run (pr T) u ch pub k
                (specializeProg G T (t (some o.2))) watch (w₀ o)| := by
        simp only [specializeProg, QuantumSparseStorage.run_decap, hskip, Bool.false_eq_true, if_false]
        let a := fun o : Option (Derive p) × Field p =>
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (t (some o.2))) watch (w' rk re o)
        let b' := fun o : Option (Derive p) × Field p =>
          QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (t (some o.2))) watch (w₀ o)
        let c := fun o : Option (Derive p) × Field p =>
          QuantumSparseStorage.run (pr T) u ch pub k (specializeProg G T (t (some o.2))) watch (w₀ o)
        have h1 := QuantumDecapInstrument.Measured.transfer (w' rk re) w₀ a b' ‖v‖ ‖v‖
          (Real.sqrt (12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2))
          (norm_nonneg _) (norm_nonneg _) (Real.sqrt_nonneg _)
          (sparseBranch_total (pr (patchTable T rk re bk be)) u ct v)
          (sparseBranch_total (pr T) u ct v)
          (hdist_re rk re)
          (fun o => run_stable (pr (patchTable T rk re bk be)) u ch pub k
            (specializeProg G (patchTable T rk re bk be) (t (some o.2))) watch (w' rk re o) (w₀ o))
        have h2 := QuantumDecapInstrument.Measured.diff_sum b' c
        have h3 := abs_sub_le (∑ o, a o) (∑ o, b' o) (∑ o, c o)
        linarith
      have havg : mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
          |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
              (specializeProg G (patchTable T rk re bk be) (.decap ct t)) watch v -
           QuantumSparseStorage.run (pr T) u ch pub k
              (specializeProg G T (.decap ct t)) watch v|) ≤
          2 * ‖v‖ * mean (flat (Seed p)) (fun re =>
            Real.sqrt (12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2)) +
          ∑ o : Option (Derive p) × Field p,
            mean (flat (Seed p)) (fun rk => mean (flat (Seed p)) fun re =>
              |QuantumSparseStorage.run (pr (patchTable T rk re bk be)) u ch pub k
                  (specializeProg G (patchTable T rk re bk be) (t (some o.2))) watch (w₀ o) -
               QuantumSparseStorage.run (pr T) u ch pub k
                  (specializeProg G T (t (some o.2))) watch (w₀ o)|) := by
        apply (mean_mono _ fun rk _ => mean_mono _ fun re _ => htri rk re).trans
        simp_rw [mean_add, mean_scale, mean_sum, const_mean]
        exact le_rfl
      have hsq_bound : mean (flat (Seed p)) (fun re =>
          Real.sqrt (12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2)) ≤
          4 * Real.sqrt ((M : ℝ) + 1) * Real.sqrt (seedMass p) * ‖v‖ := by
        apply (mean_sqrt (flat (Seed p))
          (fun re => 12 * sparseMarkedSq re v + 16 * seedMass p * ‖v‖^2)
          (fun _ => by unfold sparseMarkedSq seedMass; positivity)).trans
        rw [mean_add, mean_scale, const_mean]
        have hm := mean_sparseMarkedSq M v (QuantumSparseStorage.support_mono hsup (by omega))
        have hle : 12 * mean (flat (Seed p)) (fun re => sparseMarkedSq re v) + 16 * seedMass p * ‖v‖^2 ≤
            (4 * Real.sqrt ((M : ℝ) + 1) * Real.sqrt (seedMass p) * ‖v‖)^2 := by
          rw [mul_pow, mul_pow, mul_pow, Real.sq_sqrt (by positivity),
            Real.sq_sqrt (by unfold seedMass; positivity)]
          have hnn : 0 ≤ seedMass p * ‖v‖^2 := by unfold seedMass; positivity
          nlinarith
        exact (Real.sqrt_le_sqrt hle).trans_eq (Real.sqrt_sq (by positivity))
      have htail := Finset.sum_le_sum (s := Finset.univ) fun o : Option (Derive p) × Field p => fun _ =>
        ih (some o.2) watch (w₀ o) (q₀ + 1) g₀ f₀ (d₀ - 1) qK qE (hfit.2 (some o.2))
          (by have := hfit.1; omega)
          (sparseBranch_supported (pr T) u ct v q₀ hsup o.1 o.2)
      rw [← Finset.mul_sum, sparseBranch_total] at htail
      have hd₀ : (d₀ : ℝ) = ((d₀ - 1 : ℕ) : ℝ) + 1 := by
        exact_mod_cast (Nat.sub_add_cancel (show 1 ≤ d₀ from hfit.1)).symm
      have h1 := mul_le_mul_of_nonneg_left hsq_bound (by positivity : (0 : ℝ) ≤ 2 * ‖v‖)
      linarith [havg, h1, htail, show 2 * ‖v‖ * (4 * Real.sqrt ((M : ℝ) + 1) * Real.sqrt (seedMass p) * ‖v‖) +
        ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * ((d₀ - 1 : ℕ) : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
          Real.sqrt (seedMass p)) * ‖v‖^2 =
        ((4 * (qK : ℝ) + 4 * (qE : ℝ) + 8 * (d₀ : ℝ) * Real.sqrt ((M : ℝ) + 1)) *
          Real.sqrt (seedMass p)) * ‖v‖^2 by rw [hd₀]; ring]
  | challenge t ih =>
    exact ih ch pub true v q₀ g₀ f₀ d₀ qK qE (hfit ch pub) hcap hsup

/-- Fresh-noise monitor tester (independent of the challenger's `(key, enc)`
noise rows!): for fixed `G`, it samples its own independent Table 3 noise
table `T ← tableLaw p` and fallback key `fb ← flat (Field p)`, then runs the
quantum monitor `Prefix.family (pr G T) (specialize G T A) fb`. -/
def freshQuantumTester (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (G : Figure5FreshMatrixOracle.Table p) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose := Figure5External.Shared.pick
  guess st ct :=
    (tableLaw p).bind fun T =>
      let pr := primitives p (family p base G) T
      (flat (Field p)).bind fun fb =>
        (tester (extend (Prefix.family pr (specialize G T A) fb))).guess st ct

/-- Fresh-noise true-branch hit probability with challenger noise law `μ`
(either Table 3 `signedLaw p` or exact rounded Gaussian `gaussian p`), while
the quantum tester's private noise table stays at exact Table 3 `tableLaw p`. -/
def freshHitProb (base : Ietf.Primitives) (A : ExtStrategy p Z) (μ : PMF ℤ) : ℝ :=
  mean (law p) fun G =>
    Hybrid.win (Figure5FreshPKE.indBranch p (family p base G) μ (freshQuantumTester base A G) true)

open private QuantumAdaptiveLoose.pair_mean from SecurityProofs.Quantum.AdaptiveLoosePKE
open private Figure5QuantumMonitorIND.win_bit Figure5QuantumMonitorIND.commute
  Figure5QuantumMonitorIND.mean_upper Figure5QuantumMonitorIND.win_bind
  from SecurityProofs.Quantum.Figure5.QuantumMonitorIND

/-- For any fixed `pk` and ciphertext `c` independent of the hidden message
`m`, averaging `freshQuantumTester`'s hit bit over `m ← flat (Field p)` is at
most `blindLoss p (B.q + B.qF)`. Used for both the dummy branch and the ideal
LWE branch of Theorem 3 (`8 + 8`). -/
theorem freshQuantumTester_blind (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (G : Figure5FreshMatrixOracle.Table p) (B : QROM.Budget) (qK qE : ℕ)
    (cap : boundedExtStrategy A B qK qE) (pk : Pub p) (c : Body p) :
    Hybrid.win ((flat (Field p)).bind fun m =>
      (freshQuantumTester base A G).guess (pk, m) c) ≤ blindLoss p (B.q + B.qF) := by
  simp only [freshQuantumTester, QuantumAdaptiveLoose.tester, Figure5QuantumMonitorIND.tester,
    privateCoins, Figure5QuantumMonitorIND.win_bind, Figure5QuantumCPA.mean_bind,
    Figure5QuantumCPA.mean_pure, Figure5QuantumMonitorIND.win_bit]
  rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (tableLaw p)]
  apply Figure5QuantumMonitorIND.mean_upper; intro T
  rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (flat (Field p))]
  apply Figure5QuantumMonitorIND.mean_upper; intro fb
  rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (Figure5QuantumCPA.preDraw p)]
  apply Figure5QuantumMonitorIND.mean_upper; rintro ⟨s, g⟩
  rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (Figure5QuantumCPA.postDraw p)]
  apply Figure5QuantumMonitorIND.mean_upper; rintro ⟨h, z, f⟩
  let fam := extend (Prefix.family (primitives p (family p base G) T) (specialize G T A) fb)
  let u := fam pk c s g h z f
  have hfit : QuantumAdaptiveLoose.fits u.tree (B.q + B.qF) :=
    Prefix.family_cap (primitives p (family p base G) T) (specialize G T A) B
      (specialize_bounded G T A B qK qE cap) fb pk c s g h z f
  have hb := QuantumAdaptiveLoose.blind u.tree (B.q + B.qF) hfit u.input
  rw [u.unit, one_pow, mul_one] at hb
  exact (QuantumAdaptiveLoose.pair_mean (fun t => hit u.tree t u.input)).le.trans hb

private theorem start_norm (ψ : State Z) : ‖start (p := p) ψ‖ = ‖ψ‖ := by
  rw [← QuantumSparseStorage.sameNorm, start_eq, Sparse.compressed_norm, uniform_norm]

private theorem mean_indBranch_true_eq (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (G : Figure5FreshMatrixOracle.Table p) :
    Hybrid.win (Figure5FreshPKE.indBranch p (family p base G) (AdaptiveNoise.signedLaw p)
      (freshQuantumTester base A G) true) =
    mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
      mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
        mean (tableLaw p) fun T =>
          mean (flat (Ietf.Bytes 16)) fun z =>
            mean (flat (Field p)) fun m =>
              mean (flat (Field p)) fun fb =>
                mean (Figure5QuantumCPA.preDraw p) fun sg =>
                  mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                    mean (flat (Field p)) fun k =>
                      let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                        (AdaptiveNoise.readSlots p .key bk)).1
                      let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                        (AdaptiveNoise.readSlots p .enc be)
                      let pr := primitives p (family p base G) T
                      let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                      hit task.tree (m, k) task.input := by
  unfold Figure5FreshPKE.indBranch Figure5FreshPKE.keygen Figure5FreshPKE.encrypt
    freshQuantumTester Figure5External.Shared.pick NoiseFull.blockLaw
  rw [← AdaptiveNoise.ideal_buffer_law p .key, ← AdaptiveNoise.ideal_buffer_law p .enc]
  simp only [QuantumAdaptiveLoose.tester, Figure5QuantumMonitorIND.tester,
    privateCoins, if_true, PMF.bind_map, PMF.bind_bind, Function.comp_def,
    Figure5QuantumMonitorIND.win_bind, Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure,
    Figure5QuantumMonitorIND.win_bit, QuantumAdaptiveLoose.observe, QuantumAdaptiveLoose.extend]
  -- Move `bk` and `be` outermost, then `T`, `z`, `m`, `fb`, `sg`, `hzf`, `k`.
  rw [Figure5QuantumMonitorIND.commute (flat (Ietf.Bytes 16))]
  apply congrArg (mean _); funext bk
  -- Inside `bk`: `z → m → be → T → fb → sg → hzf → k`
  have swap_z (z : Ietf.Bytes 16) :
      mean (flat (Field p)) (fun m =>
        mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
          mean (tableLaw p) fun T =>
            mean (flat (Field p)) fun fb =>
              mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                  mean (flat (Field p)) fun k =>
                    let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                      (AdaptiveNoise.readSlots p .key bk)).1
                    let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                      (AdaptiveNoise.readSlots p .enc be)
                    let pr := primitives p (family p base G) T
                    let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                    hit task.tree (m, k) task.input) =
      mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) (fun be =>
        mean (tableLaw p) fun T =>
          mean (flat (Field p)) fun m =>
            mean (flat (Field p)) fun fb =>
              mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                  mean (flat (Field p)) fun k =>
                    let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                      (AdaptiveNoise.readSlots p .key bk)).1
                    let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                      (AdaptiveNoise.readSlots p .enc be)
                    let pr := primitives p (family p base G) T
                    let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                    hit task.tree (m, k) task.input) := by
    rw [Figure5QuantumMonitorIND.commute (flat (Field p))]
    apply congrArg (mean _); funext be
    exact Figure5QuantumMonitorIND.commute (flat (Field p)) (tableLaw p) _
  simp_rw [swap_z]
  rw [Figure5QuantumMonitorIND.commute (flat (Ietf.Bytes 16))]
  apply congrArg (mean _); funext be
  exact Figure5QuantumMonitorIND.commute (flat (Ietf.Bytes 16)) (tableLaw p) _

/-- Decouple the shared Table 3 noise table `T` from the challenger's
`(rk, re)` in `sharedHitProb`: replaces shared-table `sharedHitProb base A`
by fresh-table `freshHitProb base A (signedLaw p)` up to `decoupleLoss p B qK qE`. -/
theorem sharedHitProb_le_fresh (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (B : QROM.Budget) (qK qE : ℕ) (cap : boundedExtStrategy A B qK qE) :
    sharedHitProb base A ≤
      freshHitProb base A (AdaptiveNoise.signedLaw p) + decoupleLoss p B qK qE := by
  unfold sharedHitProb freshHitProb
  have hG (G : Figure5FreshMatrixOracle.Table p) :
      (mean (tableLaw p) fun T =>
        let pr := primitives p (family p base G) T
        mean (flat (Field p)) fun fb =>
          Hybrid.win (seededBranch pr (seededKeys p pr)
            (tester (extend (Prefix.family pr (specialize G T A) fb))) true)) ≤
      Hybrid.win (Figure5FreshPKE.indBranch p (family p base G) (AdaptiveNoise.signedLaw p)
        (freshQuantumTester base A G) true) + decoupleLoss p B qK qE := by
    -- Expand `seededBranch` and `seededKeys` into explicit uniform averages over `rk, z, m, re, fb, sg, hzf, k`
    let F_shared (T : Table p) (rk re : Seed p) (bk : Row p .key) (be : Row p .enc) : ℝ :=
      mean (flat (Ietf.Bytes 16)) fun z =>
        mean (flat (Field p)) fun m =>
          mean (flat (Field p)) fun fb =>
            mean (Figure5QuantumCPA.preDraw p) fun sg =>
              mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                mean (flat (Field p)) fun k =>
                  let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                    (AdaptiveNoise.readSlots p .key bk)).1
                  let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                    (AdaptiveNoise.readSlots p .enc be)
                  let pr := primitives p (family p base G) T
                  let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                  hit task.tree (m, k) task.input
    have hkey (T : Table p) (z : Ietf.Bytes 16) (rk : Seed p) :
        (Algebraic.pkeKeygen (AlgebraicIetf.ops p (primitives p (family p base G) T))
          ((AlgebraicIetf.ops p (primitives p (family p base G) T)).matrixSeed z) rk).1 =
        (Figure5CoeffPKE.keyAt p (family p base G) z
          (AdaptiveNoise.readSlots p .key (T .key rk))).1 :=
      congrArg Prod.fst (Figure5CoeffPKE.key_raw p (family p base G) T rk z)
    have henc (T : Table p) (pk : Pub p) (m : Field p) (re : Seed p) :
        (pke p (primitives p (family p base G) T)).encrypt pk m re =
        Figure5CoeffPKE.encAt p (family p base G) pk m (AdaptiveNoise.readSlots p .enc (T .enc re)) :=
      Figure5CoeffPKE.enc_raw p (family p base G) T pk m re
    have hrewrite :
        (mean (tableLaw p) fun T =>
          let pr := primitives p (family p base G) T
          mean (flat (Field p)) fun fb =>
            Hybrid.win (seededBranch pr (seededKeys p pr)
              (tester (extend (Prefix.family pr (specialize G T A) fb))) true)) =
        mean (flat (Seed p)) fun rk =>
          mean (flat (Seed p)) fun re =>
            mean (tableLaw p) fun T => F_shared T rk re (T .key rk) (T .enc re) := by
      have hT (T : Table p) :
          (mean (flat (Field p)) fun fb =>
            Hybrid.win (seededBranch (primitives p (family p base G) T)
              (seededKeys p (primitives p (family p base G) T))
              (tester (extend (Prefix.family (primitives p (family p base G) T) (specialize G T A) fb))) true)) =
          mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re => F_shared T rk re (T .key rk) (T .enc re) := by
        letI : Fintype (AlgebraicIetf.domains p).MasterSeed := inferInstanceAs (Fintype (Ietf.Bytes 16))
        simp only [QuantumAdaptiveLoose.tester]
        simp_rw [Figure5QuantumMonitorIND.true_branch]
        simp only [joint, challenge, seededKeys, privateCoins,
          PMF.map, PMF.bind_map, PMF.bind_bind, PMF.pure_bind, Function.comp_def,
          Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure,
          Figure5QuantumMonitorIND.atChallenge, QuantumAdaptiveLoose.observe,
          QuantumAdaptiveLoose.extend, hkey, henc]
        rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (flat (Seed p))]
        apply congrArg (mean _); funext rk
        rw [Figure5QuantumMonitorIND.commute (flat (Field p))]
        have hstep (z : Ietf.Bytes 16) :
            mean (flat (Field p)) (fun fb => mean (flat (Field p)) fun m =>
              mean (flat (Seed p)) fun re =>
                mean (Figure5QuantumCPA.preDraw p) fun sg =>
                  mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                    mean (flat (Field p)) fun k =>
                      let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                        (AdaptiveNoise.readSlots p .key (T .key rk))).1
                      let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                        (AdaptiveNoise.readSlots p .enc (T .enc re))
                      let pr := primitives p (family p base G) T
                      let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                      hit task.tree (m, k) task.input) =
            mean (flat (Seed p)) (fun re => mean (flat (Field p)) fun m =>
              mean (flat (Field p)) fun fb =>
                mean (Figure5QuantumCPA.preDraw p) fun sg =>
                  mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                    mean (flat (Field p)) fun k =>
                      let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                        (AdaptiveNoise.readSlots p .key (T .key rk))).1
                      let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                        (AdaptiveNoise.readSlots p .enc (T .enc re))
                      let pr := primitives p (family p base G) T
                      let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                      hit task.tree (m, k) task.input) := by
          rw [Figure5QuantumMonitorIND.commute (flat (Field p)) (flat (Field p))]
          have hinner (m : Field p) :=
            Figure5QuantumMonitorIND.commute (flat (Field p)) (flat (Seed p))
              (fun fb re => mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf =>
                  mean (flat (Field p)) fun k =>
                    let pk := (Figure5CoeffPKE.keyAt p (family p base G) z
                      (AdaptiveNoise.readSlots p .key (T .key rk))).1
                    let c := Figure5CoeffPKE.encAt p (family p base G) pk m
                      (AdaptiveNoise.readSlots p .enc (T .enc re))
                    let pr := primitives p (family p base G) T
                    let task := Prefix.family pr (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2
                    hit task.tree (m, k) task.input)
          simp_rw [hinner]
          exact Figure5QuantumMonitorIND.commute (flat (Field p)) (flat (Seed p)) _
        let ν : PMF (Ietf.Bytes 16) := flat _
        let pk (z : Ietf.Bytes 16) : Pub p :=
          (Algebraic.pkeKeygen (AlgebraicIetf.ops p (primitives p (family p base G) T))
            ((AlgebraicIetf.ops p (primitives p (family p base G) T)).matrixSeed z) rk).1
        let test (y : Pub p) : ℝ := mean (flat (Field p)) fun fb => mean (flat (Field p)) fun m =>
          mean (flat (Seed p)) fun re => mean (Figure5QuantumCPA.preDraw p) fun sg =>
            mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
              let c := Figure5CoeffPKE.encAt p (family p base G) y m
                (AdaptiveNoise.readSlots p .enc (T .enc re))
              let task := Prefix.family (primitives p (family p base G) T)
                (specialize G T A) fb y c sg.1 sg.2 hzf.2.1 hzf.2.2
              hit task.tree (m, k) task.input
        change mean (ν.bind (PMF.pure ∘ pk)) test = _
        have hmean : mean (ν.bind (PMF.pure ∘ pk)) test = mean ν (fun z => test (pk z)) :=
          (Figure5QuantumCPA.mean_bind ν (PMF.pure ∘ pk) test).trans
            (congrArg (mean ν) (funext fun z => Figure5QuantumCPA.mean_pure (pk z) test))
        refine hmean.trans ?_
        have point (z : Ietf.Bytes 16) : test (pk z) =
            mean (flat (Seed p)) (fun re => mean (flat (Field p)) fun m =>
              mean (flat (Field p)) fun fb => mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
                  let y := (Figure5CoeffPKE.keyAt p (family p base G) z
                    (AdaptiveNoise.readSlots p .key (T .key rk))).1
                  let c := Figure5CoeffPKE.encAt p (family p base G) y m
                    (AdaptiveNoise.readSlots p .enc (T .enc re))
                  let task := Prefix.family (primitives p (family p base G) T)
                    (specialize G T A) fb y c sg.1 sg.2 hzf.2.1 hzf.2.2
                  hit task.tree (m, k) task.input) :=
          (congrArg test (hkey T z rk)).trans (hstep z)
        exact (congrArg (mean ν) (funext point)).trans
          (Figure5QuantumMonitorIND.commute ν (flat (Seed p)) _)
      simp_rw [hT]
      rw [Figure5QuantumMonitorIND.commute (tableLaw p) (flat (Seed p))]
      apply congrArg (mean _); funext rk
      exact Figure5QuantumMonitorIND.commute (tableLaw p) (flat (Seed p)) _
    rw [hrewrite, mean_indBranch_true_eq base A G]
    simp_rw [tableLaw_resample_pair p]
    have hswap_all :
        (mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re =>
          mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
            mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
              mean (tableLaw p) fun T => F_shared (patchTable T rk re bk be) rk re bk be) =
        mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
          mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
            mean (tableLaw p) fun T =>
              mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re =>
                F_shared (patchTable T rk re bk be) rk re bk be := by
      have h1 (rk : Seed p) :
          (mean (flat (Seed p)) fun re =>
            mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
              mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
                mean (tableLaw p) fun T => F_shared (patchTable T rk re bk be) rk re bk be) =
          mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
            mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
              mean (tableLaw p) fun T =>
                mean (flat (Seed p)) fun re => F_shared (patchTable T rk re bk be) rk re bk be := by
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]
        apply congrArg (mean _); funext bk
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]
        apply congrArg (mean _); funext be
        exact Figure5QuantumMonitorIND.commute (flat (Seed p)) (tableLaw p) _
      simp_rw [h1]
      rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]
      apply congrArg (mean _); funext bk
      rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]
      apply congrArg (mean _); funext be
      exact Figure5QuantumMonitorIND.commute (flat (Seed p)) (tableLaw p) _
    rw [hswap_all]
    -- Now apply pointwise difference bound inside `bk, be, T`!
    have hdiff_outer :
        |((mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
            mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
              mean (tableLaw p) fun T =>
                mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re =>
                  F_shared (patchTable T rk re bk be) rk re bk be) -
          (mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .key))) fun bk =>
            mean (SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n .enc))) fun be =>
              mean (tableLaw p) fun T => F_shared T (Vector.replicate p.seedSEBytes 0) (Vector.replicate p.seedSEBytes 0) bk be))| ≤
        decoupleLoss p B qK qE := by
      apply avg_gap; intro bk
      apply avg_gap; intro be
      apply avg_gap; intro T
      -- Pull `mean rk (mean re ...)` inside `F_shared` (`z, m, fb, sg, hzf, k`)!
      have hconst : F_shared T (Vector.replicate p.seedSEBytes 0) (Vector.replicate p.seedSEBytes 0) bk be =
          mean (flat (Seed p)) fun _ => mean (flat (Seed p)) fun _ =>
            F_shared T (Vector.replicate p.seedSEBytes 0) (Vector.replicate p.seedSEBytes 0) bk be := by
        simp [const_mean]
      -- Commute `rk, re` inside `z, m, fb, sg, hzf, k`
      rw [hconst]
      unfold F_shared
      -- Wait: pull `mean_abs_diff` outside `(z, m, fb, sg, hzf, k)` first by commuting `(rk, re)` inside!
      have hpull (f : Seed p → Seed p → Ietf.Bytes 16 → Field p → Field p →
          (Salt p × G₁ p) → (G₂ p × Field p × F p) → Field p → ℝ) :
          (mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re =>
            mean (flat (Ietf.Bytes 16)) fun z => mean (flat (Field p)) fun m =>
              mean (flat (Field p)) fun fb => mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
                  f rk re z m fb sg hzf k) =
          mean (flat (Ietf.Bytes 16)) fun z => mean (flat (Field p)) fun m =>
            mean (flat (Field p)) fun fb => mean (Figure5QuantumCPA.preDraw p) fun sg =>
              mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
                mean (flat (Seed p)) fun rk => mean (flat (Seed p)) fun re =>
                  f rk re z m fb sg hzf k := by
        have h1 (rk : Seed p) :
            (mean (flat (Seed p)) fun re =>
              mean (flat (Ietf.Bytes 16)) fun z => mean (flat (Field p)) fun m =>
                mean (flat (Field p)) fun fb => mean (Figure5QuantumCPA.preDraw p) fun sg =>
                  mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
                    f rk re z m fb sg hzf k) =
            mean (flat (Ietf.Bytes 16)) fun z => mean (flat (Field p)) fun m =>
              mean (flat (Field p)) fun fb => mean (Figure5QuantumCPA.preDraw p) fun sg =>
                mean (Figure5QuantumCPA.postDraw p) fun hzf => mean (flat (Field p)) fun k =>
                  mean (flat (Seed p)) fun re => f rk re z m fb sg hzf k := by
          rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext z
          rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext m
          rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext fb
          rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext sg
          rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext hzf
          exact Figure5QuantumMonitorIND.commute (flat (Seed p)) (flat (Field p)) _
        simp_rw [h1]
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext z
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext m
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext fb
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext sg
        rw [Figure5QuantumMonitorIND.commute (flat (Seed p))]; apply congrArg (mean _); funext hzf
        exact Figure5QuantumMonitorIND.commute (flat (Seed p)) (flat (Field p)) _
      rw [hpull, hpull]
      apply avg_gap; intro z
      apply avg_gap; intro m
      apply avg_gap; intro fb
      apply avg_gap; intro sg
      apply avg_gap; intro hzf
      apply avg_gap; intro k
      let pk := (Figure5CoeffPKE.keyAt p (family p base G) z (AdaptiveNoise.readSlots p .key bk)).1
      let c := Figure5CoeffPKE.encAt p (family p base G) pk m (AdaptiveNoise.readSlots p .enc be)
      let u := cleanSetup pk fb sg.2 hzf.2.2
      apply (QuantumPuncture.mean_abs_diff _ _ _).trans
      have hinner (rk : Seed p) := QuantumPuncture.mean_abs_diff (flat (Seed p))
        (fun re => hit (Prefix.family (primitives p (family p base G) (patchTable T rk re bk be))
          (specialize G (patchTable T rk re bk be) A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).tree (m, k)
          (Prefix.family (primitives p (family p base G) (patchTable T rk re bk be))
          (specialize G (patchTable T rk re bk be) A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).input)
        (fun _ => hit (Prefix.family (primitives p (family p base G) T)
          (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).tree (m, k)
          (Prefix.family (primitives p (family p base G) T)
          (specialize G T A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).input)
      apply (mean_mono (flat (Seed p)) fun rk _ => hinner rk).trans
      have href (T' : Table p) :
          hit (Prefix.family (primitives p (family p base G) T') (specialize G T' A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).tree (m, k)
            (Prefix.family (primitives p (family p base G) T') (specialize G T' A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2).input =
          QuantumSparseStorage.run (primitives p (family p base G) T') u (c, sg.1) hzf.2.1 (m, k)
            (specializeProg G T' (A.play pk)) false (start (A.initial pk)) :=
        (QuantumSparseStorage.observer_refines (primitives p (family p base G) T')
          (specialize G T' A) fb pk c sg.1 sg.2 hzf.2.1 hzf.2.2 (m, k)).symm
      simp_rw [href]
      have hdec := decouple_run base G T bk be u (c, sg.1) hzf.2.1 (m, k) (A.play pk) false
        (start (A.initial pk)) (B.q + B.qD) 0 B.q B.qF B.qD qK qE (cap pk) (by omega)
        (start_supported (A.initial pk))
      rw [start_norm, A.unit pk, one_pow, mul_one] at hdec
      exact hdec
    linarith [(abs_le.mp hdiff_outer).2]
  have hall := mean_mono (law p) fun G _ => hG G
  rw [mean_add, const_mean] at hall
  exact hall

end
end Frodo.Security.Figure5QuantumSingleUser
