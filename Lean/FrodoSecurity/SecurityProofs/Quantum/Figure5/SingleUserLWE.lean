import SecurityProofs.Quantum.Figure5.SingleUserDecouple
import SecurityProofs.Classical.Figure5.ChallengeRenyi
import SecurityProofs.Classical.Figure5.OnePadded

/-! End-to-end single-user (`u = 1, c = 1`) quantum Figure 5 IND-CCA reduction
to two uniform-secret exact rounded-Gaussian decision-LWE experiments across
all twelve FrodoKEM profiles (both ideal SHAKE and ideal AES matrix generators).

Closes all four single-user gaps between Theorem 2 and Theorem 3/4:
1. Coherent quantum adversary access to `Gen` (unbounded), `0x5F` (`qK`), and
   `0x96` (`qE`) alongside `G₁`, `G₂`, `F`, and adaptive classical decapsulations;
2. Decoupling the shared raw-byte noise-expansion table `T` from `(rk, re)`;
3. Quantum Rényi divergence switch from Table 3 `signedLaw p` to exact rounded
   Gaussian `Ψ_{αq}` on strictly `s = 32n + 64` challenger coordinates;
4. Replacing ideal SHAKE / ideal AES `Gen` with uniform `A` (`1 / acceptance p`)
   and composing directly with Theorem 3 (`8 + 8` via `Theorem3Direct.event_gap`)
   and Theorem 4 (`normal_to_uniform`, `+ 16 / 2^t`). -/
namespace Frodo.Security.Figure5QuantumSingleUser
open Frodo Ietf Algebraic Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose Figure5MixtureSecurity
open Figure5Expansion hiding Table
open SHAKEMatrix QuantumAdaptiveLoose
open Figure5FreshGenSource (law family)
open Figure5FreshMatrixOracle (Table auxiliaryLaw withOracle)
open Figure5FreshMatrix (residueLaw retainSeed atSeed)
open Figure5FreshGenIND (seeds)
open Figure5GatedGenCCA (acceptance acceptance_pos)
open Figure5IdealGenUniformSecret (ringLaw selector normal_to_uniform)
open Figure5GaussianDivergence (ceiling)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
set_option maxRecDepth 7000

open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5FreshMatrix.matrix_retain from SecurityProofs.Figure5.FreshMatrixUniform
open private Figure5FreshMatrixOracle.withOracle_game from SecurityProofs.Figure5.FreshMatrixOracle
open private PKE.sample_cols PKE.sample_rows PKE.blinded_guess from SecurityProofs.PKE.Theorem3

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

/-- Quantum Rényi divergence switch on the decoupled monitor hit probability:
switches strictly the `32n + 64` challenger noise draws (`1` key row + `1`
encryption row) from Table 3 `signedLaw p` to exact rounded Gaussian
`NoiseOWGaussian.law (NoiseOWGaussian.scale p)`, keeping the quantum tester's
private table at exact finite Table 3 `tableLaw p`. -/
theorem freshHitProb_renyi (base : Ietf.Primitives) (A : ExtStrategy p Z) :
    freshHitProb base A (AdaptiveNoise.signedLaw p) ≤
      Figure5CoeffRecovery.transfer p 1 1
        (freshHitProb base A (NoiseOWGaussian.law (NoiseOWGaussian.scale p))) := by
  let kernel (x : SampleBudget.KeySlot p.n → ℤ) (y : SampleBudget.EncSlot p.n → ℤ) : PMF Bool :=
    (law p).bind fun G =>
      (PMF.uniformOfFintype (Bytes 16)).bind fun z =>
        let pk := (Figure5CoeffPKE.keyAt p (family p base G) z x).1
        ((freshQuantumTester base A G).choose pk).bind fun t =>
          let c := Figure5CoeffPKE.encAt p (family p base G) pk t.2.1 y
          (freshQuantumTester base A G).guess t.2.2 c
  have hlaw (μ : PMF ℤ) :
      freshHitProb base A μ =
        (((NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .key).bind fun x =>
          (NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .enc).bind fun y => kernel x y) true).toReal := by
    unfold freshHitProb Hybrid.win
    rw [← Figure5QuantumCPA.atom_bind]
    apply congrArg (fun D : PMF Bool => (D true).toReal)
    unfold Figure5FreshPKE.indBranch Figure5FreshPKE.keygen Figure5FreshPKE.encrypt kernel
    simp only [if_true, PMF.bind_bind, PMF.bind_map, Function.comp_def]
    let K := NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .key
    let E := NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .enc
    let ZZ := PMF.uniformOfFintype (Bytes 16)
    have hinner (G : Table p) :
        (ZZ.bind fun z => K.bind fun x =>
          ((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
            E.bind fun y => (freshQuantumTester base A G).guess t.2.2
              (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y)) =
        K.bind fun x => E.bind fun y => ZZ.bind fun z =>
          ((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
            (freshQuantumTester base A G).guess t.2.2
              (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y) := by
      rw [PMF.bind_comm ZZ K]
      apply congrArg K.bind; funext x
      have hmid (z : Bytes 16) :
          (((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
            E.bind fun y => (freshQuantumTester base A G).guess t.2.2
              (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y)) =
          E.bind fun y =>
            ((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
              (freshQuantumTester base A G).guess t.2.2
                (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y) :=
        PMF.bind_comm ((freshQuantumTester base A G).choose _) E _
      simp_rw [hmid]
      exact PMF.bind_comm ZZ E _
    have hstep :
        ((law p).bind fun G => ZZ.bind fun z => K.bind fun x =>
          ((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
            E.bind fun y => (freshQuantumTester base A G).guess t.2.2
              (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y)) =
        (law p).bind fun G => K.bind fun x => E.bind fun y => ZZ.bind fun z =>
          ((freshQuantumTester base A G).choose (Figure5CoeffPKE.keyAt p (family p base G) z x).1).bind fun t =>
            (freshQuantumTester base A G).guess t.2.2
              (Figure5CoeffPKE.encAt p (family p base G) (Figure5CoeffPKE.keyAt p (family p base G) z x).1 t.2.1 y) :=
      congrArg (law p).bind (funext hinner)
    rw [hstep, PMF.bind_comm (law p) K]
    apply congrArg K.bind; funext x
    exact PMF.bind_comm (law p) E _
  rw [hlaw (AdaptiveNoise.signedLaw p), hlaw (NoiseOWGaussian.law (NoiseOWGaussian.scale p))]
  exact Figure5ChallengeRenyi.block_bind_renyi p kernel true

/-- Gate an ordinary two-stage PKE adversary by a matrix admission coin `gate`,
outputting `false` (probability `0`) on rejected matrices. This allows applying
`Theorem3Direct.event_gap` directly to the single true-branch event with
coefficients `8` and `8` (instead of `16` and `16`) and without multiplying
`blindLoss` by `1 / acceptance p`. -/
def zeroGated {d n : ℕ} {M St : Type} (gate : Mat d n n → PMF Bool)
    (dummy : M) (A : PKE.Adversary d n M St) :
    PKE.Adversary d n M (Option St) where
  choose a B := (gate a).bind fun pass =>
    if pass then (A.choose a B).map fun t => (t.1, t.2.1, some t.2.2)
    else PMF.pure (dummy, dummy, none)
  guess st c := match st with
    | some s => A.guess s c
    | none => PMF.pure false

private theorem zeroGated_guess_true {d n : ℕ} {M St : Type}
    (gate : Mat d n n → PMF Bool) (dummy : M) (A : PKE.Adversary d n M St)
    (enc : M → Mat d 8 8) (X : PKE.Design d n) (rs : Fin 8 → PKE.Row d n) :
    Theorem3Direct.guess (zeroGated gate dummy A) enc true X rs =
      (gate X.1).bind fun pass =>
        if pass then Theorem3Direct.guess A enc true X rs else PMF.pure false := by
  unfold Theorem3Direct.guess zeroGated
  simp only [PMF.bind_bind]
  apply congrArg (gate X.1).bind; funext pass
  cases pass <;> simp [PMF.bind_map, Function.comp_def]

/-- Single-branch matrix-conditioned PKE game (fixed `b = true`). -/
private def matrixTrue {d n : ℕ} {M St : Type} (χ : PMF (Residue d))
    (A : PKE.Adversary d n M St) (enc : M → Mat d 8 8) (a : Mat d n n) : PMF Bool :=
  (Hybrid.inds 8 fun _ => PKE.lweCol χ a).bind fun cs =>
    (Hybrid.inds 8 fun _ => PKE.lweRow χ (a, cs)).bind fun rs =>
      Theorem3Direct.guess A enc true (a, cs) rs

private theorem indBranch_eq_seeded_matrixTrue (base : Ietf.Primitives) (G : Table p)
    (μ : PMF ℤ) (A : Figure5FreshPKE.Tester p (Pub p × Field p)) :
    Figure5FreshPKE.indBranch p (family p base G) μ A true =
      (seeds p base).bind fun s =>
        matrixTrue (residueLaw p.d μ) (atSeed p A (SeededEncryption.bytesEquiv 16 s))
          (AlgebraicIetf.ops p base).encode (G s) := by
  letI : CommRing (Residue p.d) := Fin.instCommRing (2 ^ p.d)
  let χ := residueLaw p.d μ
  let op := AlgebraicIetf.ops p (family p base G)
  have hgen (s : SHAKEMatrix.Seed) : op.gen (SeededEncryption.bytesEquiv 16 s) = G s :=
    Figure5FreshGenSource.gen_eq p base G s
  have hms (z : Bytes 16) : op.matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z :=
    Figure5FreshGenSource.matrixSeed_eq p base G z
  have henc (m : Field p) : op.encode m = (AlgebraicIetf.ops p base).encode m :=
    Figure5FreshGenSource.encode_eq p base G m
  unfold Figure5FreshPKE.indBranch Figure5FreshPKE.keygen Figure5FreshPKE.encrypt
    seeds Figure5FreshMatrix.publicSeeds matrixTrue Theorem3Direct.guess atSeed
  simp only [if_true, PMF.bind_map, PMF.bind_bind, Function.comp_def,
    PKE.sample_cols, ← Figure5FreshMatrix.key_coins, PKE.sample_rows, ← Figure5FreshMatrix.enc_coins]
  let ν : PMF (Bytes 16) := PMF.uniformOfFintype _
  let g : Bytes 16 → Bytes 16 := (AlgebraicIetf.ops p base).matrixSeed
  change ν.bind _ = (ν.map g).bind _
  refine Eq.trans ?_ (PMF.bind_map ν g _).symm
  apply congrArg ν.bind; funext z
  have h2 : (SeededEncryption.bytesEquiv 16) ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)) =
      (AlgebraicIetf.ops p base).matrixSeed z := Equiv.apply_symm_apply _ _
  have h1 : op.gen ((AlgebraicIetf.ops p base).matrixSeed z) =
      G ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)) :=
    (congrArg op.gen h2.symm).trans
      (hgen ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)))
  apply congrArg (NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .key).bind; funext x
  rw [PMF.bind_comm (NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .enc)]
  have hpk :
      (Figure5CoeffPKE.keyAt p (family p base G) z x).1 =
      ⟨(SeededEncryption.bytesEquiv 16) ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)),
       PKE.columns fun j => PKE.colFrom
         (G ((SeededEncryption.bytesEquiv 16).symm ((AlgebraicIetf.ops p base).matrixSeed z)))
         ((Figure5FreshMatrix.colCoins p.n (fun i => (x i : Residue p.d))) j).1
         ((Figure5FreshMatrix.colCoins p.n (fun i => (x i : Residue p.d))) j).2⟩ := by
    rw [h2, ← h1]
    unfold Figure5CoeffPKE.keyAt
    change (⟨op.matrixSeed z, _⟩ : Pub p) = _
    rw [hms z]
    rfl
  rw [hpk]
  apply congrArg (A.choose _).bind; funext t
  apply congrArg (NoiseFull.blockLaw (AdaptiveNoise.slots p.n) μ .enc).bind; funext y
  congr 1
  unfold Figure5CoeffPKE.encAt
  change (⟨_, _⟩ : Body p) = _
  simp only [h2, ← henc]
  let a := G ((SeededEncryption.bytesEquiv 16).symm (g z))
  let finishBody (A₀ : Mat p.d p.n p.n) : Body p :=
    PKE.body
      (fun i => PKE.rowFrom
        (A₀, fun j => PKE.colFrom a
          ((Figure5FreshMatrix.colCoins p.n (fun s => (x s : Residue p.d))) j).1
          ((Figure5FreshMatrix.colCoins p.n (fun s => (x s : Residue p.d))) j).2)
        ((Figure5FreshMatrix.rowCoins p.n (fun s => (y s : Residue p.d))) i).1
        ((Figure5FreshMatrix.rowCoins p.n (fun s => (y s : Residue p.d))) i).2.1
        ((Figure5FreshMatrix.rowCoins p.n (fun s => (y s : Residue p.d))) i).2.2)
      (op.encode t.2.1)
  change finishBody (op.gen (g z)) = finishBody a
  exact congrArg finishBody h1

/-- Ordinary PKE participant for the decoupled quantum monitor tester. -/
def quantumParticipant (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (s : SHAKEMatrix.Seed) (G : Table p) : PKE.Adversary p.d p.n (Field p) (Pub p × Field p) :=
  atSeed p (freshQuantumTester base A G) (SeededEncryption.bytesEquiv 16 s)

/-- Standard uniform-matrix PKE adversary corresponding to `freshQuantumTester`:
exact for SHAKE, `zeroGated` by `Figure5AESGatedIND.admission` for AES. -/
def quantumOrdinary (base : Ietf.Primitives) (A : ExtStrategy p Z) :
    Σ st : Type, PKE.Adversary p.d p.n (Field p) st :=
  let D := seeds p base
  let C := quantumParticipant base A
  if h : p.generator = .aes then
    ⟨_, zeroGated (Figure5AESGatedIND.admission p h) (Vector.replicate p.secBytes 0)
      (retainSeed (auxiliaryLaw p D (Figure5FreshAESOracle.tableLaw p)) (withOracle p C))⟩
  else
    ⟨_, retainSeed (Figure5FreshMatrixOracle.auxiliary p D) (withOracle p C)⟩

def quantumEvent (base : Ietf.Primitives) (A : ExtStrategy p Z) :=
  Theorem3Direct.guess (quantumOrdinary base A).2 (AlgebraicIetf.ops p base).encode true

/-- Uniform-secret exact rounded-Gaussian decision-LWE bound for the single-user
quantum FrodoKEM adversary (8 column tests + 8 row tests + `16 / 2^t` pivot
loss, scaled by `1 / acceptance p ≤ 1 + 2^{-92}`). -/
def quantumUniformLwe (base : Ietf.Primitives) (A : ExtStrategy p Z) (t : ℕ) : ℝ :=
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let χ := residueLaw p.d Q
  let ψ := ringLaw p χ
  let F := quantumEvent base A
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  (8 * LWEBridge.uniformSecretAdv ψ (selector p t) C +
   8 * LWEBridge.uniformSecretAdv ψ (selector p t) R + 16 / (2 : ℝ)^t) / acceptance p

theorem quantumUniformLwe_nonneg (base : Ietf.Primitives) (A : ExtStrategy p Z) (t : ℕ) :
    0 ≤ quantumUniformLwe base A t := by
  unfold quantumUniformLwe LWEBridge.uniformSecretAdv
  exact div_nonneg (by positivity) (acceptance_pos p).le

private theorem matrixTrue_retain {M St : Type} (χ : PMF (Residue p.d))
    (D : PMF (SHAKEMatrix.Seed × Table p))
    (C : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n M St)
    (enc : M → Mat p.d 8 8) (a : Mat p.d p.n p.n) :
    matrixTrue χ (retainSeed D (withOracle p C)) enc a =
      D.bind fun z => matrixTrue χ (C z.1 (Function.update z.2 z.1 a)) enc a := by
  unfold matrixTrue Theorem3Direct.guess retainSeed withOracle
  simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
  rw [PMF.bind_comm D]
  apply congrArg (Hybrid.inds 8 fun _ => PKE.lweCol χ a).bind; funext cs
  rw [PMF.bind_comm D]

private theorem ideal_programmed_le (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (B : QROM.Budget) (qK qE : ℕ) (cap : boundedExtStrategy A B qK qE)
    (D : PMF (SHAKEMatrix.Seed × Table p)) (X : PKE.Design p.d p.n) :
    Hybrid.win ((Hybrid.inds 8 fun _ => PKE.flatRow p.d p.n X).bind
      (Theorem3Direct.guess (retainSeed D (withOracle p (quantumParticipant base A)))
        (AlgebraicIetf.ops p base).encode true X)) ≤ blindLoss p (B.q + B.qF) := by
  let P_adv := retainSeed D (withOracle p (quantumParticipant base A))
  have hblind :
      (Hybrid.inds 8 fun _ => PKE.flatRow p.d p.n X).bind
        (Theorem3Direct.guess P_adv (AlgebraicIetf.ops p base).encode true X) =
      (P_adv.choose X.1 (PKE.columns X.2)).bind fun t =>
        (Hybrid.inds 8 fun _ => PKE.flatRow p.d p.n X).bind fun rs =>
          P_adv.guess t.2.2 ⟨fun i => (rs i).1, fun i => (rs i).2⟩ := by
    unfold Theorem3Direct.guess
    rw [PMF.bind_comm]
    exact congrArg (P_adv.choose X.1 (PKE.columns X.2)).bind
      (funext fun t => PKE.blinded_guess X (P_adv.guess t.2.2) _)
  rw [hblind]
  unfold P_adv retainSeed withOracle quantumParticipant atSeed freshQuantumTester
    Figure5External.Shared.pick
  simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
  rw [Hybrid.win, Figure5QuantumCPA.atom_bind]
  apply (mean_mono D fun z _ => ?_).trans_eq (const_mean ..)
  rw [PMF.bind_comm (flat (Field p))]
  rw [Figure5QuantumCPA.atom_bind]
  apply (mean_mono _ fun rs _ => ?_).trans_eq (const_mean ..)
  exact freshQuantumTester_blind base A (Function.update z.2 z.1 X.1) B qK qE cap
    ⟨SeededEncryption.bytesEquiv 16 z.1, PKE.columns X.2⟩ ⟨fun i => (rs i).1, fun i => (rs i).2⟩

private theorem win_bind_le {X : Type} (μ : PMF X) (f : X → PMF Bool) (c : ℝ) (hc : 0 ≤ c)
    (h : ∀ x, Hybrid.win (f x) ≤ c) : Hybrid.win (μ.bind f) ≤ c := by
  have h1 : ((μ.bind f) true).toReal ≤ c := by
    rw [← ENNReal.le_ofReal_iff_toReal_le ((μ.bind f).apply_ne_top true) hc, PMF.bind_apply]
    calc
      _ ≤ ∑' x, μ x * ENNReal.ofReal c := ENNReal.tsum_le_tsum fun x =>
        mul_le_mul_left' ((ENNReal.le_ofReal_iff_toReal_le ((f x).apply_ne_top true) hc).mpr (h x)) _
      _ = _ := by rw [ENNReal.tsum_mul_right, μ.tsum_coe, one_mul]
  exact h1

private theorem zeroGated_real_win {d n : ℕ} {M St : Type}
    (ν : PMF (Mat d n n)) (gate : Mat d n n → PMF Bool) (ρ : ℝ≥0∞)
    (hdens : ∀ a, (PKE.drawA d n a) * (gate a true) = ρ * ν a)
    (χ : PMF (Residue d)) (dummy : M) (A : PKE.Adversary d n M St) (enc : M → Mat d 8 8) :
    Hybrid.win (Theorem3Direct.real χ (Theorem3Direct.guess (zeroGated gate dummy A) enc true)) =
      ρ.toReal * Hybrid.win (ν.bind fun a => matrixTrue χ A enc a) := by
  have heq :
      Theorem3Direct.real χ (Theorem3Direct.guess (zeroGated gate dummy A) enc true) =
      (PKE.drawA d n).bind fun a => (gate a).bind fun pass =>
        if pass then matrixTrue χ A enc a else PMF.pure false := by
    unfold Theorem3Direct.real Hybrid.game Theorem3Direct.columnsTest matrixTrue
    apply congrArg (PKE.drawA d n).bind; funext a
    have hpull1 (cs : PKE.Cols d n) :
        ((Hybrid.inds 8 fun _ => PKE.lweRow χ (a, cs)).bind
          (Theorem3Direct.guess (zeroGated gate dummy A) enc true (a, cs))) =
        (gate a).bind fun pass =>
          if pass then (Hybrid.inds 8 fun _ => PKE.lweRow χ (a, cs)).bind
            (Theorem3Direct.guess A enc true (a, cs))
          else PMF.pure false := by
      have hstep : Theorem3Direct.guess (zeroGated gate dummy A) enc true (a, cs) =
          fun rs => (gate a).bind fun pass =>
            if pass then Theorem3Direct.guess A enc true (a, cs) rs else PMF.pure false :=
        funext fun rs => zeroGated_guess_true gate dummy A enc (a, cs) rs
      rw [hstep, PMF.bind_comm]
      apply congrArg (gate a).bind; funext pass
      cases pass <;> simp
    simp_rw [hpull1]
    rw [PMF.bind_comm]
    apply congrArg (gate a).bind; funext pass
    cases pass <;> simp
  rw [heq]
  unfold Hybrid.win
  rw [PMF.bind_apply, PMF.bind_apply]
  have hterm (a : Mat d n n) :
      PKE.drawA d n a * ((gate a).bind (fun pass => if pass then matrixTrue χ A enc a else PMF.pure false)) true =
      ρ * (ν a * matrixTrue χ A enc a true) := by
    rw [PMF.bind_apply, tsum_fintype, Fintype.sum_bool]
    simp only [Bool.false_eq_true, if_false, if_true, PMF.pure_apply, reduceCtorEq, mul_zero, add_zero]
    rw [← mul_assoc, hdens a, mul_assoc]
  simp_rw [hterm, ENNReal.tsum_mul_left, ENNReal.toReal_mul]

private theorem zeroGated_ideal_win {d n : ℕ} {M St : Type}
    (ν : PMF (Mat d n n)) (gate : Mat d n n → PMF Bool) (ρ : ℝ≥0∞)
    (hdens : ∀ a, (PKE.drawA d n a) * (gate a true) = ρ * ν a)
    (dummy : M) (A : PKE.Adversary d n M St) (enc : M → Mat d 8 8) (β : ℝ) (hβ : 0 ≤ β)
    (hblind : ∀ X : PKE.Design d n,
      Hybrid.win ((Hybrid.inds 8 fun _ => PKE.flatRow d n X).bind
        (Theorem3Direct.guess A enc true X)) ≤ β) :
    Hybrid.win (Theorem3Direct.ideal (Theorem3Direct.guess (zeroGated gate dummy A) enc true)) ≤
      ρ.toReal * β := by
  have heq :
      Theorem3Direct.ideal (Theorem3Direct.guess (zeroGated gate dummy A) enc true) =
      (PKE.drawA d n).bind fun a => (gate a).bind fun pass =>
        if pass then
          (Hybrid.inds 8 fun _ => PKE.flatCol d n a).bind fun cs =>
            (Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
              (Theorem3Direct.guess A enc true (a, cs))
        else PMF.pure false := by
    unfold Theorem3Direct.ideal Hybrid.game PKE.drawDesign
    simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
    apply congrArg (PKE.drawA d n).bind; funext a
    have hpull1 (cs : PKE.Cols d n) :
        ((Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
          (Theorem3Direct.guess (zeroGated gate dummy A) enc true (a, cs))) =
        (gate a).bind fun pass =>
          if pass then (Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
            (Theorem3Direct.guess A enc true (a, cs))
          else PMF.pure false := by
      have hstep : Theorem3Direct.guess (zeroGated gate dummy A) enc true (a, cs) =
          fun rs => (gate a).bind fun pass =>
            if pass then Theorem3Direct.guess A enc true (a, cs) rs else PMF.pure false :=
        funext fun rs => zeroGated_guess_true gate dummy A enc (a, cs) rs
      rw [hstep, PMF.bind_comm]
      apply congrArg (gate a).bind; funext pass
      cases pass <;> simp
    have hstep2 :
        ((Hybrid.inds 8 fun _ => PKE.flatCol d n a).bind fun cs =>
          (Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
            (Theorem3Direct.guess (zeroGated gate dummy A) enc true (a, cs))) =
        (Hybrid.inds 8 fun _ => PKE.flatCol d n a).bind fun cs =>
          (gate a).bind fun pass =>
            if pass then (Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
              (Theorem3Direct.guess A enc true (a, cs))
            else PMF.pure false :=
      congrArg (Hybrid.inds 8 fun _ => PKE.flatCol d n a).bind (funext hpull1)
    rw [hstep2, PMF.bind_comm]
    apply congrArg (gate a).bind; funext pass
    cases pass <;> simp
  rw [heq]
  let inner (a : Mat d n n) : PMF Bool :=
    (Hybrid.inds 8 fun _ => PKE.flatCol d n a).bind fun cs =>
      (Hybrid.inds 8 fun _ => PKE.flatRow d n (a, cs)).bind
        (Theorem3Direct.guess A enc true (a, cs))
  have hinner_le (a : Mat d n n) : Hybrid.win (inner a) ≤ β :=
    win_bind_le _ _ β hβ (fun cs => hblind (a, cs))
  have hwin :
      Hybrid.win ((PKE.drawA d n).bind fun a => (gate a).bind fun pass =>
        if pass then inner a else PMF.pure false) =
      ρ.toReal * Hybrid.win (ν.bind inner) := by
    unfold Hybrid.win
    rw [PMF.bind_apply, PMF.bind_apply]
    have hterm (a : Mat d n n) :
        PKE.drawA d n a * ((gate a).bind (fun pass => if pass then inner a else PMF.pure false)) true =
        ρ * (ν a * inner a true) := by
      rw [PMF.bind_apply, tsum_fintype, Fintype.sum_bool]
      simp only [Bool.false_eq_true, if_false, if_true, PMF.pure_apply, reduceCtorEq, mul_zero, add_zero]
      rw [← mul_assoc, hdens a, mul_assoc]
    simp_rw [hterm, ENNReal.tsum_mul_left, ENNReal.toReal_mul]
  rw [hwin]
  exact mul_le_mul_of_nonneg_left (win_bind_le ν inner β hβ hinner_le) ENNReal.toReal_nonneg

private theorem aes_gate_density (p : Profile) (h : p.generator = .aes)
    (a : Mat p.d p.n p.n) :
    PKE.drawA p.d p.n a * Figure5AESGatedIND.admission p h a true =
      Figure5AESCondition.rhoE p * Figure5AESCondition.rowLaw p (fun _ => 0) a := by
  have hgate := Figure5AESGateSampler.eq_gate p h (fun _ => 0) a
  have hdens := Figure5AESCondition.density_ennreal p h (fun _ => 0) a
  change PKE.drawA p.d p.n a * Figure5AESGateSampler.pass p a true = _
  rw [hgate]
  unfold Figure5GateLaw.gate
  simp only [PMF.bernoulliENNReal_apply, if_true]
  by_cases ha : PKE.drawA p.d p.n a = 0
  · have hnu : Figure5AESCondition.rowLaw p (fun _ => 0) a = 0 := by
      rw [ha] at hdens
      have h0 : Figure5AESCondition.rhoE p * Figure5AESCondition.rowLaw p (fun _ => 0) a = 0 :=
        le_antisymm (hdens.trans (by simp)) zero_le'
      rcases mul_eq_zero.mp h0 with hr | hn
      · exfalso
        have hpos : 0 < (Figure5AESCondition.rhoE p).toReal := by
          rw [Figure5AESCondition.rhoE_toReal]; exact Figure5AESCondition.rho_pos p
        rw [hr, ENNReal.toReal_zero] at hpos; exact lt_irrefl _ hpos
      · exact hn
    simp [ha, hnu]
  · have htop : PKE.drawA p.d p.n a ≠ ⊤ := PMF.apply_ne_top _ _
    exact ENNReal.mul_div_cancel ha htop

/-- Bound the exact rounded-Gaussian fresh hit probability directly by
Theorem 3 (`8` column + `8` row) + Theorem 4 (`+ 16 / 2^t`) + `blindLoss`
across all twelve profiles (ideal SHAKE and ideal AES). -/
theorem freshHitProb_to_uniform_lwe (base : Ietf.Primitives) (A : ExtStrategy p Z)
    (B : QROM.Budget) (qK qE t : ℕ) (cap : boundedExtStrategy A B qK qE) :
    freshHitProb base A (NoiseOWGaussian.law (NoiseOWGaussian.scale p)) ≤
      quantumUniformLwe base A t + blindLoss p (B.q + B.qF) := by
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let χ := residueLaw p.d Q
  let enc := (AlgebraicIetf.ops p base).encode
  let D := seeds p base
  let C := quantumParticipant base A
  have hhit_eq :
      freshHitProb base A Q =
        Hybrid.win ((law p).bind fun G => D.bind fun s => matrixTrue χ (C s G) enc (G s)) := by
    unfold freshHitProb Hybrid.win
    rw [← Figure5QuantumCPA.atom_bind]
    apply congrArg (fun M : PMF Bool => (M true).toReal)
    apply congrArg (law p).bind; funext G
    exact indBranch_eq_seeded_matrixTrue base G Q (freshQuantumTester base A G)
  rw [hhit_eq, PMF.bind_comm (law p) D]
  have hblind_nn : 0 ≤ blindLoss p (B.q + B.qF) := by unfold blindLoss; positivity
  cases h : p.generator with
  | shake =>
    have ha : p.generator ≠ .aes := by rw [h]; decide
    have htab : law p = flat (Table p) := by simp [law, h]
    let π := Figure5FreshMatrixOracle.auxiliary p D
    let U := retainSeed π (withOracle p C)
    have hord : quantumOrdinary base A = ⟨_, U⟩ := dif_neg ha
    have hreal :
        (D.bind fun s => (law p).bind fun G => matrixTrue χ (C s G) enc (G s)) =
        Theorem3Direct.real χ (Theorem3Direct.guess U enc true) := by
      rw [htab]
      have h1 (s : SHAKEMatrix.Seed) :
          ((flat (Table p)).bind fun G => matrixTrue χ (C s G) enc (G s)) =
          (PKE.drawA p.d p.n).bind fun a =>
            (flat (Table p)).bind fun G => matrixTrue χ (C s (Function.update G s a)) enc a := by
        simpa [PKE.drawA] using! Figure5FreshMatrixOracle.program s (fun G a => matrixTrue χ (C s G) enc a)
      simp_rw [h1]
      rw [PMF.bind_comm D (PKE.drawA p.d p.n)]
      unfold Theorem3Direct.real Hybrid.game Theorem3Direct.columnsTest
      apply congrArg (PKE.drawA p.d p.n).bind; funext a
      have hret := matrixTrue_retain χ π C enc a
      change _ = matrixTrue χ U enc a
      rw [hret]
      unfold π Figure5FreshMatrixOracle.auxiliary Figure5FreshMatrixOracle.auxiliaryLaw
      simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
    rw [hreal]
    have hgap := (abs_le.mp (Theorem3Direct.event_gap χ (Theorem3Direct.guess U enc true))).2
    have hideal : Hybrid.win (Theorem3Direct.ideal (Theorem3Direct.guess U enc true)) ≤
        blindLoss p (B.q + B.qF) :=
      win_bind_le (PKE.drawDesign p.d p.n) _ (blindLoss p (B.q + B.qF)) hblind_nn
        (fun X => ideal_programmed_le base A B qK qE cap π X)
    have ht4 := normal_to_uniform p t χ
      (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true))
      (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))
    unfold quantumUniformLwe quantumEvent
    rw [hord, Figure5GatedGenCCA.acceptance, if_neg ha, div_one]
    dsimp only at ht4 ⊢
    change Hybrid.win (Theorem3Direct.real χ (Theorem3Direct.guess U enc true)) ≤
      (8 * LWEBridge.uniformSecretAdv (ringLaw p χ) (selector p t)
        (LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true))) +
       8 * LWEBridge.uniformSecretAdv (ringLaw p χ) (selector p t)
        (LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) +
       16 / (2 : ℝ)^t) + blindLoss p (B.q + B.qF)
    rw [div_eq_mul_inv] at ht4 ⊢
    linarith
  | aes =>
    have htab : law p = Figure5FreshAESOracle.tableLaw p := by simp [law, h]
    let π := auxiliaryLaw p D (Figure5FreshAESOracle.tableLaw p)
    let P_adv := retainSeed π (withOracle p C)
    let U := zeroGated (Figure5AESGatedIND.admission p h) (Vector.replicate p.secBytes 0) P_adv
    have hord : quantumOrdinary base A = ⟨_, U⟩ := dif_pos h
    let ν := Figure5AESCondition.rowLaw p (fun _ => 0)
    have hres :
        (D.bind fun s => (law p).bind fun G => matrixTrue χ (C s G) enc (G s)) =
        ν.bind fun a => matrixTrue χ P_adv enc a := by
      rw [htab]
      have h1 (s : SHAKEMatrix.Seed) :
          ((Figure5FreshAESOracle.tableLaw p).bind fun G => matrixTrue χ (C s G) enc (G s)) =
          ν.bind fun a => (Figure5FreshAESOracle.tableLaw p).bind fun G =>
            matrixTrue χ (C s (Function.update G s a)) enc a := by
        have hstep := Figure5FreshAESOracle.program p s (fun G a => matrixTrue χ (C s G) enc a)
        rw [hstep]
        have hrow : (flat (Equiv.Perm AESMatrix.Block)).map
            (fun σ : Equiv.Perm AESMatrix.Block => AESMatrix.expanded p s σ) = ν :=
          Figure5AESCondition.rowLaw_eq p h s (fun _ => 0)
        rw [← hrow, PMF.bind_map]
        rfl
      simp_rw [h1]
      rw [PMF.bind_comm D ν]
      apply congrArg ν.bind; funext a
      rw [matrixTrue_retain χ π C enc a]
      unfold π auxiliaryLaw
      simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
    rw [hres]
    have hreal := zeroGated_real_win ν (Figure5AESGatedIND.admission p h)
      (Figure5AESCondition.rhoE p)
      (aes_gate_density p h) χ (Vector.replicate p.secBytes 0) P_adv enc
    have hideal := zeroGated_ideal_win ν (Figure5AESGatedIND.admission p h)
      (Figure5AESCondition.rhoE p)
      (aes_gate_density p h) (Vector.replicate p.secBytes 0) P_adv enc
      (blindLoss p (B.q + B.qF)) hblind_nn
      (fun X => ideal_programmed_le base A B qK qE cap π X)
    have hgap := (abs_le.mp (Theorem3Direct.event_gap χ (Theorem3Direct.guess U enc true))).2
    rw [Figure5AESCondition.rhoE_toReal] at hreal hideal
    have hrho_pos : 0 < Figure5AESCondition.rho p := Figure5AESCondition.rho_pos p
    have hdiv :
        Hybrid.win (ν.bind fun a => matrixTrue χ P_adv enc a) ≤
        (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true)) +
         8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) /
          Figure5AESCondition.rho p + blindLoss p (B.q + B.qF) := by
      have hmul : Figure5AESCondition.rho p * Hybrid.win (ν.bind fun a => matrixTrue χ P_adv enc a) ≤
          (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true)) +
           8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) +
          Figure5AESCondition.rho p * blindLoss p (B.q + B.qF) := by
        linarith
      have hstep := (le_div_iff₀ hrho_pos).mpr (by linarith :
        Hybrid.win (ν.bind fun a => matrixTrue χ P_adv enc a) * Figure5AESCondition.rho p ≤
          (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true)) +
           8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) +
          blindLoss p (B.q + B.qF) * Figure5AESCondition.rho p)
      rw [add_div, mul_div_cancel_right₀ _ hrho_pos.ne'] at hstep
      exact hstep
    have ht4 := normal_to_uniform p t χ
      (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true))
      (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))
    unfold quantumUniformLwe quantumEvent
    rw [hord, Figure5GatedGenCCA.acceptance, if_pos h]
    have ht4_div :
        (8 * PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true)) +
         8 * PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) /
          Figure5AESCondition.rho p ≤
        (8 * LWEBridge.uniformSecretAdv (ringLaw p χ) (selector p t)
          (LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ (Theorem3Direct.guess U enc true))) +
         8 * LWEBridge.uniformSecretAdv (ringLaw p χ) (selector p t)
          (LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ (Theorem3Direct.guess U enc true))) +
         16 / (2 : ℝ)^t) / Figure5AESCondition.rho p := by
      apply div_le_div_of_nonneg_right _ hrho_pos.le
      dsimp only at ht4
      rw [div_eq_mul_inv] at ht4 ⊢
      linarith
    linarith

/-- End-to-end single-user quantum Figure 5 IND-CCA bound at a supplied
uniform-secret rounded-Gaussian decision-LWE estimate `ε`. -/
def quantumLweBound (p : Profile) (B : QROM.Budget) (qK qE : ℕ) (ε : ℝ) : ℝ :=
  let q := B.q + B.qF
  let N := 1 * (16 * p.n) + 1 * (16 * p.n + 64)
  let hitQ := min 1 (ε + blindLoss p q)
  let hitP := (hitQ * Real.exp ((N : ℝ) * (ceiling p : ℝ)))^(1 - 1 / NoiseOWGaussian.order p) +
    decoupleLoss p B qK qE
  carryCost q * occScale p (B.q + B.qD) +
  4 * Real.sqrt ((q : ℝ) * hitP) +
  2 * ((B.qF : ℝ) + B.qD) * PreHash.price p +
  2 * plantCost p B.q B.qD +
  QROM.simulationLoss B + 2 * QROM.correctnessLoss B

/-- **Single-user (`u = 1, c = 1`) end-to-end quantum FrodoKEM IND-CCA →
uniform-secret exact rounded-Gaussian decision-LWE theorem.**
Covers all twelve profiles (both ideal SHAKE and ideal AES matrix generators),
coherent quantum queries to `G₁`, `G₂`, `F`, `Gen` (unbounded), `0x5F` (`qK`),
and `0x96` (`qE`), adaptive classical decapsulations, arbitrary quantum state
across the challenge, decoupled Table 3 noise, exact paper Rényi sample count
`s = 32n + 64`, `8 + 8` Theorem 3 LWE terms, and Theorem 4 uniform-secret
pivot reduction (`+ 16 / 2^t`). -/
theorem one_to_lwe (base : Ietf.Primitives) (A : ExtStrategy p Z) (B : QROM.Budget)
    (qK qE t : ℕ) (cap : boundedExtStrategy A B qK qE)
    (spread : B.gamma ≤ 8 * p.seedSEBytes) (delta : table4 p ≤ B.delta) :
    |extSourceGame base A true - extSourceGame base A false| ≤
      quantumLweBound p B qK qE (quantumUniformLwe base A t) := by
  let q := B.q + B.qF
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  have h1 := ext_source_to_hit base A B qK qE cap spread delta
  have h2 := sharedHitProb_le_fresh base A B qK qE cap
  have h3 := freshHitProb_renyi base A
  have h4 := freshHitProb_to_uniform_lwe base A B qK qE t cap
  have hfresh_nn : 0 ≤ freshHitProb base A Q := by
    unfold freshHitProb mean
    exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg
  have hfresh_le1 : freshHitProb base A Q ≤ 1 := by
    unfold freshHitProb
    have hpt (G : Table p) : Hybrid.win (Figure5FreshPKE.indBranch p (family p base G) Q
        (freshQuantumTester base A G) true) ≤ 1 := by
      simpa [Hybrid.win] using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤)
        ((Figure5FreshPKE.indBranch p (family p base G) Q (freshQuantumTester base A G) true).coe_le_one true)
    exact (mean_mono (law p) fun G _ => hpt G).trans_eq (const_mean ..)
  have hmin : freshHitProb base A Q ≤ min 1 (quantumUniformLwe base A t + blindLoss p q) :=
    le_min hfresh_le1 h4
  have htrans := Figure5FreshJensen.transfer_mono p 1 1 hfresh_nn hmin
  have hprint := Figure5GaussianDivergence.transfer_le_printed p 1 1
    (min 1 (quantumUniformLwe base A t + blindLoss p q))
    (le_min zero_le_one (add_nonneg (quantumUniformLwe_nonneg base A t) (by unfold blindLoss; positivity)))
  have hhit_le : sharedHitProb base A ≤
      (min 1 (quantumUniformLwe base A t + blindLoss p q) *
        Real.exp (((1 * (16 * p.n) + 1 * (16 * p.n + 64) : ℕ) : ℝ) * (ceiling p : ℝ)))^(1 - 1 / NoiseOWGaussian.order p) +
      decoupleLoss p B qK qE :=
    h2.trans (add_le_add_left (h3.trans (htrans.trans hprint)) _)
  have hsqrt : 4 * Real.sqrt ((q : ℝ) * sharedHitProb base A) ≤
      4 * Real.sqrt ((q : ℝ) *
        ((min 1 (quantumUniformLwe base A t + blindLoss p q) *
          Real.exp (((1 * (16 * p.n) + 1 * (16 * p.n + 64) : ℕ) : ℝ) * (ceiling p : ℝ)))^(1 - 1 / NoiseOWGaussian.order p) +
        decoupleLoss p B qK qE)) :=
    mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left hhit_le (Nat.cast_nonneg q))) (by norm_num)
  unfold quantumLweBound
  dsimp only [q] at h1 hsqrt ⊢
  linarith only [h1, hsqrt]

end
end Frodo.Security.Figure5QuantumSingleUser
