import SecurityProofs.Quantum.Figure5.AdaptiveLooseContextSource
import SecurityProofs.Quantum.Figure5.AdaptiveLooseSecurity
import SecurityProofs.Classical.Figure5.FreshGenSource

/-! Single-user (`u = 1, c = 1`) quantum Figure 5 IND-CCA adversary with
coherent quantum oracle access to ALL FrodoKEM symmetric primitives:
`G₁`, `G₂`, `F`, the public matrix generator `Gen` (ideal SHAKE rows or
ideal AES permutations), and the raw-byte noise expansion tables `0x5F`
(`T .key`) and `0x96` (`T .enc`), together with arbitrary local unitaries,
projective measurements, adaptive classical decapsulations, and one
adaptively timed challenge. -/
namespace Frodo.Security.Figure5QuantumSingleUser
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose Figure5Expansion Figure5MixtureSecurity
open SHAKEMatrix QuantumAdaptiveLoose
open Figure5FreshGenSource (law family)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
set_option maxRecDepth 6500
open private QuantumAdaptiveLoose.expected from SecurityProofs.Quantum.AdaptiveLoosePKE

/-- Adaptive quantum Figure 5 program with explicit coherent query ports to
`G₁`, `G₂`, `F`, `Gen` (unbounded), `0x5F` key noise (`T .key`), and
`0x96` encryption noise (`T .enc`). -/
inductive ExtProgram (p : Profile) (Z : Type) [Fintype Z] : Bool → Type where
  | done (event : Finset Z) : ExtProgram p Z b
  | gate (U : Unitary Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | g1 (P : Port (Pub p) (Field p) Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | g2 (P : Port (Derive p) (Pair p) Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | finalHash (P : Port (Final p) (Field p) Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | genMat (P : Port SHAKEMatrix.Seed (Algebraic.Mat p.d p.n p.n) Z)
      (tail : ExtProgram p Z b) : ExtProgram p Z b
  | keyNoise (P : Port (Seed p) (Row p .key) Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | encNoise (P : Port (Seed p) (Row p .enc) Z) (tail : ExtProgram p Z b) : ExtProgram p Z b
  | observe (label : Z → Z) (tail : Z → ExtProgram p Z b) : ExtProgram p Z b
  | decap (ct : Cipher p) (tail : Option (Field p) → ExtProgram p Z b) : ExtProgram p Z b
  | challenge (tail : Cipher p → Field p → ExtProgram p Z false) : ExtProgram p Z true

structure ExtStrategy (p : Profile) (Z : Type) [Fintype Z] where
  initial : Pub p → State Z
  unit : ∀ pk, ‖initial pk‖ = 1
  play : Pub p → ExtProgram p Z true

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

/-- Pathwise query budgets: `g` (`G₁`+`G₂`), `f` (`F`), `d` (classical
decapsulations), `qK` (coherent `0x5F` queries), and `qE` (coherent `0x96`
queries). Coherent `Gen` queries are unbounded. -/
def extFits : {b : Bool} → ExtProgram p Z b → ℕ → ℕ → ℕ → ℕ → ℕ → Prop
  | _, .done _, _, _, _, _, _ => True
  | _, .gate _ t, g, f, d, qK, qE => extFits t g f d qK qE
  | _, .genMat _ t, g, f, d, qK, qE => extFits t g f d qK qE
  | _, .g1 _ t, g, f, d, qK, qE => 0 < g ∧ extFits t (g - 1) f d qK qE
  | _, .g2 _ t, g, f, d, qK, qE => 0 < g ∧ extFits t (g - 1) f d qK qE
  | _, .finalHash _ t, g, f, d, qK, qE => 0 < f ∧ extFits t g (f - 1) d qK qE
  | _, .keyNoise _ t, g, f, d, qK, qE => 0 < qK ∧ extFits t g f d (qK - 1) qE
  | _, .encNoise _ t, g, f, d, qK, qE => 0 < qE ∧ extFits t g f d qK (qE - 1)
  | _, .observe _ t, g, f, d, qK, qE => ∀ o, extFits (t o) g f d qK qE
  | _, .decap _ t, g, f, d, qK, qE => 0 < d ∧ ∀ o, extFits (t o) g f (d - 1) qK qE
  | _, .challenge t, g, f, d, qK, qE => ∀ ch z, extFits (t ch z) g f d qK qE

def boundedExtStrategy (A : ExtStrategy p Z) (B : QROM.Budget) (qK qE : ℕ) : Prop :=
  ∀ pk, extFits (A.play pk) B.q B.qF B.qD qK qE

/-- Lower coherent `Gen`, `0x5F`, and `0x96` ports to unitary gates once the
classical tables `G` and `T` are fixed. -/
def specializeProg (G : Figure5FreshMatrixOracle.Table p) (T : Table p) :
    {b : Bool} → ExtProgram p Z b → Program p Z b
  | _, .done E => .done E
  | _, .gate U t => .gate U (specializeProg G T t)
  | _, .g1 P t => .g1 P (specializeProg G T t)
  | _, .g2 P t => .g2 P (specializeProg G T t)
  | _, .finalHash P t => .finalHash P (specializeProg G T t)
  | _, .genMat P t => .gate (fixedQuery P G) (specializeProg G T t)
  | _, .keyNoise P t => .gate (fixedQuery P (T .key)) (specializeProg G T t)
  | _, .encNoise P t => .gate (fixedQuery P (T .enc)) (specializeProg G T t)
  | _, .observe L t => .observe L (fun o => specializeProg G T (t o))
  | _, .decap ct t => .decap ct (fun o => specializeProg G T (t o))
  | _, .challenge t => .challenge (fun ch z => specializeProg G T (t ch z))

def specialize (G : Figure5FreshMatrixOracle.Table p) (T : Table p)
    (A : ExtStrategy p Z) : Strategy p Z where
  initial := A.initial
  unit := A.unit
  play pk := specializeProg G T (A.play pk)

theorem specialize_fits (G : Figure5FreshMatrixOracle.Table p) (T : Table p)
    {b : Bool} (P : ExtProgram p Z b) (g f d qK qE : ℕ)
    (h : extFits P g f d qK qE) :
    Figure5MeasuredCCA.fits (specializeProg G T P) g f d := by
  induction P generalizing g f d qK qE with
  | done => trivial
  | gate _ _ ih | genMat _ _ ih => exact ih g f d qK qE h
  | g1 _ _ ih | g2 _ _ ih => exact ⟨h.1, ih (g - 1) f d qK qE h.2⟩
  | finalHash _ _ ih => exact ⟨h.1, ih g (f - 1) d qK qE h.2⟩
  | keyNoise _ _ ih => exact ih g f d (qK - 1) qE h.2
  | encNoise _ _ ih => exact ih g f d qK (qE - 1) h.2
  | observe _ _ ih => exact fun o => ih o g f d qK qE (h o)
  | decap _ _ ih => exact ⟨h.1, fun o => ih o g f (d - 1) qK qE (h.2 o)⟩
  | challenge _ ih => exact fun ch z => ih ch z g f d qK qE (h ch z)

theorem specialize_bounded (G : Figure5FreshMatrixOracle.Table p) (T : Table p)
    (A : ExtStrategy p Z) (B : QROM.Budget) (qK qE : ℕ)
    (h : boundedExtStrategy A B qK qE) :
    boundedStrategy (specialize G T A) B :=
  fun pk => specialize_fits G T (A.play pk) B.q B.qF B.qD qK qE (h pk)

/-- Authentic single-user quantum Figure 5 IND-CCA source game with ideal
`Gen` (`law p`: ideal SHAKE rows or ideal AES permutations), ideal raw-byte
`0x5F`/`0x96` expansion (`tableLaw p`), and ideal QROM `G₁, G₂, F`. -/
def extSourceGame (base : Ietf.Primitives) (A : ExtStrategy p Z) (branch : Bool) : ℝ :=
  mean (law p) fun G =>
    mean (tableLaw p) fun T =>
      Figure5MeasuredCCA.Loose.Context.frozenSource (family p base G) T
        (specialize G T A) branch

/-- Expected monitor hit probability in the shared-table true branch,
averaged over `G ← law p`, `T ← tableLaw p`, and the fallback key `fb`. -/
def sharedHitProb (base : Ietf.Primitives) (A : ExtStrategy p Z) : ℝ :=
  mean (law p) fun G =>
    mean (tableLaw p) fun T =>
      let pr := primitives p (family p base G) T
      mean (flat (Field p)) fun fb =>
        Hybrid.win (seededBranch pr (seededKeys p pr)
          (tester (extend (Prefix.family pr (specialize G T A) fb))) true)

theorem sharedHitProb_nonneg (base : Ietf.Primitives) (A : ExtStrategy p Z) :
    0 ≤ sharedHitProb base A := by
  unfold sharedHitProb mean
  refine Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ?_
  refine Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ?_
  exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg

private theorem ext_register_inhabited (base : Ietf.Primitives) (A : ExtStrategy p Z) :
    Nonempty Z := by
  by_contra empty
  letI : IsEmpty Z := ⟨fun z => empty ⟨z⟩⟩
  let pk : Pub p := Classical.choose (seededKeys p base).support_nonempty
  have zero : A.initial pk = 0 := by ext i; exact isEmptyElim i
  simpa [zero] using A.unit pk

/-- Reduction from the full coherent-oracle single-user quantum IND-CCA game
to the nonnegative shared-table monitor hit probability `sharedHitProb`.
Crucially, this stops BEFORE subtracting the dummy branch so that `T` can be
decoupled and Rényi divergence (`s = 32n + 64`) can be applied directly to
the nonnegative hit probability. -/
theorem ext_source_to_hit (base : Ietf.Primitives) (A : ExtStrategy p Z) (B : QROM.Budget)
    (qK qE : ℕ) (cap : boundedExtStrategy A B qK qE)
    (spread : B.gamma ≤ 8 * p.seedSEBytes) (delta : table4 p ≤ B.delta) :
    let q := B.q + B.qF
    |extSourceGame base A true - extSourceGame base A false| ≤
      carryCost q * occScale p (B.q + B.qD) +
      4 * Real.sqrt ((q : ℝ) * sharedHitProb base A) +
      2 * ((B.qF : ℝ) + B.qD) * PreHash.price p +
      2 * plantCost p B.q B.qD +
      QROM.simulationLoss B + 2 * QROM.correctnessLoss B := by
  intro q
  let w : Z := Classical.choice (ext_register_inhabited base A)
  let C : ℝ := carryCost q
  have hC : 0 ≤ C := by dsimp [C, carryCost]; positivity
  let S := fun b G => mean (tableLaw p) fun T =>
    Figure5MeasuredCCA.Loose.Context.frozenSource (family p base G) T (specialize G T A) b
  let L := fun b G => mean (tableLaw p) fun T =>
    let pr := primitives p (family p base G) T
    coupled pr (seededKeys p pr) (specialize G T A) b false
  let H := fun G => mean (tableLaw p) fun T =>
    let pr := primitives p (family p base G) T
    mean (flat (Field p)) fun fb =>
      Hybrid.win (seededBranch pr (seededKeys p pr)
        (tester (extend (Prefix.family pr (specialize G T A) fb))) true)
  have hH_nn (G : Figure5FreshMatrixOracle.Table p) : 0 ≤ H G := by
    unfold H mean
    refine Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ?_
    exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg
  have hlate_G (G : Figure5FreshMatrixOracle.Table p) :
      |L true G - L false G| ≤ C * occScale p (B.q + B.qD) + 4 * Real.sqrt ((q : ℝ) * H G) := by
    let pr := primitives p (family p base G)
    let keys := fun T => seededKeys p (pr T)
    let obs := fun T => Prefix.family (pr T) (specialize G T A)
    have hpt (T : Table p) :
        envelope q (coupled (pr T) (keys T) (specialize G T A) true false)
                   (coupled (pr T) (keys T) (specialize G T A) false false)
                   (coins (keys T) (occCoins (pr T) (specialize G T A) C))
                   (coins (keys T) (hitCoins (pr T) (obs T))) :=
      coins_envelope (keys T)
        (fun pk fb g ms r z f k =>
          ⟨(hit_bounds ..).1, session_recovery (pr T) (specialize G T A) B
            (specialize_bounded G T A B qK qE cap) pk fb g ms r z f k⟩)
    have havg := (mean_envelope (tableLaw p) hpt).2
    have hocc : mean (tableLaw p) (fun T => coins (keys T) (occCoins (pr T) (specialize G T A) C)) ≤
        C * occScale p (B.q + B.qD) :=
      (mean_mono (tableLaw p) fun T _ =>
        occCoins_le (pr T) (keys T) (specialize G T A) B (specialize_bounded G T A B qK qE cap) C hC).trans_eq
        (const_mean ..)
    have hhit : mean (tableLaw p) (fun T => coins (keys T) (hitCoins (pr T) (obs T))) = H G := by
      have h1 := QuantumAdaptiveLoose.monitor_mean (tableLaw p) pr keys obs
      have h2 := QuantumAdaptiveLoose.expected (tableLaw p) pr keys (fun T fb => extend (obs T fb)) true
      exact h1.trans h2
    rw [hhit] at havg
    exact havg.trans (add_le_add_left hocc _)
  have hdiff_G (G : Figure5FreshMatrixOracle.Table p) :
      |S true G - S false G| ≤
        (C * occScale p (B.q + B.qD) +
          2 * ((B.qF : ℝ) + B.qD) * PreHash.price p +
          2 * plantCost p B.q B.qD +
          QROM.simulationLoss B + 2 * QROM.correctnessLoss B) +
        4 * Real.sqrt ((q : ℝ) * H G) := by
    have ht := Figure5MeasuredCCA.Loose.Context.table_late (family p base G)
      (fun T => specialize G T A) B (fun T => specialize_bounded G T A B qK qE cap) w spread delta true
    have hf := Figure5MeasuredCCA.Loose.Context.table_late (family p base G)
      (fun T => specialize G T A) B (fun T => specialize_bounded G T A B qK qE cap) w spread delta false
    have hl := hlate_G G
    have htri : |S true G - S false G| ≤ |S true G - L true G| + |L true G - L false G| + |L false G - S false G| := by
      have h1 := abs_sub_le (S true G) (L true G) (S false G)
      have h2 := abs_sub_le (L true G) (L false G) (S false G)
      linarith
    rw [abs_sub_comm (L false G) (S false G)] at htri
    change |S true G - L true G| ≤ _ at ht
    change |S false G - L false G| ≤ _ at hf
    linarith
  have hfinal := QuantumAdaptiveLoose.avg_sqrt (law p) (S true) (S false) H q
    (C * occScale p (B.q + B.qD) +
      2 * ((B.qF : ℝ) + B.qD) * PreHash.price p +
      2 * plantCost p B.q B.qD +
      QROM.simulationLoss B + 2 * QROM.correctnessLoss B)
    hH_nn hdiff_G
  change |extSourceGame base A true - extSourceGame base A false| ≤ _ at hfinal
  change _ ≤ _ + 4 * Real.sqrt ((q : ℝ) * sharedHitProb base A) at hfinal
  linarith

end
end Frodo.Security.Figure5QuantumSingleUser
