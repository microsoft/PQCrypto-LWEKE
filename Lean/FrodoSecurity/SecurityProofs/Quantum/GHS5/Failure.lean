import SecurityProofs.Quantum.GHS5.FailureSearch
import SecurityProofs.Quantum.GHS5.ValidPlan
import SecurityProofs.Quantum.GHS5.FailureMean
import SecurityProofs.Quantum.GHS5.Composition
import SecurityProofs.Quantum.GHS5.Absorb

/-! Correctness of the particular failing-plaintext solver constructed for
GHS Theorem 5. Honest draws still count against the solver's resource
budget. Only the adversary's public queries create failure amplitude. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000
set_option maxRecDepth 5000

open Figure5MixtureSecurity SHAKEMatrix

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

theorem failure_trial (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ ε : ℝ) (nn : 0 ≤ δ) (lo : 0 ≤ ε)
    (rate : ∀ x : PK × M × S,
      ((failureSet P (pub ks) (sec ks) x).card : ℝ) / Fintype.card R ≤ δ)
    (spread : ∀ i, Spread P (pub ks i) ε)
    (w : Tape u c PK M C S K) (salt : Slot u c → S) (b : Bool) :
    auditTrial P ks z A w salt b ≤ failurePrice g d δ ε (peak salt) := by
  have cert := Plan.valid P (pub ks) (sec ks) z salt w b (A.plan (pub ks))
    g h d (cap _) spread
  unfold auditTrial
  rw [FFP.solver_eq]
  exact Tree.search_uniform (failureSet P (pub ks) (sec ks)) δ ε nn lo rate
    (peak salt) _ g d cert _ (A.unit _)

/-- For the screened reduction a public key has a unique owner on
every active branch, so one can use the expected maximum over users. -/
theorem failure_screen (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ ε : ℝ) (avg : mean keys (worst P) ≤ δ) (lo : 0 ≤ ε) (spread : SpreadOn P keys ε) :
    findFailure P keys z A.screen ≤ failurePrice g d δ ε (tau u c S) := by
  apply failure_mean P keys z A.screen g d δ ε lo (worst P) (worst_nonneg P) avg
  intro ks pos w salt b
  by_cases inj : Function.Injective (pub ks)
  · exact failure_trial P ks z A.screen g h d (A.screen_bounded cap) _ ε
      (worst_nonneg P ks) lo (failureSet_le P ks inj) (spread ks pos) w salt b
  · unfold auditTrial
    rw [FFP.solver_eq]
    simp only [Adversary.screen, if_neg inj, Plan.compile, Tree.ffp]
    exact sq_nonneg _

/-- Union over owners at each address. This also handles correlated keys
and repeated public keys under public-key exclusion. -/
theorem failure_sum (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ₁ ε : ℝ) (one : ∀ i, mean keys (fun ks => singleWorst P (ks i)) ≤ δ₁)
    (lo : 0 ≤ ε) (spread : SpreadOn P keys ε) :
    findFailure P keys z A ≤ failurePrice g d (u*δ₁) ε (tau u c S) := by
  have nn (ks : Keys u PK SK) : 0 ≤ ∑ i, singleWorst P (ks i) :=
    Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg
  apply failure_mean P keys z A g d (u*δ₁) ε lo _ nn (mean_sum_le P keys δ₁ one)
  intro ks pos w salt b
  exact failure_trial P ks z A g h d cap _ ε (nn ks) lo (failureSet_le_sum P ks)
    (spread ks pos) w salt b

/-- For the public-key rule no screening is needed. -/
theorem theorem5_correctness (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ₁ ε : ℝ) (one : ∀ i, mean keys (fun ks => singleWorst P (ks i)) ≤ δ₁)
    (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A true ≤ cpa P.enc keys z A.toCPA +
      failurePrice g d (u*δ₁) ε (tau u c S) + jointPrice ε g d (tau u c S) :=
  (joint_bound P keys z A g h d cap ε lo hi spread).trans
    (add_le_add (add_le_add le_rfl (failure_sum P keys z A g h d cap δ₁ ε one lo spread))
      le_rfl)

/-- The original rule forbids only the same user's challenge. -/
theorem theorem5_correctness_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ ε : ℝ) (avg : mean keys (worst P) ≤ δ)
    (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA +
      failurePrice g d δ ε (tau u c S) + jointPrice ε g d (tau u c S) + collision keys / 2 :=
  (joint_bound_user P keys z A g h d cap ε lo hi spread).trans
    (add_le_add (add_le_add (add_le_add le_rfl
      (failure_screen P keys z A g h d cap δ ε avg lo spread)) le_rfl) le_rfl)

/-- Keep the printed spreadness loss and eliminate the failure solver.
The correctness coefficient uses only the original adversary's G budget. -/
theorem theorem5_absorbed_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (δ γ : ℝ) (avg : mean keys (worst P) ≤ δ) (hγ : 8 ≤ γ)
    (spread : SpreadOn P keys ((2:ℝ)^(-γ))) (salts : (u*c).choose 2 ≤ Fintype.card S) :
    A.screen.toCPA.Bounded g (h+d) d ∧
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA +
      10*g^2*δ + disruption γ g d + collision keys / 2 := by
  have hi : (2:ℝ)^(-γ) ≤ 1 :=
    Real.rpow_le_one_of_one_le_of_nonpos (by norm_num) (by linarith)
  have nn : 0 ≤ δ := (Finset.sum_nonneg fun ks _ =>
    mul_nonneg ENNReal.toReal_nonneg (worst_nonneg P ks)).trans avg
  refine ⟨A.screen.toCPA_bounded g h d (A.screen_bounded cap), ?_⟩
  apply (theorem5_correctness_user P keys z A g h d cap δ _ avg (by positivity) hi spread).trans
  refine add_le_add ?_ le_rfl
  rw [add_assoc, add_assoc (cpa _ _ _ _) (10 * _ * δ)]
  exact add_le_add le_rfl (absorb γ δ _ g d hγ nn (by unfold tau; positivity) (tau_le_two salts))

variable [NeZero u] [NeZero c] [Nonempty PK] [Nonempty C] [Nonempty Z]

/-- The sequential reduction to PKE under exclusion by public key. -/
theorem composed_correctness (P : STU.Base PK SK C M R) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase, ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (δ₁ ε : ℝ) (_ : ∀ i, mean keys (fun ks => singleWorst P (ks i)) ≤ δ₁)
      (_ : 0 ≤ ε) (_ : ε ≤ 1) (_ : SpreadOn P keys ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+d) ≤ L^2),
      cca P keys z A true ≤ rewindCost P.enc (keys.map pub) A.toCPA ps (g+h+d) L pos +
        failurePrice g d (u*δ₁) ε (tau u c S) + jointPrice ε g d (tau u c S) := by
  obtain ⟨ps,result⟩ := composed P A g h d cap fit large
  refine ⟨ps,?_⟩
  intro keys z δ₁ ε one lo hi spread L pos size
  have fail := failure_sum P keys z A g h d cap δ₁ ε one lo spread
  exact (result keys z ε lo hi spread L pos size).2.trans
    (add_le_add (add_le_add le_rfl fail) le_rfl)

/-- The sequential reduction to PKE with the per-user exclusion rule. -/
theorem composed_correctness_user (P : STU.Base PK SK C M R) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase, ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (δ ε : ℝ) (_ : mean keys (worst P) ≤ δ) (_ : 0 ≤ ε) (_ : ε ≤ 1) (_ : SpreadOn P keys ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+d) ≤ L^2),
      cca P keys z A false ≤ rewindCost P.enc (keys.map pub) A.screen.toCPA ps (g+h+d) L pos +
        failurePrice g d δ ε (tau u c S) + jointPrice ε g d (tau u c S) + collision keys / 2 := by
  obtain ⟨ps,result⟩ := composed_user P A g h d cap fit large
  refine ⟨ps,?_⟩
  intro keys z δ ε avg lo hi spread L pos size
  have fail := failure_screen P keys z A g h d cap δ ε avg lo spread
  exact (result keys z ε lo hi spread L pos size).2.trans
    (add_le_add (add_le_add (add_le_add le_rfl fail) le_rfl) le_rfl)

end
end Frodo.Security.GHS5
