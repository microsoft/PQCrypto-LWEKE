import SecurityProofs.Quantum.GHS5.Average
import SecurityProofs.Quantum.GHS5.CPA

/-! GHS Theorem 5 for explicit rejection, with a concrete CPA adversary,
a concrete first-discrepancy FFP-CCA solver and their query bounds. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
variable [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
open Figure5MixtureSecurity SHAKEMatrix

def cpaTrial (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (B : CPA.Adversary u c PK M R C S K Z) (w : Tape u c PK M C S K)
    (salt : Slot u c → S) (b : Bool) :=
  CPA.run enc pk z salt w b (B.plan pk) (uniformTable (B.initial pk))

def cpa (enc : PK → M → R → C) (keys : PMF (Keys u PK SK)) (z : R)
    (B : CPA.Adversary u c PK M R C S K Z) :=
  |expectation keys fun ks w salt =>
    cpaTrial enc (pub ks) z B w salt true - cpaTrial enc (pub ks) z B w salt false| / 2

private theorem joint_branch (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (z : R)
    (A : Adversary u c PK M R C S K Z) (w : Tape u c PK M C S K)
    (salt : Slot u c → S) (b : Bool) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : ∀ i, Spread P (pub ks i) ε) :
    |A.trial P (pub ks) (sec ks) z salt w b true - cpaTrial P.enc (pub ks) z A.toCPA w salt b| ≤
      auditTrial P ks z A w salt b + jointPrice ε g d (peak salt) := by
  have enough := Plan.budget P (pub ks) (sec ks) z salt w b (A.plan (pub ks)) []
    Finset.univ g h d (cap _) spread
  unfold cpaTrial auditTrial Adversary.trial
  rw [Adversary.toCPA_eq P (pub ks) (sec ks), FFP.solver_eq]
  exact joint_fixed (fun i : PK × M × S => i.2.2) ε lo hi salt _ g d enough _ (A.unit _)

/-- Main comparison for the same two concrete adversaries at every salt
length. The per-record estimate follows by weakening the joint loss. -/
theorem joint_bound (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A true ≤ cpa P.enc keys z A.toCPA + findFailure P keys z A +
      jointPrice ε g d (tau u c S) := by
  let a := fun ks w salt => A.margin P (pub ks) (sec ks) z salt w true
  let r := fun (ks : Keys u PK SK) w salt =>
    cpaTrial P.enc (pub ks) z A.toCPA w salt true - cpaTrial P.enc (pub ks) z A.toCPA w salt false
  let f := fun ks w salt => auditTrial P ks z A w salt true + auditTrial P ks z A w salt false
  have loss := average_gap_of_price keys (jointPrice ε g d)
    (average_jointPrice ε g d) a r f (by
    intro ks positive w salt
    unfold a Adversary.margin r f
    rw [sub_sub_sub_comm]
    apply (abs_sub _ _).trans
    apply (add_le_add (joint_branch P ks z A w salt true g h d cap ε lo hi (spread ks positive))
      (joint_branch P ks z A w salt false g h d cap ε lo hi (spread ks positive))).trans_eq
    ring)
  change |expectation keys a|/2 ≤
    |expectation keys r|/2 + expectation keys f/2 + jointPrice ε g d (tau u c S)
  linarith only [(abs_sub_abs_le_abs_sub (expectation keys a) (expectation keys r)).trans loss]

/-- Apply the joint bound to the screened adversary for per-user exclusion. -/
theorem joint_bound_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA + findFailure P keys z A.screen +
      jointPrice ε g d (tau u c S) + collision keys / 2 :=
  (user_gap P keys z A).trans (add_le_add
    (joint_bound P keys z A.screen g h d (A.screen_bounded cap) ε lo hi spread) le_rfl)

/-- No restriction on salt length, user count, or public key collisions.
The source rejects a query matching any issued (ciphertext, public key, salt). -/
theorem general (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A true ≤ cpa P.enc keys z A.toCPA + findFailure P keys z A +
      price ε g d (tau u c S) :=
  (joint_bound P keys z A g h d cap ε lo hi spread).trans
    (add_le_add le_rfl (jointPrice_le ε g d _ (by unfold tau; positivity)))

/-- The per-user game for arbitrary salt space and key distribution. -/
theorem general_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA + findFailure P keys z A.screen +
      price ε g d (tau u c S) + collision keys / 2 :=
  (joint_bound_user P keys z A g h d cap ε lo hi spread).trans
    (add_le_add (add_le_add le_rfl (jointPrice_le ε g d _ (by unfold tau; positivity))) le_rfl)

def disruption (γ : ℝ) (g d : ℕ) : ℝ :=
  12*d*((g:ℝ)+4*d)*(2:ℝ)^(-γ/2)

/-- Recover the printed spreadness coefficient when the number of pairs
of challenge slots fits in the salt space. The solver's own challenge
generation uses up to u*c calls to G in addition to g forwarded calls. -/
theorem theorem5 (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (γ : ℝ) (positive : 0 ≤ γ) (spread : SpreadOn P keys ((2:ℝ)^(-γ)))
    (salts : (u*c).choose 2 ≤ Fintype.card S) :
    A.toCPA.Bounded g (h+d) d ∧ SolverBound P z A (g+u*c) d d ∧
    cca P keys z A true ≤ cpa P.enc keys z A.toCPA + findFailure P keys z A +
      disruption γ g d := by
  refine ⟨A.toCPA_bounded g h d cap, solver_bound P z A cap, ?_⟩
  have hi : (2:ℝ)^(-γ) ≤ 1 :=
    Real.rpow_le_one_of_one_le_of_nonpos (by norm_num) (neg_nonpos.mpr positive)
  apply (general P keys z A g h d cap _ (by positivity) hi spread).trans
  apply add_le_add le_rfl
  apply (price_le _ g d _ (tau_le_two salts)).trans_eq
  rw [disruption,Real.sqrt_eq_rpow,←Real.rpow_mul (by norm_num : (0:ℝ) ≤ 2)]
  ring_nf

/-- The original per-user exclusion rule. Stop B and C before their first
query on a repeated-key setup. Its contribution is at most κ/2. -/
theorem theorem5_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (γ : ℝ) (positive : 0 ≤ γ) (spread : SpreadOn P keys ((2:ℝ)^(-γ)))
    (salts : (u*c).choose 2 ≤ Fintype.card S) :
    A.screen.toCPA.Bounded g (h+d) d ∧ SolverBound P z A.screen (g+u*c) d d ∧
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA + findFailure P keys z A.screen +
      disruption γ g d + collision keys / 2 := by
  obtain ⟨hB,hC,ineq⟩ := theorem5 P keys z A.screen g h d (A.screen_bounded cap)
    γ positive spread salts
  exact ⟨hB,hC,(user_gap P keys z A).trans (add_le_add ineq le_rfl)⟩

end
end Frodo.Security.GHS5
