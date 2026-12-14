import SecurityProofs.Quantum.GHS5.Bounds
import SecurityProofs.Quantum.GHS5.FFP

/-! Average over the key generator, independent H table, messages,
random keys, salts and hidden bit. KEM advantage is fair-bit bias. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 550000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
variable [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
open Figure5MixtureSecurity SHAKEMatrix

abbrev Keys (u : ℕ) (PK SK : Type) := Fin u → PK × SK
def pub (ks : Keys u PK SK) := fun i => (ks i).1
def sec (ks : Keys u PK SK) := fun i => (ks i).2

/-- GHS Definition 3 only tests keys that can be generated. -/
def SpreadOn (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (ε : ℝ) :=
  ∀ ks, keys ks ≠ 0 → ∀ i, Spread P (pub ks i) ε

def expectation (keys : PMF (Keys u PK SK))
    (f : Keys u PK SK → Tape u c PK M C S K → (Slot u c → S) → ℝ) :=
  mean keys fun ks => mean (flat (Tape u c PK M C S K)) fun w =>
    mean (flat (Slot u c → S)) (f ks w)

private theorem avg {I : Type} [Fintype I] (μ : PMF I) (a b f : I → ℝ) (δ : ℝ)
    (bound : ∀ i, μ i ≠ 0 → |a i - b i| ≤ f i + δ) :
    |mean μ a - mean μ b| ≤ mean μ f + δ := by
  apply (mean_abs_diff μ a b).trans
  apply (mean_mono μ bound).trans_eq
  rw [mean_add,const_mean]

/-- Lift a bound for fixed keys, tapes and salts to the two-bit experiment. -/
theorem average_gap_of_price (keys : PMF (Keys u PK SK)) (cost : ℝ → ℝ)
    (avgCost : mean (flat (Slot u c → S)) (fun s => cost (peak s)) ≤ cost (tau u c S))
    (a b f : Keys u PK SK → Tape u c PK M C S K → (Slot u c → S) → ℝ)
    (bound : ∀ ks, keys ks ≠ 0 → ∀ w s, |a ks w s - b ks w s| ≤ f ks w s + 2 * cost (peak s)) :
    |expectation keys a - expectation keys b| ≤
       expectation keys f + 2 * cost (tau u c S) := by
  unfold expectation
  apply avg
  intro ks positive
  apply avg
  intro w _
  apply (mean_abs_diff _ _ _).trans
  apply (mean_mono _ (fun s _ => bound ks positive w s)).trans
  rw [mean_add,mean_scale]
  exact add_le_add le_rfl (mul_le_mul_of_nonneg_left avgCost (by norm_num))

theorem average_gap (keys : PMF (Keys u PK SK)) (g d : ℕ) (ε : ℝ)
    (a b f : Keys u PK SK → Tape u c PK M C S K → (Slot u c → S) → ℝ)
    (bound : ∀ ks, keys ks ≠ 0 → ∀ w s, |a ks w s - b ks w s| ≤ f ks w s + 2 * price ε g d (peak s)) :
    |expectation keys a - expectation keys b| ≤
       expectation keys f + 2 * price ε g d (tau u c S) := by
  exact average_gap_of_price keys (price ε g d) (average_price ε g d) a b f bound

def cca (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (byKey : Bool) :=
  |expectation keys fun ks w salt =>
    A.margin P (pub ks) (sec ks) z salt w byKey| / 2

def collision (keys : PMF (Keys u PK SK)) :=
  mean keys fun ks => if Function.Injective (pub ks) then 0 else 1

theorem user_gap (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) :
    cca P keys z A false ≤ cca P keys z A.screen true + collision keys / 2 := by
  let a := fun ks w salt => A.margin P (pub ks) (sec ks) z salt w false
  let b := fun ks w salt => A.screen.margin P (pub ks) (sec ks) z salt w true
  have h : |expectation keys a - expectation keys b| ≤ collision keys := by
    unfold expectation collision
    apply (mean_abs_diff _ _ _).trans
    apply mean_mono
    intro ks _
    apply (mean_abs_diff _ _ _).trans
    apply le_trans _ (const_mean (flat (Tape u c PK M C S K)) _).le
    apply mean_mono
    intro w _
    apply (mean_abs_diff _ _ _).trans
    apply le_trans _ (const_mean (flat (Slot u c → S)) _).le
    exact mean_mono _ fun salt _ => A.screen_gap P (pub ks) (sec ks) z salt w
  change |expectation keys a|/2 ≤ |expectation keys b|/2 + collision keys / 2
  linarith only [(abs_sub_abs_le_abs_sub (expectation keys a) (expectation keys b)).trans h]

def auditTrial (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (z : R)
    (A : Adversary u c PK M R C S K Z) (w : Tape u c PK M C S K)
    (salt : Slot u c → S) (b : Bool) :=
  FFP.run P (pub ks) (sec ks) z
    (FFP.solver P.enc (pub ks) z salt w b (A.plan (pub ks)) [])
    (uniformTable (A.initial (pub ks)))

/-- C draws its own bit. Its objective is a success probability. -/
def findFailure (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) :=
  (expectation keys fun ks w salt =>
    auditTrial P ks z A w salt true + auditTrial P ks z A w salt false) / 2

def SolverBound (P : STU.Base PK SK C M R) (z : R)
    (A : Adversary u c PK M R C S K Z) (q e d : ℕ) : Prop :=
  ∀ pk (salt : Slot u c → S) w b, FFP.Within (FFP.solver P.enc pk z salt w b (A.plan pk) []) q e d

theorem solver_bound (P : STU.Base PK SK C M R) (z : R) (A : Adversary u c PK M R C S K Z)
    {g h d : ℕ} (cap : A.Bounded g h d) : SolverBound P z A (g+u*c) d d := by
  intro pk salt w b
  simpa only [Finset.card_univ,Slot,Fintype.card_prod,Fintype.card_fin] using
    FFP.solver_budget P.enc pk z salt w b (A.plan pk) [] Finset.univ g h d (cap pk)

end
end Frodo.Security.GHS5
