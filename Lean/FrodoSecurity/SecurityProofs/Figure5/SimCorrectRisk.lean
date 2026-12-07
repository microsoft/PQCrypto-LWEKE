import SecurityProofs.Figure5.SimCorrect
import SecurityProofs.Figure5.DecodeRow
import SecurityProofs.Figure5.DecapGuessProfile

/-! A fixed keypair contributes its own maximum failure probability over
messages. Averaging the resulting adaptive bound over the actual key
generator gives Definition 8 at one user. -/
namespace Frodo.Security.Figure5SimCorrect
open OracleComp OracleSpec Games DeferredSampling USimulation CorrectnessBudget
open Frodo.KEM (Profile)
open Figure5Profile (Field Seed Pub)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS X : Type} [Fintype R] [Nonempty R] [Fintype M] [Nonempty M]

/-- Only a well-formed address can supply a candidate to public decapsulation. -/
def badRow (P : ExplicitPKE PK SK C M R) (keys : PK×SK) (msg : List Bool → Option M)
    (a : List Bool) (r : R) : Prop :=
  ∃ m, msg a = some m ∧ P.decrypt keys.2 (P.encrypt keys.1 m r) ≠ m

def keyRisk (P : ExplicitPKE PK SK C M R) (keys : PK×SK) : ℝ≥0∞ :=
  worstMessage (AdaptivePCO.loss (STU.ofFrodo P) (PMF.uniformOfFintype R)) keys

theorem risk_finite (P : ExplicitPKE PK SK C M R) (keys : PK×SK) : keyRisk P keys ≠ ⊤ := by
  apply ne_top_of_le_ne_top ENNReal.one_ne_top
  apply Finset.sup_le
  intro m _
  calc
    _ ≤ ∑' r : R, PMF.uniformOfFintype R r := ENNReal.tsum_le_tsum (fun r => by split <;> simp)
    _ = 1 := (PMF.uniformOfFintype R).tsum_coe

theorem risk_bound (P : ExplicitPKE PK SK C M R) (keys : PK×SK) (msg : List Bool → Option M) (a : List Bool) :
    DeferredSampling.mean (fun r => if badRow P keys msg a r then (1:ℝ) else 0) ≤ (keyRisk P keys).toReal := by
  cases e : msg a with
  | none => simp [badRow,e]
  | some m =>
    have point := ENNReal.toReal_mono (risk_finite P keys)
      (Finset.le_sup (f:=fun t => AdaptivePCO.loss (STU.ofFrodo P) (PMF.uniformOfFintype R) keys t) (Finset.mem_univ m))
    apply le_trans _ point
    simp only [badRow,e,Option.some.injEq,exists_eq_left']
    unfold AdaptivePCO.loss STU.ofFrodo DeferredSampling.mean
    rw [tsum_fintype,ENNReal.toReal_sum (fun r _ => by split <;> simp)]
    rw [Finset.sum_div]
    apply le_of_eq
    apply Finset.sum_congr rfl
    intro r _
    by_cases good : P.decrypt keys.2 (P.encrypt keys.1 m r) = m <;>
      simp [STU.Base.enc,STU.Base.dec,good,PMF.uniformOfFintype_apply,div_eq_mul_inv]

variable [Fintype K] [Nonempty K] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

theorem watch_key (P : ExplicitPKE PK SK C M R) (keys : PK×SK) (msg : List Bool → Option M)
    (a : Alg D R K SS X) (q : ℕ) (h : Within cost a q) :
    probOutput (runROM (watch (badRow P keys msg) a)) true ≤ (q:ℝ≥0∞)*keyRisk P keys := by
  apply (ENNReal.toReal_le_toReal probOutput_ne_top (ENNReal.mul_ne_top (by simp) (risk_finite P keys))).mp
  rw [ENNReal.toReal_mul,ENNReal.toReal_natCast]
  exact watch_bound (badRow P keys msg) _ ENNReal.toReal_nonneg (risk_bound P keys msg) a ∅
    (by intro a v h; cases h) q h

variable [Fintype PK] [Fintype SK]

/-- The adaptive program may even see the whole honest keypair; only its
pathwise G₂ budget is used. All public tables start empty and persist. -/
theorem average (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (msg : List Bool → Option M) (alg : PK×SK → Alg D R K SS X) (q : ℕ)
    (h : ∀ ks, Within cost (alg ks) q) :
    probOutput (P.keygen >>= fun ks => runROM (watch (badRow P ks msg) (alg ks))) true ≤
      (q:ℝ≥0∞)*STSecret.oneKeyFailure (STU.ofFrodo P) total := by
  rw [probOutput_bind_eq_tsum,tsum_fintype]
  calc
    _ ≤ ∑ ks, probOutput P.keygen ks * ((q:ℝ≥0∞)*keyRisk P ks) :=
      Finset.sum_le_sum fun ks _ => mul_le_mul_left' (watch_key P ks msg (alg ks) q (h ks)) _
    _ = _ := by
      unfold STSecret.oneKeyFailure CorrectnessBudget.mean STSecret.keyLaw keyRisk
      rw [Finset.mul_sum]; apply Finset.sum_congr rfl
      intro ks _
      simp [PMF.ofFintype_apply,STU.ofFrodo,mul_left_comm]

def message (p : Profile) (a : List Bool) : Option (Field p) :=
  (Figure5DecodeRow.decode p a).map fun row => row.2.1

@[simp] theorem message_addr (p : Profile) (d m : Field p) (s : Figure5Profile.Salt p) :
    message p (Figure5Public.addr (Figure5Profile.wire p) m s d) = some m := by simp [message]

end
end Frodo.Security.Figure5SimCorrect
