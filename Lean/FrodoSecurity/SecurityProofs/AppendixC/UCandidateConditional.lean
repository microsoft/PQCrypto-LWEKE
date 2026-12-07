import SecurityProofs.AppendixC.UCandidateMachine
import SecurityProofs.AppendixC.UKeyEmbed
import SecurityProofs.AppendixC.UCandidateLottery

/-! Per-target transcript comparison, conditional on the external key, the
locally generated rows and the shared coin-derivation table. -/
namespace Frodo.Security.UCandidateConditional
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UKeyEmbed
open UCandidateLog UCandidateMachine UCandidateRows DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K : Type}
  [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype C] [Fintype K] [Nonempty K]
  [SelectableType K]

abbrev Attack (u : ℕ) (PK M S C R K : Type) := (Fin u → PK) → OracleComp (Source u M S C R K) Bool

/-- Real-table probability of a visible candidate for user j. Only the
target fallback and global F table are averaged here. -/
def original (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (ext : PK × SK) (ks : Keys u PK SK M) (A : Attack u PK M S C R K) : ℝ :=
  mean (fun fb : M => mean (fun F : Address M C S → K =>
    (probEvent (UCandidateLog.trace P g F (UKeyEmbed.replace ks j ext fb) (A (publicKeys ks j ext.1))
      (Hist.empty : Hist u cap _) []) (found j)).toReal))

def machine (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (ext : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) :=
  run P g j (UKeyEmbed.replace ks j ext dummy) (A (publicKeys ks j ext.1)) (Hist.empty : Hist u cap _) []

def dec (P : STU.Base PK SK C M R) (g : M × S → R) (ext : PK × SK) :=
  STU.checked P (fun m s => g (m,s)) ext.1 ext.2

/-- Replacing the target's fallback by a fixed dummy leaves its observable
program unchanged. The true value is used solely by the raw hidden reader. -/
theorem raw_machine (P : STU.Base PK SK C M R) (g : M × S → R) (F : Address M C S → K)
    (cap : ℕ) (j : Fin u) (ext : PK × SK) (ks : Keys u PK SK M) (dummy fb : M) (A : Attack u PK M S C R K) :
    raw (dec P g ext) fb F (machine P g cap j ext ks dummy A) =
    UCandidateLog.trace P g F (UKeyEmbed.replace ks j ext fb) (A (publicKeys ks j ext.1)) (Hist.empty : Hist u cap _) [] := by
  have pub : (fun i => (UKeyEmbed.replace ks j ext dummy i).1) =
      (fun i => (UKeyEmbed.replace ks j ext fb i).1) := by rw [replace_public,replace_public]
  have other (i : Fin u) (ne : i ≠ j) : UKeyEmbed.replace ks j ext dummy i = UKeyEmbed.replace ks j ext fb i := by
    rw [replace_other _ _ _ _ _ ne,replace_other _ _ _ _ _ ne]
  unfold machine
  rw [run_congr P g j _ _ (congrFun pub) other]
  have h := raw_run P g F j (UKeyEmbed.replace ks j ext fb) (A (publicKeys ks j ext.1))
    (Hist.empty : Hist u cap _) []
  simpa only [decoder,replace_self,dec] using h

/-- The conditional transcript gap costs one guess per explicit F or non-target
decapsulation query. This includes F queries issued before a matching challenge. -/
theorem point (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (ext : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) (qF qD : ℕ)
    (hf : Within UQueryExtraction.fCost (A (publicKeys ks j ext.1)) qF)
    (hd : Within UQueryExtraction.dCost (A (publicKeys ks j ext.1)) qD) :
    original P g cap j ext ks A ≤ mean (fun T : Table M (C × S) K =>
      (probEvent (rows (dec P g ext) T (machine P g cap j ext ks dummy A)) (found j)).toReal) +
      ((qF+qD : ℕ) : ℝ)/Fintype.card M := by
  have budget := run_budget P g j (UKeyEmbed.replace ks j ext dummy) (A (publicKeys ks j ext.1))
      (Hist.empty : Hist u cap _) [] qF qD hf hd
  have h := bound_event (dec P g ext) (machine P g cap j ext ks dummy A) (found j) (qF+qD) budget
  have h' := (sub_le_iff_le_add'.mp (abs_le.mp h).2)
  have heq : mean (fun fb => mean (fun F =>
      (probEvent (raw (dec P g ext) fb F (machine P g cap j ext ks dummy A)) (found j)).toReal)) = original P g cap j ext ks A := by
    apply congrArg mean; funext fb
    apply congrArg mean; funext F
    rw [raw_machine]
  exact heq.symm.trans_le h'

/-- The guessed explicit F query is evaluated against the target's actual
record of challenge messages. The multiplier is the F budget alone. -/
def success (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (ext : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) (qF : ℕ) [NeZero qF] : ℝ :=
  mean (fun T : Table M (C × S) K => (probOutput
    (rows (dec P g ext) T (machine P g cap j ext ks dummy A) >>= UCandidateLottery.test (q:=qF) j dummy) true).toReal)

theorem point_lottery (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (ext : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) (qF qD : ℕ) [NeZero qF]
    (hf : Within UQueryExtraction.fCost (A (publicKeys ks j ext.1)) qF)
    (hd : Within UQueryExtraction.dCost (A (publicKeys ks j ext.1)) qD) :
    original P g cap j ext ks A ≤ (qF:ℝ)*success P g cap j ext ks dummy A qF + ((qF+qD:ℕ):ℝ)/Fintype.card M := by
  apply (point P g cap j ext ks dummy A qF qD hf hd).trans
  apply add_le_add_left
  let f := fun T : Table M (C × S) K => (probOutput
    (rows (dec P g ext) T (machine P g cap j ext ks dummy A) >>= UCandidateLottery.test (q:=qF) j dummy) true).toReal
  calc
    _ ≤ mean (fun T => (qF:ℝ)*f T) := by
      apply mean_le; intro T
      have law := UCandidateLottery.bound P g j (UKeyEmbed.replace ks j ext dummy) (A (publicKeys ks j ext.1)) cap
        (dec P g ext) T qF dummy hf
      exact law
    _ = _ := by change (∑ T, (qF:ℝ)*f T)/_ = (qF:ℝ)*((∑ T, f T)/_); rw [← Finset.mul_sum,mul_div_assoc]

end
end Frodo.Security.UCandidateConditional
