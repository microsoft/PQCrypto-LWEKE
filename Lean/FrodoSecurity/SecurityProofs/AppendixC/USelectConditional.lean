import SecurityProofs.AppendixC.UCandidateConditional
import SecurityProofs.AppendixC.UCandidateSelect
import SecurityProofs.AppendixC.UCandidateAverage

/-! Replace the distinguished row for an event that depends on its actual
decoding key. A selector scores the entire visible transcript, including
queries made before the challenge, against the target's private record. -/
namespace Frodo.Security.USelectConditional
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UKeyEmbed UCandidateRows
open UCandidateConditional UCandidateSelect UCandidateLog UCCAAverage UCandidateAverage DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype C] [Fintype K] [Nonempty K] [SelectableType K]

/-- Score an original completed transcript using its actual target's decoder. -/
def actual (P : STU.Base PK SK C M R) (g : M × S → R) (F : Address M C S → K)
    (cap : ℕ) (j : Fin u) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) : ℝ :=
  (probEvent (trace P g F ks (A fun i => (ks i).1) (Hist.empty : Hist u cap _) [])
    (recovered dummy (UCandidateMachine.decoder P g ks j) j)).toReal

/-- Conditional score before changing F, after replacing the target key and
resampling its fallback independently. -/
def original (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (x : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) : ℝ :=
  mean (fun fb : M => mean (fun F : Address M C S → K =>
    (probEvent (trace P g F (UKeyEmbed.replace ks j x fb) (A (publicKeys ks j x.1)) (Hist.empty : Hist u cap _) [])
      (recovered dummy (dec P g x) j)).toReal))

/-- Conditional score when the one-target simulator answers hash reads through
the actual target plaintext-check bits. -/
def selected (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (x : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) : ℝ :=
  mean (fun T : Table M (C×S) K =>
    (probEvent (rows (dec P g x) T (machine P g cap j x ks dummy A)) (recovered dummy (dec P g x) j)).toReal)

theorem point (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (x : PK × SK) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) (q : ℕ)
    (budget : Within knownCost (machine P g cap j x ks dummy A) q) :
    original P g cap j x ks dummy A ≤ selected P g cap j x ks dummy A + (q:ℝ)/Fintype.card M := by
  have h := bound_event (dec P g x) (machine P g cap j x ks dummy A) (recovered dummy (dec P g x) j) q budget
  have le := sub_le_iff_le_add'.mp (abs_le.mp h).2
  have eq : mean (fun fb => mean (fun F =>
      (probEvent (raw (dec P g x) fb F (machine P g cap j x ks dummy A)) (recovered dummy (dec P g x) j)).toReal)) =
      original P g cap j x ks dummy A := by
    apply congrArg mean; funext fb
    apply congrArg mean; funext F
    rw [raw_machine]
  exact eq.symm.trans_le le

/-- Mapping any event to a bit keeps its true mass. -/
theorem test_event (p : ProbComp X) (e : X → Prop) [DecidablePred e] :
    probOutput ((fun x => decide (e x)) <$> p) true = probEvent p e := by
  rw [← probEvent_eq_eq_probOutput,probEvent_map]
  simp [Function.comp_def]

private def score (P : STU.Base PK SK C M R) (g : M × S → R) (F : Address M C S → K)
    (cap : ℕ) (j : Fin u) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) : ProbComp Bool := by
  classical
  exact (fun z => decide (recovered dummy (UCandidateMachine.decoder P g ks j) j z)) <$>
    trace P g F ks (A fun i => (ks i).1) (Hist.empty : Hist u cap _) []

private theorem score_law (P : STU.Base PK SK C M R) (g : M × S → R) (F : Address M C S → K)
    (cap : ℕ) (j : Fin u) (ks : Keys u PK SK M) (dummy : M) (A : Attack u PK M S C R K) :
    (probOutput (score P g F cap j ks dummy A) true).toReal = actual P g F cap j ks dummy A := by
  unfold score actual
  rw [test_event]

variable [Fintype PK] [Fintype SK]

/-- Parent keys and the original target-dependent success predicate retain their
joint law after replacement. This uses the key-replacement theorem on the
scored experiment, allowing the event to depend on the external secret key. -/
theorem average (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (g : M × S → R)
    (cap : ℕ) (j : Fin u) (dummy : M) (A : Attack u PK M S C R K) :
    mean (fun F => expect (STEventTrace.keys (keyDraw P) u) (fun ks => actual P g F cap j ks dummy A)) =
      expect P.keygen (fun x => expect (STEventTrace.keys (keyDraw P) u) (fun ks => original P g cap j x ks dummy A)) := by
  let keyLaw := STEventTrace.keys (keyDraw P) u
  have one (F : Address M C S → K) :
      expect keyLaw (fun ks => actual P g F cap j ks dummy A) =
      expect P.keygen (fun x => expect keyLaw (fun ks => mean (fun fb : M => actual P g F cap j (UKeyEmbed.replace ks j x fb) dummy A))) := by
    have h := congrArg ENNReal.toReal (UKeyEmbed.replace_law P total j (fun ks => score P g F cap j ks dummy A) true).symm
    have drawMass (f : M → ProbComp Bool) : (probOutput (STU.draw M >>= f) true).toReal = mean (fun fb => (probOutput (f fb) true).toReal) :=
      UCCAAverage.uniform_mass f true
    simpa only [keyLaw,bind_mass (STEventTrace.keys (keyDraw P) u),bind_mass P.keygen,drawMass,score_law] using h
  change mean (fun F => expect keyLaw (fun ks => actual P g F cap j ks dummy A)) = _
  simp_rw [one]
  rw [mean_expect]
  apply congrArg (expect P.keygen); funext x
  rw [mean_expect]
  apply congrArg (expect keyLaw); funext ks
  rw [mean_comm]
  apply congrArg mean; funext fb
  apply congrArg mean; funext F
  simp only [actual,UCandidateMachine.decoder,replace_public,replace_self,dec]

/-- Fixed-G score using the genuine external and local key laws. -/
def keyScore (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (dummy : M) (A : Attack u PK M S C R K) :=
  expect P.keygen (fun x => expect (STEventTrace.keys (keyDraw P) u) (fun ks => selected P g cap j x ks dummy A))

private theorem add_expect [Fintype X] (p : ProbComp X) (ok : probFailure p = 0) (f : X → ℝ) (b : ℝ) :
    expect p (fun x => f x+b) = expect p f+b := by simpa only [one_mul] using expect_affine p ok f 1 b

theorem fixed_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (g : M × S → R)
    (cap : ℕ) (j : Fin u) (dummy : M) (A : Attack u PK M S C R K) (qF qD : ℕ)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    mean (fun F => expect (STEventTrace.keys (keyDraw P) u) (fun ks => actual P g F cap j ks dummy A)) ≤
      keyScore P g cap j dummy A + (UCandidateMachine.knownLimit u qF qD:ℝ)/Fintype.card M := by
  rw [average P total]
  let p := STEventTrace.keys (keyDraw P) u
  have ok : probFailure p = 0 := UTwoKeys.keys_total _ (keyDraw_total P total) _
  unfold keyScore
  rw [← add_expect P.keygen total]
  apply expect_le; intro x
  rw [← add_expect p ok]
  apply expect_le; intro ks
  have b := UCandidateMachine.known_budget P g j (UKeyEmbed.replace ks j x dummy) (A (publicKeys ks j x.1))
    (Hist.empty : Hist u cap _) [] qF qD (hf _) (hd _)
  exact point P g cap j x ks dummy A _ b

end
end Frodo.Security.USelectConditional
