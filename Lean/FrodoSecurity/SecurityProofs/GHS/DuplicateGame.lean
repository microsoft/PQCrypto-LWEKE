import SecurityProofs.GHS.DuplicateTrials
import SecurityProofs.GHS.FailureRate

/-! The OW-PCA participant can recognize duplicate public keys before any
oracle call. In that branch it makes bounded independent KeyGen draws and
uses the first matching secret key to decrypt one challenge. -/
namespace Frodo.Security.GHS.Theorem8.Duplicate
open Games OracleComp OracleSpec UChallenge USimulation UCCAAverage DeferredSampling Extract
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000

variable {PK SK C M S R K : Type} {u : ℕ} [DecidableEq PK]

private def decrypt (P : STU.Base PK SK C M R) (dummy : M) (i : Fin u) (sk : SK) :
    OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) := do
  let ct ← OracleComp.lift (query (spec:=Theorem7.Source u PK M S C R) (.inr (.inl ())) i)
  return (i,(P.dec sk ct.1).getD dummy)

private def attempt (P : STU.Base PK SK C M R) (dummy : M) (i : Fin u) (pk : PK) (t : ℕ) :
    OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) :=
  Theorem7.draw (trials P.keygen pk t) fun z =>
    match z.1 with
    | some sk => decrypt P dummy i sk
    | none => pure (i,dummy)

variable [NeZero u]

def improve (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ) (B : Theorem7.Attack u PK M S C R) :
    Theorem7.Attack u PK M S C R := fun p =>
  if Function.Injective p then B p else attempt P dummy (target p) (p (target p)) t

/-- The duplicate branch uses private draws and at most one challenge. -/
private theorem duplicate_budget (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ)
    (B : Theorem7.Attack u PK M S C R) (p : Fin u → PK) (bad : ¬Function.Injective p)
    (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (free : ∀ n, w (.inl (.inl n)) = 0) (q : ℕ) (chal : w (.inr (.inl ())) ≤ q) :
    Within w (improve P dummy t B p) q := by
  rw [improve,ite_eq_right bad]
  unfold attempt
  apply Theorem7.draw_budget _ free
  intro z
  split
  · exact ⟨chal, fun _ => trivial⟩
  · trivial

theorem improve_few (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ)
    (B : Theorem7.Attack u PK M S C R) (p : Fin u → PK) (bad : ¬Function.Injective p) :
    Within (fun i => if i = .inr (.inl ()) then 1 else 0) (improve P dummy t B p) 1 :=
  duplicate_budget P dummy t B p bad _ (fun _ => rfl) 1 le_rfl

theorem improve_no_checks (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ)
    (B : Theorem7.Attack u PK M S C R) (p : Fin u → PK) (bad : ¬Function.Injective p) :
    Within pcoCost (improve P dummy t B p) 0 :=
  duplicate_budget P dummy t B p bad _ (fun _ => rfl) 0 le_rfl

theorem improve_no_reads (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ)
    (B : Theorem7.Attack u PK M S C R) (p : Fin u → PK) (bad : ¬Function.Injective p) :
    Within STEventTrace.hashCost (improve P dummy t B p) 0 :=
  duplicate_budget P dummy t B p bad _ (fun _ => rfl) 0 le_rfl

theorem improve_budget (P : STU.Base PK SK C M R) (dummy : M) (t : ℕ) (B : Theorem7.Attack u PK M S C R)
    (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (free : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
    (p : Fin u → PK) (q : ℕ) (h : Within w (B p) q) :
    Within w (improve P dummy t B p) q := by
  by_cases inj : Function.Injective p
  · rwa [improve,ite_eq_left inj]
  · exact duplicate_budget P dummy t B p inj w free q (chal.le.trans (Nat.zero_le _))

variable [DecidableEq C] [DecidableEq M] [DecidableEq S] [Fintype PK] [Fintype SK]
  [Fintype M] [Fintype S] [Fintype R] [Nonempty M] [Nonempty S] [Nonempty R]

def value (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (a : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) : ℝ :=
  mean fun g : M × S → PK → R =>
    (probOutput (fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks) a)
      (Hist.empty (limit:=cap)))) true).toReal

theorem value_le_one (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (a : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    value P cap ks a ≤ 1 := by
  refine (mean_le _ (fun _ => (1:ℝ)) ?_).trans_eq (mean_const _)
  intro g
  exact (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one

private theorem value_draw [Fintype X] (P : STU.Base PK SK C M R) (cap : ℕ)
    (ks : Fin u → PK × SK) (d : ProbComp X)
    (f : X → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    value P cap ks (Theorem7.draw d f) =
      expect d (fun k => value P cap ks (f k)) := by
  unfold value Extract.pub
  simp only [Theorem7.draw_fixed, bind_mass, mean_expect]

theorem value_pure (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (x : Fin u × M) :
    value P cap ks (pure x : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) = 0 := by
  unfold value
  have never (g : M × S → PK → R) :
      fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (pure x : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M))) (Hist.empty (limit:=cap))) = pure false := rfl
  simp only [never, probOutput_pure, Bool.true_eq_false, ite_false, ENNReal.toReal_zero, mean_const]

private theorem fixed_decrypt (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) (g : M × S → PK → R) :
    fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (decrypt P dummy i sk)) (Hist.empty (limit:=cap))) =
      (do let m ← Games.uniform M
          let s ← Games.uniform S
          let c := P.enc (ks i).1 m (g (m,s) (ks i).1)
          return decide ((P.dec sk c).getD dummy = m)) := by
  let h : Hist u cap M := Hist.empty
  have room : (h.entries i).length < cap := hc
  change fixed g (if good : (h.entries i).length < cap then do
    let m ← liftM (Games.uniform M)
    let s ← liftM (Games.uniform S)
    let row ← UChallenge.read (m,s)
    let c := P.enc (ks i).1 m (row (ks i).1)
    pure (decide ((P.dec sk c).getD dummy ∈ (h.record i m good).entries i))
    else failure) = _
  simp only [dite_eq_left room, fixed, simulateQ_bind, Function.comp_def,
    UChallengeGame.unif_forward, UChallenge.read, simulateQ_query,
    simulateQ_pure]
  congr 1
  funext m
  congr 1
  funext s
  simp [h,Hist.empty]
  rfl

def win (P : STU.Base PK SK C M R) (k : PK × SK) : ℝ :=
  1 - mean (fun m => (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal)

private theorem worst_le_win (P : STU.Base PK SK C M R) (k : PK × SK) :
    1 - (CorrectnessBudget.worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k).toReal ≤
      win P k := by
  let w := CorrectnessBudget.worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k
  have fin : w ≠ ⊤ := worstMessage_ne_top P k
  unfold win
  apply sub_le_sub_left
  refine le_trans ?_ (mean_const (X:=M) w.toReal).le
  apply mean_le
  intro m
  exact ENNReal.toReal_mono fin (Finset.le_sup (Finset.mem_univ m))

/-- The fresh secret key is only required to share the public key.
The challenge uses a uniform message and an independent coordinate of G. -/
private theorem value_decrypt (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (k : PK × SK) (eq : k.1 = (ks i).1) :
    win P k ≤ value P cap ks (decrypt (S:=S) P dummy i k.2) := by
  simp only [value, fixed_decrypt P cap hc, uniform_mass, ← eq]
  rw [mean_comm, win, sub_le_iff_le_add, ← mean_add]
  refine (mean_const (X:=M) 1).symm.trans_le ?_
  apply mean_le
  intro m
  rw [mean_comm, ← mean_add_const]
  refine (mean_const (X:=S) 1).symm.trans_le ?_
  apply mean_le
  intro s
  have loss : mean (fun g => UCCAError.error (tagged P) g k m s) =
      (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal := by
    rw [UCCAError.error_mean, loss_tagged]
  rw [← loss, ← mean_add]
  refine (mean_const (X:= M × S → PK → R) 1).symm.trans_le ?_
  apply mean_le
  intro g
  simp only [UCCAError.error,STU.st_correct_iff]
  simp only [tagged, STU.Base.enc, STU.Base.dec]
  by_cases e : P.decrypt k.2 (P.encrypt k.1 m (g (m,s) k.1)) = some m
  · simp [e,probOutput_pure]
  · simp [e]

private theorem value_attempt (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (hc : 0 < cap) (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (t : ℕ) :
    gain P.keygen (pub ks i) t (win P) ≤
      value P cap ks (attempt (S:=S) P dummy i (pub ks i) t) := by
  rw [attempt, value_draw, trials_gain _ total]
  apply UCandidateAverage.expect_le
  intro z
  cases h : z.1 with
  | none => simp [value_pure]
  | some sk => exact value_decrypt P cap hc ks dummy i (pub ks i,sk) rfl

variable [DecidableEq R] [SelectableType R]

theorem average (P : STU.Base PK SK C M R) (cap : ℕ) (B : Theorem7.Attack u PK M S C R) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) =
      expect (STEventTrace.keys P.keygen u) (fun ks => value P cap ks (B (pub ks))) := by
  let : SelectableType (PK → R) := STChallenge.finiteSampler _
  refine (Theorem7.game_law P cap B).trans ?_
  refine (MixedROM.runROM_as_mean
    (STSecret.game (tagged P) true u cap (Theorem7.encode B)) true).trans ?_
  simp only [STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw, bind_mass, mean_expect]
  rfl

private theorem improve_gain (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (hc : 0 < cap) (dummy : M) (t : ℕ) (B : Theorem7.Attack u PK M S C R)
    (stop : ∀ p, ¬Function.Injective p → B p = pure (0,dummy)) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        expect (STEventTrace.keys P.keygen u) (fun ks =>
          let p := pub ks
          if Function.Injective p then 0 else gain P.keygen (p (target p)) t (win P)) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (improve P dummy t B))) := by
  rw [average, average]
  simp only [expect, ← Finset.sum_add_distrib, ← mul_add]
  apply Finset.sum_le_sum
  intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  by_cases h : Function.Injective (pub ks)
  · simp [improve,h]
  · simp only [improve, ite_eq_right h, stop _ h, value_pure, zero_add]
    exact value_attempt P total cap hc ks dummy _ t

private theorem solver_stops [SelectableType K] (cap : ℕ) (dummy : M)
    (A : Attack u PK M S C R K) (p : Fin u → PK) (h : ¬Function.Injective p) :
    Extract.solver cap dummy (skip A) p = pure (0,dummy) := by
  simp only [Extract.solver,skip,ite_eq_right h]
  rfl

/-- On distinct lists use the simultaneous extractor. On duplicate lists
recover one message with a fresh matching secret key, paying only for
decryption error and the tail of a finite independent search. -/
theorem improve_skip [SelectableType K] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (hc : 0 < cap) (dummy : M) (t : ℕ) (A : Attack u PK M S C R K) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy (skip A)))) +
        (keyCollision P u - delta P total u - (u.choose 2:ℝ) / ((t:ℝ) + 1)) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap
        (improve P dummy t (Extract.solver cap dummy (skip A))))) := by
  refine le_trans ?_ (improve_gain P total cap hc dummy t _ (solver_stops cap dummy A))
  exact add_le_add le_rfl (gain_uniform P total u t (win P) (worst_le_win P))

/-- Charge the average decryption error only when the duplicate-key
branch runs. The distinct-key branch retains its own error budget. -/
theorem improve_stopped (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (hc : 0 < cap) (dummy : M) (t : ℕ) (B : Theorem7.Attack u PK M S C R)
    (stop : ∀ p, ¬Function.Injective p → B p = pure (0,dummy))
    (err : (Fin u → PK × SK) → ℝ)
    (h : ∀ ks j, mean (fun m => (AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks j) m).toReal) ≤ err ks) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        (keyCollision P u - expect (STEventTrace.keys P.keygen u)
          (fun ks => if Function.Injective (pub ks) then 0 else err ks) -
          (u.choose 2:ℝ) / ((t:ℝ) + 1)) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap
        (improve P dummy t B))) := by
  refine le_trans ?_ (improve_gain P total cap hc dummy t B stop)
  refine add_le_add le_rfl (gain_bound P total u t (win P) _ ?_ ?_)
  · intro ks
    split
    · exact le_rfl
    · refine le_trans ?_ (h ks 0)
      exact div_nonneg (Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg) (by positivity)
  · intro ks j dup
    rw [ite_eq_right dup]
    exact sub_le_sub_left (h ks j) _

theorem improve_disjoint [SelectableType K] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (hc : 0 < cap) (dummy : M) (t : ℕ) (A : Attack u PK M S C R K)
    (err : (Fin u → PK × SK) → ℝ)
    (h : ∀ ks j, mean (fun m => (AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks j) m).toReal) ≤ err ks) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy (skip A)))) +
        (keyCollision P u - expect (STEventTrace.keys P.keygen u)
          (fun ks => if Function.Injective (pub ks) then 0 else err ks) -
          (u.choose 2:ℝ) / ((t:ℝ) + 1)) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap
        (improve P dummy t (Extract.solver cap dummy (skip A))))) := by
  exact improve_stopped P total cap hc dummy t _ (solver_stops cap dummy A) err h

/-- The solver would otherwise stop without requesting any challenge on
duplicate lists, so even a truncated search cannot reduce success. -/
theorem improve_skip_mono [SelectableType K] (P : STU.Base PK SK C M R) (_total : probFailure P.keygen = 0)
    (cap : ℕ) (_hc : 0 < cap) (dummy : M) (t : ℕ) (A : Attack u PK M S C R K) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy (skip A)))) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap
        (improve P dummy t (Extract.solver cap dummy (skip A))))) := by
  rw [average, average]
  apply UCandidateAverage.expect_le
  intro ks
  unfold improve
  split
  · exact le_rfl
  · rename_i dup
    rw [solver_stops cap dummy A _ dup, value_pure]
    exact div_nonneg (Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg) (by positivity)

end
end Frodo.Security.GHS.Theorem8.Duplicate
