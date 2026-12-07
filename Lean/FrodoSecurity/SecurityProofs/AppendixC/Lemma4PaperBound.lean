import SecurityProofs.AppendixC.Lemma4

/-! A one-user Figure 6 program can run in any designated row of the
multi-user game, preserving its score and its plaintext-check budget.
This lets the two reductions for Figure 8 use the paper's single OW witness. -/
namespace Frodo.Security.Lemma4
open OracleSpec OracleComp Games USimulation STCoinReplace UChallengeGame
open Lemma4Reduction Lemma4MultiUser UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type}

/-- Forward the one-user program to row j, enforcing its original challenge cap. -/
private def inRow (j : Fin u) (a : OracleComp (Full 1 M S C R) (Fin 1 × M)) :
    ℕ → OracleComp (Full u M S C R) (Fin u × M) :=
  a.construct' (fun z _ => pure (j,z.2)) (fun i x _ next left => match i,x,next with
    | .inl i,x,k => OracleComp.lift (query (spec:=Full u M S C R) (.inl i) x) >>= fun y => k y left
    | .inr (.inl ()),_,k => if left = 0 then failure else
        OracleComp.lift (query (spec:=Full u M S C R) (.inr (.inl ())) j) >>= fun y => k y (left-1)
    | .inr (.inr ()),(_,m,ct),k =>
        OracleComp.lift (query (spec:=Full u M S C R) (.inr (.inr ())) (j,m,ct)) >>= fun y => k y left)
    (fun _ => failure)

private theorem inRow_budget (j : Fin u) (a : OracleComp (Full 1 M S C R) (Fin 1 × M))
    (n left : ℕ) (h : Within pcoCost a n) : Within pcoCost (inRow j a left) n := by
  induction a using OracleComp.inductionOn generalizing n left with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := h
    rcases i with i | (⟨⟩ | ⟨⟩)
    · exact ⟨hq,fun y => ih y _ left (hk y)⟩
    · by_cases zero : left=0
      · subst left; trivial
      · change Within pcoCost (if left=0 then failure else _ >>= _) n
        rw [if_neg zero]
        exact ⟨hq,fun y => ih y _ _ (hk y)⟩
    · rcases x with ⟨_,m,ct⟩
      exact ⟨hq,fun y => ih y _ left (hk y)⟩

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

private theorem play_inRow (P : STU.Base PK SK C M R) (j : Fin u) (ks : Fin u → PK × SK)
    (a : OracleComp (Full 1 M S C R) (Fin 1 × M)) {small large : ℕ} (cap : small ≤ large)
    (h₁ : Hist 1 small M) (h : Hist u large M) (sync : h.entries j = h₁.entries 0) :
    STSecret.play P true ks (inRow j a (small-(h₁.entries 0).length)) h =
    STSecret.play P true (fun _ => ks j) a h₁ := by
  induction a using OracleComp.inductionOn generalizing h₁ h with
  | pure x =>
    have eq : x.1 = 0 := Subsingleton.elim _ _
    change pure (decide (x.2 ∈ h.entries j)) = pure (decide (x.2 ∈ h₁.entries x.1))
    rw [sync,eq]
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with i | (⟨⟩ | ⟨⟩)
    · exact congrArg (_ >>= ·) (funext (fun y => ih y h₁ h sync))
    · change Fin 1 at x
      have ex : x = (0 : Fin 1) := Subsingleton.elim _ _
      subst x
      by_cases room : (h₁.entries 0).length < small
      · have r : (h.entries j).length < large := sync ▸ room.trans_le cap
        have nz : small-(h₁.entries 0).length ≠ 0 := by omega
        change STSecret.play _ _ _ (if small - (h₁.entries 0).length = 0 then failure else _ >>= _) _ = (if w : (h₁.entries 0).length < small then _ else failure)
        rw [if_neg nz,dif_pos room]
        change (if w : (h.entries j).length < large then _ else failure) = _
        rw [dif_pos r]
        congr 1; funext m; congr 1; funext s; congr 1; funext coins
        have b := ih (P.enc (ks j).1 m coins,s) (h₁.record 0 m room) (h.record j m r) (by simp [sync])
        simp only [Hist.record_self, List.length_cons, Nat.sub_sub] at b ⊢
        exact b
      · have z : small-(h₁.entries 0).length = 0 := by omega
        change STSecret.play _ _ _ (if small - (h₁.entries 0).length = 0 then failure else _ >>= _) _ = (if w : (h₁.entries 0).length < small then _ else failure)
        rw [if_pos z,dif_neg room]; rfl
    · rcases x with ⟨i,m,c,s⟩
      apply congrArg (UChallenge.read (m,s) >>= ·); funext v
      exact ih _ h₁ h sync

/-- A single real key among u independent keys has the same marginal law.
Unused rows are never queried. -/
private theorem inRow_score (P : STU.Base PK SK C M R) (total : probFailure P.keygen=0)
    (j : Fin u) (small cap : ℕ) (enough : small ≤ cap) (B : Lemma2.Attacker 1 PK M S C R) :
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap
      (fun pk => STSecret.withG (inRow j (B (fun _ => pk j)) small)))) = ow (K:=K) P small B := by
  unfold ow
  rw [STSecret.game_secret,STSecret.game_secret]
  unfold searchAdvantage
  change (probOutput (UChallenge.close ∅ _) true).toReal = (probOutput (UChallenge.close ∅ _) true).toReal
  simp only [STSecret.game,STEventTrace.lift_keys,UChallenge.close_draw]
  let f := fun (x : PK × SK) => UChallenge.close ∅
    (STSecret.play P true (fun _ : Fin 1 => x) (B (fun _ => x.1)) (Hist.empty : Hist 1 small M))
  have eq : ∀ ks : Fin u → PK × SK, STSecret.play P true ks
      (inRow j (B (fun _ => (ks j).1)) small) (Hist.empty : Hist u cap M) =
      STSecret.play P true (fun _ : Fin 1 => ks j) (B (fun _ => (ks j).1)) (Hist.empty : Hist 1 small M) := by
    intro ks
    simpa [Hist.empty] using play_inRow P j ks (B (fun _ => (ks j).1)) enough Hist.empty Hist.empty rfl
  simp only [eq]
  have one (ks : Fin 1 → PK × SK) : ks = fun _ => ks 0 := by
    funext i; exact congrArg ks (Subsingleton.elim i 0)
  have single (ks : Fin 1 → PK × SK) :
      UChallenge.close ∅ (STSecret.play P true ks (B (fun i => (ks i).1)) (Hist.empty : Hist 1 small M)) = f (ks 0) := by
    conv_lhs => rw [one ks]
  simp only [single]
  apply congrArg ENNReal.toReal
  exact (UTwoKeys.single_law P.keygen total j f true).trans (UTwoKeys.single_law P.keygen total (0:Fin 1) f true).symm

private def onOutcome (n : ℕ) (a b : Lemma2.Attacker u PK M S C R) (i : Fin (n+1)) :=
  if i=0 then a else b

private def chooseSolver (n : ℕ) (a b : Lemma2.Attacker u PK M S C R) : Lemma2.Attacker u PK M S C R :=
  fun pk => OracleComp.lift (query (spec:=Full u M S C R) (.inl (.inl n)) ()) >>= fun i =>
    onOutcome n a b i pk

private def owScore (P : STU.Base PK SK C M R) (cap : ℕ) (a : Lemma2.Attacker u PK M S C R) : ℝ :=
  searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (a pk))))

/-- One private uniform draw chooses the first solver on one of n+1 outcomes. -/
private theorem choose_score (P : STU.Base PK SK C M R) (cap n : ℕ)
    (a b : Lemma2.Attacker u PK M S C R) :
    ((n : ℝ) + 1) * owScore (K:=K) P cap (chooseSolver n a b) =
      owScore (K:=K) P cap a + (n : ℝ) * owScore (K:=K) P cap b := by
  let d := STEventTrace.keys P.keygen u
  let f (A : Lemma2.Attacker u PK M S C R) (ks : Fin u → PK × SK) := UChallenge.close ∅
    (STSecret.play P true ks (A (fun j => (ks j).1)) (Hist.empty : Hist u cap M))
  have law (A : Lemma2.Attacker u PK M S C R) :
      owScore (K:=K) P cap A = (probOutput (d >>= f A) true).toReal := by
    unfold owScore
    rw [STSecret.game_secret]
    unfold searchAdvantage
    change (probOutput (UChallenge.close ∅ _) true).toReal = _
    simp only [STSecret.game,STEventTrace.lift_keys,UChallenge.close_draw]; rfl
  have localLaw (ks : Fin u → PK × SK) : f (chooseSolver n a b) ks =
      (uniformFin n >>= fun i => f (onOutcome n a b i) ks) := by
    change UChallenge.close ∅ ((liftM (uniformFin n) : PublicComp (STCoinReplace.H M S R) _) >>=
        _) = _
    rw [UChallenge.close_draw]
    rfl
  simp only [law]
  rw [funext localLaw]
  rw [STChance.output_comm d (uniformFin n) (fun ks i => f (onOutcome n a b i) ks) true]
  rw [UCCAAverage.bind_mass]
  unfold UCCAAverage.expect
  simp only [probOutput_uniformFin,ENNReal.toReal_inv,ENNReal.toReal_add (ENNReal.natCast_ne_top _) ENNReal.one_ne_top,
    ENNReal.toReal_natCast,ENNReal.toReal_one,← Finset.mul_sum]
  rw [Fin.sum_univ_succ]
  simp only [onOutcome,if_true,Fin.succ_ne_zero,if_false,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul]
  field_simp

/-- The corrected Lemma 4 with a single explicit randomized witness in the
printed u-user, cap-challenge Figure 6 game. -/
theorem exists_multiuser_owPCA {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qF qD : ℕ) (hc : 0 < cap)
    (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let N := u * cap
    ∃ B : Lemma2.Attacker u PK M S C R,
      (∀ pub, Within pcoCost (B pub) p) ∧
      indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
        ((u + cap*u*(u-1) : ℕ) : ℝ) *
          searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (B pk)))) +
        ((u*p : ℕ) : ℝ) / Fintype.card M + (N : ℝ) * (STSecret.oneKeyFailure P total).toReal +
        guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  dsimp only
  let j : Fin u := 0
  let sel := USelectLazy.solver P cap dummy A
  let pair := pairSolver (S:=S) P
  let liftB (m : ℕ) (B : Lemma2.Attacker 1 PK M S C R) : Lemma2.Attacker u PK M S C R :=
    fun pk => inRow j (B (fun _ => pk j)) m
  let score (B : Lemma2.Attacker u PK M S C R) :=
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (B pk))))
  have selScore : score (liftB cap sel) = ow (K:=K) P cap sel := inRow_score P total j _ _ le_rfl sel
  have pairScore : score (liftB 1 pair) = ow (K:=K) P 1 pair := inRow_score P total j _ _ hc pair
  let n := cap*(u-1)
  let B := chooseSolver n (liftB cap sel) (liftB 1 pair)
  refine ⟨B, fun pk => ?_, ?_⟩
  · change Within pcoCost (OracleComp.lift (query (spec:=Full u M S C R) (.inl (.inl n)) ()) >>= _) _
    refine ⟨Nat.zero_le _,fun i => ?_⟩
    change Within pcoCost (onOutcome n (liftB cap sel) (liftB 1 pair) i pk) _
    unfold onOutcome
    split
    · exact inRow_budget j _ _ cap (USelectLazy.solver_p_budget P cap dummy A (fun _ => pk j) qF qD hf hd)
    · exact (inRow_budget j _ 0 1 (pairSolver_budget P (fun _ => pk j)).2.1).mono (Nat.zero_le _)
  · have weighted := choose_score (K:=K) P cap n (liftB cap sel) (liftB 1 pair)
    change ((n : ℝ)+1) * score B = score (liftB cap sel) + (n : ℝ) * score (liftB 1 pair) at weighted
    rw [selScore,pairScore] at weighted
    apply (multiuser_to_owPCA P total cap qF qD dummy A hf hd ok).trans_eq
    apply congrArg (· + _); apply congrArg (· + _); apply congrArg (· + _)
    change (u : ℝ)*ow (K:=K) P cap sel + ((cap*u*(u-1) : ℕ) : ℝ)*ow (K:=K) P 1 pair =
      ((u+cap*u*(u-1) : ℕ) : ℝ)*score B
    dsimp [n] at weighted
    push_cast at weighted ⊢
    linear_combination -(u : ℝ)*weighted

/-- In the single-key, single-challenge application, the printed constants
suffice if the earlier-decapsulation allowance fits in one guessing term. -/
theorem one_challenge_printed (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (qF qD : ℕ) (dummy : M) (A : Attack 1 PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) 1 1 A)) = 0)
    (queries : qD ≤ qF * Fintype.card S) :
    ∃ B : Lemma2.Attacker 1 PK M S C R, (∀ pub, Within pcoCost (B pub) qF) ∧
      indAdvantage (runROM (indCCA (STU.u (STU.st P)) 1 1 A)) ok ≤
        2 * (qF : ℝ) / Fintype.card M + 2 * (STSecret.oneKeyFailure P total).toReal +
          2 * ow (K:=K) P 1 B := by
  let B := USelectLazy.solver P 1 dummy A
  refine ⟨B,fun pk => ?_,?_⟩
  · simpa [UCandidateMachine.knownLimit] using USelectLazy.solver_p_budget P 1 dummy A pk qF qD hf hd
  · have h := one_user_adaptive P total 1 qF qD dummy A hf hd ok
    have hs : (0 : ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
    have hm : (0 : ℝ) < Fintype.card M := by exact_mod_cast Fintype.card_pos
    have hit : (qD : ℝ) / ((Fintype.card M : ℝ) * Fintype.card S) ≤ (qF : ℝ) / Fintype.card M := by
      rw [div_mul_eq_div_div,div_le_iff₀ hs,div_mul_eq_mul_div,div_le_div_iff_of_pos_right hm]
      exact_mod_cast queries
    norm_num only [Nat.choose_eq_zero_of_lt (by decide : 1 < 2),Nat.cast_one,Nat.cast_zero,
      one_mul,add_zero] at h
    have posOW : 0 ≤ ow (K:=K) P 1 B := ENNReal.toReal_nonneg
    change _ ≤ ow (K:=K) P 1 B + _ + _ + _ at h
    rw [mul_div_assoc]
    linarith [ENNReal.toReal_nonneg (a:=STSecret.oneKeyFailure P total)]

end
end Frodo.Security.Lemma4
