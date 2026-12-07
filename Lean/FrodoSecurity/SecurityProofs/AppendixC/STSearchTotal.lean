import SecurityProofs.AppendixC.STEventIND

/-! A total Figure 3 search reduction. The wrapper returns false on
adversarial abort or an attempted excess challenge. It preserves the
probability of returning true separately in each left-or-right branch. -/
namespace Frodo.Security.STSearchTotal
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {I : Type} {G : OracleSpec I} {PK SK C M S R : Type}

/-- A capped wrapper for a Boolean IND adversary. The local count is advanced
only after a valid encryption query, in step with the actual Figure 3 game. -/
def finish (p : INDComp G u M C Bool) : Counter u cap → INDComp G u M C Bool :=
  p.construct' (fun b _ => pure b)
    (fun i x _ next st => match i,x,next with
      | .inl i,a,k =>
        OracleComp.lift (query (spec:=PublicOracles G ++ₒ cpaSpec u M C) (.inl i) a) >>= fun y => k y st
      | .inr (),(j,m₀,m₁),k =>
        if room : (st.entries j).length < cap then
          OracleComp.lift (query (spec:=PublicOracles G ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁)) >>=
            fun y => k y (st.record j () room)
        else pure false)
    (fun _ => pure false)

def guess (P : PKE G PK SK C M) (u cap : ℕ) (B : (Fin u → PK) → INDComp G u M C Bool)
    (b : Bool) : PublicComp G Bool := do
  let ks ← drawKeys P.keygen u
  let pk := fun j => (ks j).1
  decision P pk b (B pk) (Hist.empty : Counter u cap)

private theorem guess_eq (P : PKE G PK SK C M) (u cap : ℕ) (B : (Fin u → PK) → INDComp G u M C Bool) :
    Games.indCPA P u cap B = (do
      let b ← liftM (Games.uniform Bool)
      let g ← guess P u cap B b
      return g == b) := by
  simp only [Games.indCPA,guess,decision,bind_assoc,pure_bind]

variable [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

private abbrev evalAt (p : PublicComp (H M S R) Bool) (cache : (H M S R).QueryCache) :=
  closeAt p cache >>= fun z => pure z.1

private theorem prefix_congr {α : Type} (p : PublicComp (H M S R) α) (f g : α → PublicComp (H M S R) Bool)
    (eq : ∀ x cache, probOutput (evalAt (f x) cache) true = probOutput (evalAt (g x) cache) true)
    (cache : (H M S R).QueryCache) :
    probOutput (evalAt (p >>= f) cache) true = probOutput (evalAt (p >>= g) cache) true := by
  simp only [evalAt,close_bind,bind_assoc]
  simp only [evalAt] at eq
  simp only [probOutput_bind_eq_tsum] at eq ⊢
  simp only [eq]

private theorem accepted {Y : Type} (P : PKE (H M S R) PK SK Y M) (pub : Fin u → PK) (b : Bool)
    (A : INDComp (H M S R) u M Y Bool) (st : Counter u cap) (cache : (H M S R).QueryCache) :
    probOutput (evalAt (decision P pub b (finish A st) st) cache) true =
      probOutput (evalAt (decision P pub b A st) cache) true := by
  induction A using OracleComp.inductionOn generalizing st cache with
  | pure => rfl
  | failure =>
    change probOutput (evalAt (decision P pub b (pure false) st) cache) true = _
    simp [decision,play,evalAt,closeAt,StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · change probOutput (evalAt (decision P pub b (OracleComp.lift
        (query (spec:=PublicOracles (H M S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= _) st) cache) true =
        probOutput (evalAt (decision P pub b (OracleComp.lift
          (query (spec:=PublicOracles (H M S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= k) st) cache) true
      rw [decision_public,decision_public]
      exact prefix_congr _ _ _ (fun y ch => ih y st ch) _
    · obtain ⟨j,m₀,m₁⟩ := x
      change probOutput (evalAt (decision P pub b (if room : (st.entries j).length < cap then _
        else pure false) st) cache) true =
        probOutput (evalAt (decision P pub b (OracleComp.lift
          (query (spec:=PublicOracles (H M S R) ++ₒ cpaSpec u M Y) (.inr ()) (j,m₀,m₁)) >>= k) st) cache) true
      by_cases room : (st.entries j).length < cap
      · rw [dif_pos room,decision_challenge _ _ _ _ _ _ _ room,decision_challenge _ _ _ _ _ _ _ room]
        exact prefix_congr _ _ _ (fun y ch => ih y _ ch) _
      · rw [dif_neg room,decision_pure]
        unfold decision
        rw [SaltPostprocess.play_full _ _ _ _ _ _ _ room]
        simp [evalAt,closeAt,StateT.run_failure']

private theorem branch_accepted {Y : Type} (P : PKE (H M S R) PK SK Y M)
    (B : (Fin u → PK) → INDComp (H M S R) u M Y Bool) (b : Bool) :
    probOutput (runROM (guess P u cap (fun pk => finish (cap:=cap) (B pk) Hist.empty) b)) true =
      probOutput (runROM (guess P u cap B b)) true := by
  simp only [rom_eq,guess]
  exact prefix_congr _ _ _ (fun ks ch => accepted P _ b _ _ ch) _

private theorem branch_search {Y : Type} (P : PKE (H M S R) PK SK Y M)
    (A : (Fin u → PK) → OWBody (H M S R) u Y M) (dummy : M) (b : Bool) :
    guess P u cap (STChallenge.reduction (cap:=cap) dummy A) b =
      STChallenge.branch (cap:=cap) P A dummy b := by
  classical
  simp only [guess,decision,STChallenge.reduction,STChallenge.branch,play_sample,compile_correct,
    bind_assoc,pure_bind]

private theorem legal_finish {Y : Type} (P : PKE (H M S R) PK SK Y M)
    (enc : ∀ pk m, Total (P.enc pk m)) (pub : Fin u → PK) (b : Bool)
    (A : INDComp (H M S R) u M Y Bool) (st : Counter u cap) :
    Total (decision P pub b (finish A st) st) := by
  induction A using OracleComp.inductionOn generalizing st with
  | pure x => rw [show finish (pure x) st = pure x from rfl,decision_pure]; exact total_pure _
  | failure => rw [show finish failure st = pure false from rfl,decision_pure]; exact total_pure _
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · change Total (decision P pub b (OracleComp.lift
        (query (spec:=PublicOracles (H M S R) ++ₒ cpaSpec u M Y) (.inl i) x) >>= _) st)
      rw [decision_public]
      apply total_bind
      · rcases i with n | ⟨⟩
        · exact total_coin (M:=M) (S:=S) (R:=R) (OracleComp.lift (query (spec:=unifSpec) n x))
            (probFailure_query (spec:=unifSpec) n x)
        · exact total_read x
      · exact fun y => ih y st
    · obtain ⟨j,m₀,m₁⟩ := x
      change Total (decision P pub b (if room : (st.entries j).length < cap then _ else pure false) st)
      split
      next room => rw [decision_challenge _ _ _ _ _ _ _ room]; exact total_bind _ _ (enc _ _) (fun y => ih y _)
      next => rw [decision_pure]; exact total_pure _

private def salted (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) (pk : Fin u → PK) :
    INDComp (H M S R) u M (C × S) Bool :=
  finish (STChallenge.reduction (cap:=cap) dummy (fun pub => compile P pub (A pub)) pk)
    (Hist.empty : Counter u cap)

def toBase (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :=
  SaltPostprocess.reduce cap (liftM (Games.uniform S) : PublicComp (H M S R) S) (salted P cap A dummy)

variable [Fintype R]

private theorem base_eq (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :
    Games.indCPA (scheme P S true) u cap (salted P cap A dummy) =
      Games.indCPA (basePKE P) u cap (toBase P cap A dummy) := by
  rw [fresh_eq,SaltPostprocess.indCPA_eq]
  rfl

/-- The actual Boolean IND-CPA experiment is complete for every original
adversary, including adversaries that abort or exceed their challenge cap. -/
theorem legal (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :
    probFailure (runROM (Games.indCPA (basePKE P) u cap (toBase P cap A dummy))) = 0 := by
  rw [← base_eq,guess_eq,rom_eq]
  have henc (pk : PK) (m : M) : Total ((scheme P S true).enc pk m) :=
    total_bind _ _ (total_coin _ (by simp [Games.uniform])) (fun _ =>
      total_bind _ _ (total_coin _ SelectableType.probFailure_selectElem) (fun _ => total_pure _))
  have hg (b : Bool) : Total (guess (scheme P S true) u cap (salted P cap A dummy) b) :=
    total_bind _ _ (total_keys P hk u) (fun _ => legal_finish _ henc _ b _ _)
  have all := total_bind (liftM (Games.uniform Bool) : PublicComp (H M S R) Bool)
    (fun b => guess (scheme P S true) u cap (salted P cap A dummy) b >>= fun g => pure (g == b))
    (total_coin _ (by simp [Games.uniform]))
    (fun b => total_bind _ _ (hg b) (fun _ => total_pure _))
  simp only [probFailure_bind_eq_tsum,probFailure_pure,mul_zero,tsum_zero,add_zero]
  exact all ∅


private theorem closed_guess {Y : Type} (P : PKE (H M S R) PK SK Y M) (u cap : ℕ)
    (B : (Fin u → PK) → INDComp (H M S R) u M Y Bool) :
    runROM (Games.indCPA P u cap B) = bitGame (fun b => runROM (guess P u cap B b)) := by
  rw [guess_eq]
  simp only [bitGame,rom_eq,close_bind,close_coin,close_pure,bind_assoc,pure_bind]

/-- Search for any adaptive Figure 6 attacker after public simulation of the
checks. The constructed base IND-CPA attacker is legal by total key generation. -/
theorem to_base_ind (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :
    Games.searchAdvantage (runROM (Games.owPCA (scheme P S false) u cap
      (fun pub => STFigure6.embed (compile P pub (A pub))))) ≤
      Games.indAdvantage (runROM (Games.indCPA (basePKE P) u cap (toBase P cap A dummy)))
        (legal P hk u cap A dummy) + (cap:ℝ)/Fintype.card M +
        (probOutput (UChallenge.touch (marked P u cap A)) true).toReal := by
  let Q := scheme P S true
  let T := fun pub => compile P pub (A pub)
  let F := fun b => runROM (guess Q u cap (salted P cap A dummy) b)
  have closed : runROM (Games.indCPA (basePKE P) u cap (toBase P cap A dummy)) = bitGame F := by
    rw [← base_eq]
    exact closed_guess ..
  have bit := bit_game_bound F (closed ▸ legal P hk u cap A dummy)
  have acc (b : Bool) : Games.searchAdvantage (F b) =
      Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) Q T dummy b)) := by
    unfold Games.searchAdvantage
    apply congrArg ENNReal.toReal
    rw [← branch_search]
    exact branch_accepted Q (STChallenge.reduction (cap:=cap) dummy T) b
  rw [acc,acc] at bit
  have real : Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) Q T dummy true)) =
      Games.searchAdvantage (runROM (Games.owPCA Q u cap (fun pub => STFigure6.embed (T pub)))) := by
    rw [STFigure6.figure6_game Q T dummy]
    exact congrArg ENNReal.toReal (STOnline.real_online Q T dummy true)
  rw [real] at bit
  have db := STChallenge.dummy_bound (cap:=cap) Q T dummy
  change Games.searchAdvantage _ ≤ _ at db
  have gap := coin_gap P u cap A
  dsimp only at gap
  have hs := (abs_le.mp gap).2
  change Games.searchAdvantage _ - Games.searchAdvantage (runROM (Games.owPCA Q u cap
    (fun pub => STFigure6.embed (T pub)))) ≤ _ at hs
  simp only [Games.indAdvantage_eq, ← closed] at bit
  simp only [Games.indAdvantage_eq]
  linarith

end
end Frodo.Security.STSearchTotal
