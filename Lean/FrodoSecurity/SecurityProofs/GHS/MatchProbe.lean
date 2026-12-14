import SecurityProofs.GHS.MatchScore

/-! A matched secret key allows one challenge to contribute to both
the plaintext recovery test and the address overlap test. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge UCCAAverage DeferredSampling STChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000

variable {PK SK C M S R : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype R] [Nonempty R] [SelectableType R]

/-- A one-challenge solver reads the hash at its guessed address before
returning the guess. The read is needed only for the overlap test. -/
def probeMatch (P : STU.Base PK SK C M R) (dummy : M) (pk : Fin u → PK) (i : Fin u) (sk : SK) :
    OracleComp (Source u PK M S C R) (Fin u × M) := do
  let ct ← OracleComp.lift (query (spec:=Source u PK M S C R) (.inr (.inl ())) i)
  let guess := (P.dec sk ct.1).getD dummy
  let _ ← OracleComp.lift (query (spec:=Source u PK M S C R) (.inl (.inr ())) ((pk i,guess),ct.2))
  return (i,guess)

theorem probe_cost (P : STU.Base PK SK C M R) (dummy : M) (pk : Fin u → PK)
    (i : Fin u) (sk : SK) :
    USimulation.Within jointCost (probeMatch (S:=S) P dummy pk i sk) 1 :=
  ⟨Nat.zero_le _, fun _ => ⟨le_rfl, fun _ => trivial⟩⟩

private def matchValue (P : STU.Base PK SK C M R) (dummy : M) (b : Bool) (k : PK × SK) : ℝ :=
  mean fun m => mean fun r =>
    if (P.dec k.2 (P.enc k.1 (if b then m else dummy) r)).getD dummy = m then (1:ℝ) else 0

private theorem win_match (P : STU.Base PK SK C M R) (dummy : M) (k : PK × SK) :
    Theorem8.Duplicate.win P k ≤ matchValue P dummy true k := by
  rw [Theorem8.Duplicate.win, matchValue, sub_le_iff_le_add, ← mean_add]
  refine (mean_const (X:=M) 1).symm.trans_le ?_
  apply mean_le
  intro m
  rw [AdaptivePCO.loss, ← mean_failure (fun r => P.dec k.2 (P.enc k.1 m r) = some m), ← mean_add]
  refine (mean_const (X:=R) 1).symm.trans_le ?_
  apply mean_le
  intro r
  by_cases h : P.dec k.2 (P.enc k.1 m r) = some m
  · simp [h]
  · simp only [ite_eq_right h]
    split_ifs <;> norm_num

private theorem dummy_match (P : STU.Base PK SK C M R) (dummy : M) (k : PK × SK) :
    matchValue P dummy false k = 1 / (Fintype.card M : ℝ) := by
  rw [matchValue, mean_comm]
  simp only [Bool.false_eq_true, ite_false]
  have singleton (x : M) : mean (fun m => if x = m then (1:ℝ) else 0) =
      1 / (Fintype.card M : ℝ) := by simp [mean]
  simp only [singleton, mean_const]

private theorem discard_read {D : Type} [DecidableEq D] (a : D) (b : Bool) :
    (probOutput (close (∅ : UChallenge.Cache D R) (read a >>= fun _ => pure b)) true).toReal =
      if b then 1 else 0 := by
  rw [close_miss _ _ rfl, uniform_then]
  cases b <;> simp [close, StateT.run'_eq, probOutput_pure]

private theorem score_eq (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) :
    score (S:=S) P cap ks (probeMatch P dummy (fun j => (ks j).1) i sk) =
      matchValue P dummy true ((ks i).1,sk) := by
  let h : Hist u cap M := Hist.empty
  have room : (h.entries i).length < cap := hc
  change (probOutput (close (∅ : UChallenge.Cache ((PK × M) × S) R)
    (if good : (h.entries i).length < cap then do
      let m ← liftM (Games.uniform M)
      let s ← liftM (Games.uniform S)
      let r ← liftM ($ᵗ R)
      let guess := (P.dec sk (P.enc (ks i).1 m r)).getD dummy
      let _ ← read (((ks i).1,guess),s)
      pure (decide (guess ∈ (h.record i m good).entries i))
    else failure)) true).toReal = _
  simp only [dite_eq_left room, close_draw, uniform_mass, uniform_then, discard_read]
  simp [h, Hist.empty, matchValue]

private theorem hit_eq (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) (b : Bool) :
    hit (S:=S) P cap ks dummy b (probeMatch P dummy (fun j => (ks j).1) i sk) =
      matchValue P dummy b ((ks i).1,sk) := by
  let ctr : Counter u cap := Hist.empty
  have room : (ctr.entries i).length < cap := hc
  let pk := fun j => (ks j).1
  change (probOutput (close (∅ : UChallenge.Cache ((PK × M) × S) R)
    (if (ctr.entries i).length < cap then do
      let a ← drawAddress pk i
      if a ∈ (∅ : Finset ((PK × M) × S)) ∨ a ∈ (∅ : Finset ((PK × M) × S)) then pure true else do
        let c ← (basePKE (S:=S) P).enc (pk i) (if b then a.1.2 else dummy)
        let addr := ((pk i,(P.dec sk c).getD dummy),a.2)
        if addr ∈ insert a (∅ : Finset ((PK × M) × S)) then pure true else do
          let _ ← read addr
          pure false
    else pure false)) true).toReal = _
  simp only [ite_eq_left room, drawAddress, basePKE, Games.PKE.enc, bind_assoc, pure_bind,
    Finset.notMem_empty, or_self, ite_false, close_draw, uniform_mass, uniform_then,
    Finset.mem_insert, or_false, Prod.mk.injEq, true_and, and_true]
  unfold matchValue
  apply congrArg mean
  funext m
  refine Eq.trans ?_ (mean_const (X:=S) _)
  apply congrArg mean
  funext s
  apply congrArg mean
  funext r
  dsimp only [pk]
  generalize (if b = true then m else dummy) = x
  split
  · simp [close, StateT.run'_eq]
  · rw [discard_read]
    simp

theorem probe_score (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) :
    Theorem8.Duplicate.win P ((ks i).1,sk) ≤
      score (S:=S) P cap ks (probeMatch P dummy (fun j => (ks j).1) i sk) :=
  (win_match P dummy _).trans_eq (score_eq P cap hc ks dummy i sk).symm

theorem probe_hit (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) :
    Theorem8.Duplicate.win P ((ks i).1,sk) ≤
      hit (S:=S) P cap ks dummy true (probeMatch P dummy (fun j => (ks j).1) i sk) :=
  (win_match P dummy _).trans_eq (hit_eq P cap hc ks dummy i sk true).symm

theorem probe_dummy (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (i : Fin u) (sk : SK) :
    hit (S:=S) P cap ks dummy false (probeMatch P dummy (fun j => (ks j).1) i sk) ≤
      1 / (Fintype.card M : ℝ) :=
  ((hit_eq P cap hc ks dummy i sk false).trans (dummy_match P dummy _)).le

end
end Frodo.Security.GHS.Theorem7
