import SecurityProofs.GHS.PointLaw
import SecurityProofs.GHS.GuessAverage
import SecurityProofs.AppendixC.UTwoKeys
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UQueryExtraction

/-! A bounded list of plaintext checks against one challenge provides a
baseline OW-PCA success probability for every multi-user game. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp OracleSpec UChallenge UChallengeGame USimulation UCCAAverage DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

variable {PK SK C M S R : Type} {u cap : ℕ} [NeZero u]

namespace Guess

private def scan (dummy : M) (ct : C × S) :
    List M → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)
  | [] => pure (0, dummy)
  | m :: xs => do
    let yes : Bool ← OracleComp.lift (query (spec:=Theorem7.Source u PK M S C R)
      (.inr (.inr ())) ((0:Fin u),m,ct))
    if yes then pure (0,m) else scan dummy ct xs

def solver (dummy : M) (xs : List M) : Theorem7.Attack u PK M S C R :=
  fun _ => do
    let ct ← OracleComp.lift (query (spec:=Theorem7.Source u PK M S C R) (.inr (.inl ())) (0:Fin u))
    scan dummy ct xs

theorem budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (chal : w (.inr (.inl ())) = 0)
    (dummy : M) (xs : List M) (p : Fin u → PK) :
    Within w (solver (C:=C) (S:=S) (R:=R) dummy xs p) (xs.length * w (.inr (.inr ()))) := by
  refine ⟨chal.le.trans (Nat.zero_le _), fun ct => ?_⟩
  rw [chal,Nat.sub_zero]
  induction xs with
  | nil => trivial
  | cons x xs ih =>
    simp only [List.length_cons,Nat.succ_mul]
    refine ⟨Nat.le_add_left _ _, fun yes => ?_⟩
    rw [Nat.add_sub_cancel]
    cases yes
    · exact ih
    · trivial

variable [DecidableEq PK] [DecidableEq C] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private def pick (d : Option M) (dummy : M) : List M → M
  | [] => dummy
  | m :: xs => if d = some m then m else pick d dummy xs

private theorem pick_mem (dummy m : M) (xs : List M) (mem : m ∈ xs) :
    pick (some m) dummy xs = m := by
  induction xs with
  | nil => simp at mem
  | cons y ys ih =>
    by_cases e : m = y
    · simp [pick,e]
    · simp [pick,e,ih (by simpa [e] using mem)]

private def decoder (P : STU.Base PK SK C M R) (g : (PK × M) × S → R)
    (k : PK × SK) (ct : C × S) :=
  STU.checked P (fun x t => g ((k.1,x),t)) k.1 k.2 ct

private theorem scan_fixed (P : STU.Base PK SK C M R) (g : (PK × M) × S → R)
    (ks : Fin u → PK × SK) (dummy : M) (ct : C × S) (xs : List M) (h : Hist u cap M) :
    fixed (rows PK M S R g) (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (fun j => (ks j).1) (scan dummy ct xs)) h) =
    pure (decide (pick (decoder P g (ks 0) ct) dummy xs ∈ h.entries 0)) := by
  obtain ⟨c,s⟩ := ct
  induction xs with
  | nil => rfl
  | cons m xs ih =>
    rw [scan]
    change fixed _ (read (m,s) >>= _) = _
    rw [MixedROM.fixed_read]
    have eq : (decide (((ks 0).1,c) = (tagged P).enc (ks 0).1 m ((rows PK M S R g) (m,s))) &&
        (!true || decide ((tagged P).dec (ks 0).2 ((ks 0).1,c) = some m))) =
        decide (decoder P g (ks 0) (c,s) = some m) := by
      simp [decoder,AdaptivePCO.checked_iff,tagged,STU.Base.enc,STU.Base.dec,rows]
      rfl
    rw [eq,pick]
    by_cases hit : decoder P g (ks 0) (c,s) = some m
    · rw [ite_eq_left hit,decide_eq_true hit]
      rfl
    · rw [ite_eq_right hit,decide_eq_false hit]
      exact ih

private def trial (P : STU.Base PK SK C M R) (g : (PK × M) × S → R)
    (dummy : M) (xs : List M) (k : PK × SK) : ProbComp Bool := do
  let m ← Games.uniform M
  let s ← Games.uniform S
  let ct := (P.enc k.1 m (g ((k.1,m),s)),s)
  return decide (pick (decoder P g k ct) dummy xs = m)

private theorem play_fixed (P : STU.Base PK SK C M R) (g : (PK × M) × S → R)
    (ks : Fin u → PK × SK) (dummy : M) (xs : List M) (hc : 0 < cap) :
    fixed (rows PK M S R g) (STSecret.play (tagged P) true ks
      (Theorem7.encode (solver dummy xs) (fun j => (ks j).1)) (Hist.empty (limit:=cap))) =
    trial P g dummy xs (ks 0) := by
  have room : ((Hist.empty : Hist u cap M).entries 0).length < cap := hc
  change fixed _ (if room : ((Hist.empty : Hist u cap M).entries 0).length < cap then _
    else failure) = _
  rw [dite_eq_left room,UQueryExtraction.fixed_draw]
  unfold trial
  congr 1
  funext m
  rw [UQueryExtraction.fixed_draw]
  congr 1
  funext s
  rw [MixedROM.fixed_read]
  erw [scan_fixed]
  simp [Hist.empty,tagged,rows]

private theorem fixed_game (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (g : (PK × M) × S → R) (dummy : M) (xs : List M) (hc : 0 < cap) :
    probOutput (fixed g (owPCA (Theorem7.st P) u cap (solver (S:=S) dummy xs))) true =
      probOutput (P.keygen >>= trial P g dummy xs) true := by
  rw [Theorem7.fixed_law]
  simp only [STSecret.game,STEventTrace.lift_keys,UQueryExtraction.fixed_draw]
  simp_rw [play_fixed P g _ dummy xs hc]
  exact UTwoKeys.single_law P.keygen total (0:Fin u) (trial P g dummy xs) true

variable [Fintype PK] [Fintype SK] [Fintype R] [DecidableEq S] [Nonempty R] [SelectableType R]

private def score (P : STU.Base PK SK C M R) (dummy : M) (xs : List M) (m : M)
    (s : S) (g : (PK × M) × S → R) (k : PK × SK) : ℝ :=
  let ct := (P.enc k.1 m (g ((k.1,m),s)),s)
  if pick (decoder P g k ct) dummy xs = m then 1 else 0

private theorem score_eq (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (xs : List M) (hc : 0 < cap) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (solver (S:=S) dummy xs))) =
      mean (fun m => mean (fun s : S => mean (fun g =>
        expect P.keygen (score P dummy xs m s g)))) := by
  refine (MixedROM.runROM_as_mean
    (owPCA (Theorem7.st P) u cap (solver (S:=S) dummy xs)) true).trans ?_
  trans mean (fun g => expect P.keygen (fun k => mean (fun m => mean (fun s : S =>
    score P dummy xs m s g k))))
  · apply congrArg mean
    funext g
    rw [fixed_game P total g dummy xs hc,bind_mass]
    apply congrArg (expect P.keygen)
    funext k
    simp only [trial,uniform_mass]
    apply congrArg mean
    funext m
    apply congrArg mean
    funext s
    simp [probOutput_pure,score,apply_ite ENNReal.toReal]
  · simp only [← mean_expect]
    rw [mean_comm]
    exact congrArg mean (funext fun _ => mean_comm _)

private theorem score_lower (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (xs : List M) (m : M) (mem : m ∈ xs ∨ m = dummy) (s : S) :
    1 - (STSecret.oneKeyFailure P total).toReal ≤
      mean (fun g => expect P.keygen (score P dummy xs m s g)) := by
  apply (correct_average P total m s).trans
  apply mean_le
  intro g
  apply Finset.sum_le_sum
  intro k _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  unfold score decoder
  dsimp only
  split
  · rename_i e
    rw [e]
    rcases mem with mem|rfl
    · rw [pick_mem dummy m xs mem, ite_eq_left rfl]
    · have eq : pick (some m) m xs = m := by
        induction xs with
        | nil => rfl
        | cons x xs ih =>
          by_cases h : m = x <;> simp [pick,h,ih]
      rw [eq,ite_eq_left rfl]
  · split <;> simp

theorem success (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (xs : List M) (hc : 0 < cap) (chosen : Finset M)
    (cover : ∀ m ∈ chosen, m ∈ xs ∨ m = dummy) :
    (chosen.card:ℝ) / Fintype.card M * (1 - (STSecret.oneKeyFailure P total).toReal) ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (solver (S:=S) dummy xs))) := by
  rw [score_eq P total dummy xs hc]
  let bound := 1 - (STSecret.oneKeyFailure P total).toReal
  have lower : mean (fun m => if m ∈ chosen then bound else 0) =
      (chosen.card:ℝ) / Fintype.card M * bound := by
    simp [mean,mul_div_right_comm]
  refine lower.symm.trans_le ?_
  apply mean_le
  intro m
  by_cases mem : m ∈ chosen
  · rw [ite_eq_left mem]
    exact (mean_const (X:=S) bound).symm.trans_le
      (mean_le _ _ (score_lower P total dummy xs m (cover m mem)))
  · rw [ite_eq_right mem]
    refine (mean_const (X:=S) 0).symm.trans_le (mean_le _ _ fun s => ?_)
    refine (mean_const (X:=(PK × M) × S → R) 0).symm.trans_le (mean_le _ _ fun g => ?_)
    apply Finset.sum_nonneg
    intro k _
    apply mul_nonneg ENNReal.toReal_nonneg
    unfold score
    dsimp only
    split <;> simp

private theorem candidates (t : ℕ) (ht : t ≤ Fintype.card M) (dummy : M) :
    ∃ (chosen : Finset M) (x : M) (xs : List M),
      chosen.card = t ∧ xs.length = t - 1 ∧ ∀ m ∈ chosen, m ∈ xs ∨ m = x := by
  obtain ⟨chosen, _, card⟩ := Finset.exists_subset_card_eq
    (show t ≤ (Finset.univ : Finset M).card by simpa using ht)
  have len : chosen.toList.length = t := by simpa using card
  cases e : chosen.toList with
  | nil =>
    refine ⟨chosen,dummy,[],card,?_,?_⟩
    · rw [e] at len
      simp [← len]
    · intro m mem
      have h := Finset.mem_toList.mpr mem
      simp [e] at h
  | cons x xs =>
    refine ⟨chosen,x,xs,card,?_,?_⟩
    · rw [e, List.length_cons] at len
      omega
    · intro m mem
      simpa [e,or_comm] using (Finset.mem_toList.mpr mem)

end Guess

variable [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype PK] [Fintype SK] [Fintype R] [Nonempty R] [SelectableType R]

/-- A list covering t messages needs only t−1 checks since the solver
can return the remaining message when every check fails. -/
theorem guess_free (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap t : ℕ) (hc : 0 < cap) (ht : t ≤ Fintype.card M) (dummy : M) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within STEventTrace.hashCost (B p) 0) ∧
      (∀ p, Within pcoCost (B p) (t-1)) ∧
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) (t-1)) ∧
      (t:ℝ) / Fintype.card M * (1 - (STSecret.oneKeyFailure P total).toReal) ≤
        searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) := by
  obtain ⟨chosen, x, xs, card, len, cover⟩ := Guess.candidates t ht dummy
  refine ⟨Guess.solver x xs, ?_, ?_, ?_, ?_⟩
  · intro p
    simpa only [STEventTrace.hashCost, Nat.mul_zero] using
      Guess.budget (C:=C) (S:=S) (R:=R) STEventTrace.hashCost rfl x xs p
  · intro p
    simpa only [pcoCost,Nat.mul_one,len] using
      Guess.budget (C:=C) (S:=S) (R:=R) pcoCost rfl x xs p
  · intro p
    apply (Guess.budget (C:=C) (S:=S) (R:=R) (STEventTrace.hashCost + pcoCost) rfl x xs p).mono
    change xs.length * 1 ≤ t - 1
    simp [len]
  · simpa only [card] using Guess.success (S:=S) (u:=u) P total x xs hc chosen cover

end
end Frodo.Security.GHS.Theorem8
