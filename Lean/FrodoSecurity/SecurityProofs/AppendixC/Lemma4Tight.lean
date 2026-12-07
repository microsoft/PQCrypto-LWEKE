import SecurityProofs.AppendixC.Lemma2PaperBound
import SecurityProofs.AppendixC.UChallengeBound
import SecurityProofs.AppendixC.URepeatedEvent
import SecurityProofs.AppendixC.UScoring
import SecurityProofs.AppendixC.UMultiTouch
import SecurityProofs.AppendixC.UIncorrectAverage
import SecurityProofs.Shared.JointROM

/-! Tight multi-user, multi-challenge Appendix C Lemma 4 (`[GHS25, Theorem 24]`
/ Figure 13 key-tagged final hash `F(pk, m, ct)`).

Tagging `F` with the user's public key eliminates cross-user overlaps whenever
the `u` generated public keys are pairwise distinct (`pkCollision P u`).
A single `u`-user, `cap`-challenge `OW_{cap, u}-PCA` adversary `B_tight`
simulates all `u` users simultaneously with at most `qG` queries to `G` and
`qF` plaintext checks, achieving:
- coefficient `1` (≤ `2`) on `Adv^{OW_{cap, u}-PCA}(B_tight)` (zero `u`, `c` loss),
- fallback-guessing loss `qF / |M|` (zero `u` factor),
- within-user challenge-collision loss `u * C(cap, 2) / (|M| * |S|)`,
- pre-challenge decapsulation loss `cap * qD / (|M| * |S|)` (zero `u` factor),
and composing with `Lemma2.exists_paper_bound_salted` yields a tight factor-`2`
reduction directly to multi-user `IND_{cap, u}-CPA` of the base PKE. -/
namespace Frodo.Security.Lemma4Tight
open Games OracleSpec OracleComp SimOracle DeferredSampling USimulation UChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1500000

variable {PK SK C M Salt R K α β : Type}

/-- GHS25 Figure 13 oracles: coin derivation `G(m, salt)` and key-tagged final
hash `F(pk, m, (c, salt))`. -/
abbrev TagOracles (PK M Salt C R K : Type) : OracleSpec (Unit ⊕ Unit) :=
  ((M × Salt) →ₒ R) ++ₒ ((PK × M × (C × Salt)) →ₒ K)

abbrev TagAddr (PK M C Salt : Type) := PK × M × (C × Salt)
abbrev Source (u : ℕ) (PK M Salt C R K : Type) :=
  PublicOracles (TagOracles PK M Salt C R K) ++ₒ ccaSpec u (C × Salt) K
abbrev Attack (u : ℕ) (PK M Salt C R K : Type) :=
  (Fin u → PK) → OracleComp (Source u PK M Salt C R K) Bool

private def gCall (m : M) (salt : Salt) : PublicComp (TagOracles PK M Salt C R K) R :=
  OracleComp.lift (query (Sum.inr (Sum.inl ())) (m, salt))

private def fCall (pk : PK) (m : M) (ct : C × Salt) : PublicComp (TagOracles PK M Salt C R K) K :=
  OracleComp.lift (query (Sum.inr (Sum.inr ())) (pk, m, ct))

private def liftCoins (p : ProbComp α) : PublicComp (TagOracles PK M Salt C R K) α :=
  simulateQ ⟨fun | query j t => OracleComp.lift (query (Sum.inl j) t)⟩ p

/-- Figure 7 ST transform lifted into the key-tagged oracle signature. -/
def stTagged [DecidableEq C] [Fintype Salt] [Nonempty Salt] (P : STU.Base PK SK C M R) :
    PKE (TagOracles PK M Salt C R K) PK (SK × PK) (C × Salt) M where
  keygen := do
    let (pk, sk) ← liftCoins P.keygen
    return (pk, sk, pk)
  encrypt pk m := do
    let salt ← liftCoins (STU.draw Salt)
    let r ← gCall (PK := PK) (C := C) (K := K) m salt
    return (P.enc pk m r, salt)
  decrypt sk ct := do
    match P.dec sk.1 ct.1 with
    | none => return none
    | some m =>
      let r ← gCall (PK := PK) (C := C) (K := K) m ct.2
      return if ct.1 = P.enc sk.2 m r then some m else none

/-- GHS25 Figure 13 implicit-rejection `U_⊥` transform with key-tagged `F(pk, m, ct)`. -/
def uTagged [DecidableEq C] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
    (P : STU.Base PK SK C M R) :
    KEM (TagOracles PK M Salt C R K) PK ((SK × PK) × M) (C × Salt) K where
  keygen := do
    let (pk, sk) ← (stTagged (K := K) P).keygen
    let s ← liftCoins (STU.draw M)
    return (pk, sk, s)
  encaps pk := do
    let m ← liftCoins (STU.draw M)
    let ct ← (stTagged (K := K) P).enc pk m
    return (ct, ← fCall pk m ct)
  decaps sk ct := do
    let m' ← (stTagged (K := K) P).dec sk.1 ct
    fCall sk.1.2 (m'.getD sk.2) ct

def gCost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr (.inl ())) => 1
  | _ => 0

def fCost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr (.inr ())) => 1
  | _ => 0

def dCost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

/-- Probability that two of `u` independently generated keys share a public key. -/
def pkCollision [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R) (u : ℕ) : ℝ :=
  (probEvent (STEventTrace.keys P.keygen u)
    (fun ks : Fin u → PK × SK => ¬ Function.Injective (fun j => (ks j).1))).toReal

/-! ### Step 1: Multi-user fallback-hiding row coupling (ZERO `u` factor!) -/

section MultiRows

abbrev RowSpec (u : ℕ) (PK M CT K : Type) :=
  unifSpec ++ₒ (((PK × M × CT) →ₒ (K × Bool)) ++ₒ ((Fin u × CT) →ₒ K))

abbrev RowTable (PK M CT K : Type) := (PK × CT × Option M) → K

def rowKnownCost : ℕ ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inl ()) => 1
  | _ => 0

def rowKnown (a : PK × M × CT) : OracleComp (RowSpec u PK M CT K) (K × Bool) :=
  OracleComp.lift (query (spec := RowSpec u PK M CT K) (.inr (.inl ())) a)

def rowHidden (j : Fin u) (ct : CT) : OracleComp (RowSpec u PK M CT K) K :=
  OracleComp.lift (query (spec := RowSpec u PK M CT K) (.inr (.inr ())) (j, ct))

def rowDraw (p : ProbComp α) : OracleComp (RowSpec u PK M CT K) α :=
  simulateQ ⟨fun | query n x => OracleComp.lift (query (spec := RowSpec u PK M CT K) (.inl n) x)⟩ p

def findOwner [DecidableEq PK] (pk : Fin u → PK) (p : PK) : Option (Fin u) :=
  if h : ∃ j : Fin u, pk j = p then some h.choose else none

theorem findOwner_self [DecidableEq PK] {pk : Fin u → PK} (hinj : Function.Injective pk) (j : Fin u) :
    findOwner pk (pk j) = some j := by
  have hex : ∃ i : Fin u, pk i = pk j := ⟨j, rfl⟩
  simp only [findOwner, dif_pos hex, Option.some.injEq]
  exact hinj hex.choose_spec

theorem findOwner_eq_some [DecidableEq PK] (pk : Fin u → PK) {p : PK} {j : Fin u}
    (h : findOwner pk p = some j) : pk j = p := by
  unfold findOwner at h
  split_ifs at h with hex
  · exact Option.some.inj h ▸ hex.choose_spec

variable [DecidableEq PK] [DecidableEq M]

private def rowHandler (k : PK × M × CT → K × Bool) (h : Fin u × CT → K) :
    QueryImpl (RowSpec u PK M CT K) ProbComp where
  impl | query i a => match i, a with
    | .inl n, t => OracleComp.lift (query (spec := unifSpec) n t)
    | .inr (.inl ()), x => pure (k x)
    | .inr (.inr ()), y => pure (h y)

def multiRaw (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (p : OracleComp (RowSpec u PK M CT K) α) : ProbComp α :=
  simulateQ (rowHandler
    (fun a => (F a, match findOwner pk a.1 with | some j => decide (d j a.2.2 = some a.2.1) | none => false))
    (fun x => F (pk x.1, (d x.1 x.2).getD (s x.1), x.2))) p

def multiRows (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (p : OracleComp (RowSpec u PK M CT K) α) : ProbComp α :=
  simulateQ (rowHandler
    (fun a => match findOwner pk a.1 with
      | some j =>
        let yes := decide (d j a.2.2 = some a.2.1)
        (T (a.1, a.2.2, if yes then none else some a.2.1), yes)
      | none => (T (a.1, a.2.2, some a.2.1), false))
    (fun x => T (pk x.1, x.2, none))) p

theorem multiRaw_bind (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (p : OracleComp (RowSpec u PK M CT K) α)
    (f : α → OracleComp (RowSpec u PK M CT K) β) :
    multiRaw pk d s F (p >>= f) = (multiRaw pk d s F p >>= fun v => multiRaw pk d s F (f v)) :=
  simulateQ_bind ..

theorem multiRows_bind (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (p : OracleComp (RowSpec u PK M CT K) α)
    (f : α → OracleComp (RowSpec u PK M CT K) β) :
    multiRows pk d T (p >>= f) = (multiRows pk d T p >>= fun v => multiRows pk d T (f v)) :=
  simulateQ_bind ..

theorem multiRaw_pure (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (v : α) : multiRaw pk d s F (pure v) = pure v := simulateQ_pure ..
theorem multiRows_pure (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (v : α) : multiRows pk d T (pure v) = pure v := simulateQ_pure ..

theorem multiRaw_known (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (a : PK × M × CT) :
    multiRaw pk d s F (rowKnown a) = pure (F a, match findOwner pk a.1 with
      | some j => decide (d j a.2.2 = some a.2.1) | none => false) :=
  simulateQ_query _ (query (spec := RowSpec u PK M CT K) (.inr (.inl ())) a)

theorem multiRows_known (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (a : PK × M × CT) :
    multiRows pk d T (rowKnown a) = pure (match findOwner pk a.1 with
      | some j =>
        let yes := decide (d j a.2.2 = some a.2.1)
        (T (a.1, a.2.2, if yes then none else some a.2.1), yes)
      | none => (T (a.1, a.2.2, some a.2.1), false)) :=
  simulateQ_query _ (query (spec := RowSpec u PK M CT K) (.inr (.inl ())) a)

theorem multiRaw_hidden (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (j : Fin u) (ct : CT) :
    multiRaw pk d s F (rowHidden j ct) = pure (F (pk j, (d j ct).getD (s j), ct)) :=
  simulateQ_query _ (query (spec := RowSpec u PK M CT K) (.inr (.inr ())) (j, ct))

theorem multiRows_hidden (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (j : Fin u) (ct : CT) :
    multiRows pk d T (rowHidden j ct) = pure (T (pk j, ct, none)) :=
  simulateQ_query _ (query (spec := RowSpec u PK M CT K) (.inr (.inr ())) (j, ct))

private theorem rowDraw_id (k : PK × M × CT → K × Bool) (h : Fin u × CT → K) (p : ProbComp α) :
    simulateQ (rowHandler k h) (rowDraw p) = p := by
  induction p using OracleComp.inductionOn with
  | pure _ | failure => rfl
  | query_bind n t p ih =>
    change simulateQ (rowHandler k h)
      ((liftM (query (spec := RowSpec u PK M CT K) (.inl n) t) : OracleComp (RowSpec u PK M CT K) _) >>=
        fun v => rowDraw (p v)) = _
    rw [simulateQ_query_bind]
    exact congrArg (fun f => OracleComp.lift (query (spec := unifSpec) n t) >>= f) (funext ih)

theorem multiRaw_draw (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (F : PK × M × CT → K) (p : ProbComp α) : multiRaw pk d s F (rowDraw p) = p := rowDraw_id _ _ p

theorem multiRows_draw (pk : Fin u → PK) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (p : ProbComp α) : multiRows pk d T (rowDraw p) = p := rowDraw_id _ _ p

private def multiRoute (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (a : PK × M × CT) : PK × CT × Option M :=
  match findOwner pk a.1 with
  | some j => (a.1, a.2.2, if a.2.1 = (d j a.2.2).getD (s j) then none else some a.2.1)
  | none => (a.1, a.2.2, some a.2.1)

private def multiSplit (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M) :
    RowTable PK M CT K ≃ ((PK × M × CT → K) × (PK × CT → K)) where
  toFun T := (T ∘ multiRoute pk d s, fun x =>
    match findOwner pk x.1 with
    | some j => T (x.1, x.2, some ((d j x.2).getD (s j)))
    | none => T (x.1, x.2, none))
  invFun f a :=
    match findOwner pk a.1 with
    | some j =>
      match a.2.2 with
      | none => f.1 (a.1, (d j a.2.1).getD (s j), a.2.1)
      | some m => if m = (d j a.2.1).getD (s j) then f.2 (a.1, a.2.1) else f.1 (a.1, m, a.2.1)
    | none =>
      match a.2.2 with
      | none => f.2 (a.1, a.2.1)
      | some m => f.1 (a.1, m, a.2.1)
  left_inv T := by
    funext ⟨p, ct, v⟩
    cases ho : findOwner pk p with
    | none =>
      rcases v with _ | m <;> simp [multiRoute, ho]
    | some j =>
      rcases v with _ | m
      · simp [multiRoute, ho]
      · by_cases hm : m = (d j ct).getD (s j) <;> simp [multiRoute, ho, hm]
  right_inv := by
    rintro ⟨h, r⟩
    apply Prod.ext
    · funext ⟨p, m, ct⟩
      cases ho : findOwner pk p with
      | none => simp [multiRoute, ho]
      | some j =>
        by_cases hm : m = (d j ct).getD (s j) <;> simp [multiRoute, ho, hm]
    · funext ⟨p, ct⟩
      cases ho : findOwner pk p <;> simp [ho]

private def multiHashed (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (T : RowTable PK M CT K) : PK × M × CT → K :=
  T ∘ multiRoute pk d s

private abbrev rmass (p : ProbComp α) (x : α) := (probOutput p x).toReal

private theorem runit_dist (p q : ProbComp α) (x : α) : |rmass p x - rmass q x| ≤ 1 := by
  have h (p : ProbComp α) : rmass p x ≤ 1 :=
    (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one
  exact abs_le.mpr ⟨by linarith [h q, ENNReal.toReal_nonneg (a := probOutput p x)],
    by linarith [h p, ENNReal.toReal_nonneg (a := probOutput q x)]⟩

private theorem rmix {X : Type} [Fintype X] (v w : X → ℝ) :
    |mean v - mean w| ≤ mean (fun x => |v x - w x|) := by rw [mean_sub]; apply abs_mean_le

private theorem getD_iff_ne (a : Option M) (x s : M) (e : x ≠ s) :
    (x = a.getD s) ↔ a = some x := by cases a <;> simp [e, eq_comm]

private theorem mean_coord_eq [Fintype M] [Nonempty M] (j : Fin u) (m : M) :
    mean (fun s : Fin u → M => if m = s j then (1 : ℝ) else 0) = 1 / (Fintype.card M : ℝ) := by
  unfold mean
  have hcard : (Finset.univ.filter (fun s : Fin u → M => m = s j)).card * Fintype.card M =
      Fintype.card (Fin u → M) := by
    have h1 := MultiUserReject.fixed_count (Fin u) M j m
    convert h1 using 3
    ext s; simp [eq_comm]
  have hsum : (∑ s : Fin u → M, if m = s j then (1 : ℝ) else 0) =
      ((Finset.univ.filter (fun s : Fin u → M => m = s j)).card : ℝ) := by
    rw [Finset.sum_boole]
  rw [hsum]
  have hm : (0 : ℝ) < Fintype.card M := Nat.cast_pos.mpr Fintype.card_pos
  have hf : (0 : ℝ) < Fintype.card (Fin u → M) := Nat.cast_pos.mpr Fintype.card_pos
  rw [div_eq_div_iff hf.ne' hm.ne', one_mul]
  exact_mod_cast hcard

private def multiDist (pk : Fin u → PK) (d : Fin u → CT → Option M) (T : RowTable PK M CT K)
    (p : OracleComp (RowSpec u PK M CT K) α) (x : α) (s : Fin u → M) : ℝ :=
  |rmass (multiRaw pk d s (multiHashed pk d s T) p) x - rmass (multiRows pk d T p) x|

private theorem rcoin_mass (n : ℕ) (k : Fin (n + 1) → ProbComp α) (x : α) :
    rmass (($[0..n]) >>= k) x = mean (fun y => rmass (k y) x) := uniform_then _ _

private theorem rcoin_draw (n : ℕ) :
    rowDraw ($[0..n]) = (liftM (query (spec := RowSpec u PK M CT K) (.inl n) ()) :
      OracleComp (RowSpec u PK M CT K) _) :=
  simulateQ_query _ _

private theorem multi_coupled [Fintype M] [Nonempty M]
    (pk : Fin u → PK) (hinj : Function.Injective pk) (d : Fin u → CT → Option M)
    (T : RowTable PK M CT K) (p : OracleComp (RowSpec u PK M CT K) α) (x : α)
    (q : ℕ) (budget : Within rowKnownCost p q) :
    mean (multiDist pk d T p x) ≤ (q : ℝ) / Fintype.card M := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure v =>
    change mean (fun _ : Fin u → M => |rmass (pure v) x - rmass (pure v) x|) ≤ _
    simp only [sub_self, abs_zero, mean_const]; positivity
  | failure =>
    change mean (fun _ : Fin u → M => |rmass failure x - rmass failure x|) ≤ _
    simp only [sub_self, abs_zero, mean_const]; positivity
  | query_bind i a k ih =>
    obtain ⟨hc, hk⟩ := budget
    rcases i with n | (⟨⟩ | ⟨⟩)
    · cases a
      calc
        _ ≤ mean (fun s : Fin u → M => mean (fun v : Fin (n + 1) => multiDist pk d T (k v) x s)) := by
          apply mean_le; intro s
          change |rmass (multiRaw _ _ _ _ ((liftM (query (spec := RowSpec u PK M CT K) (.inl n) ()) :
              OracleComp (RowSpec u PK M CT K) _) >>= k)) x -
            rmass (multiRows _ _ _ ((liftM (query (spec := RowSpec u PK M CT K) (.inl n) ()) :
              OracleComp (RowSpec u PK M CT K) _) >>= k)) x| ≤ _
          rw [← rcoin_draw n, multiRaw_bind, multiRows_bind, multiRaw_draw, multiRows_draw,
            rcoin_mass, rcoin_mass]
          exact rmix _ _
        _ = mean (fun v : Fin (n + 1) => mean (multiDist pk d T (k v) x)) := mean_comm _
        _ ≤ _ := (mean_le _ (fun _ : Fin (n + 1) => (q : ℝ) / Fintype.card M)
            (fun v => ih v q (hk v))).trans_eq (mean_const _)
    · obtain ⟨p', m, ct⟩ := a
      change 1 ≤ q at hc
      cases ho : findOwner pk p' with
      | none =>
        let ans : K × Bool := (T (p', ct, some m), false)
        have hstep (s : Fin u → M) :
            multiDist pk d T (rowKnown (p', m, ct) >>= k) x s = multiDist pk d T (k ans) x s := by
          unfold multiDist
          rw [multiRaw_bind, multiRows_bind, multiRaw_known, multiRows_known, pure_bind, pure_bind]
          simp only [ho, multiHashed, Function.comp_def, multiRoute, ans]
        have h1 := ih ans (q - 1) (hk ans)
        change mean (fun s => multiDist pk d T (rowKnown (p', m, ct) >>= k) x s) ≤ _
        simp_rw [hstep]
        exact h1.trans (div_le_div_of_nonneg_right (Nat.cast_le.mpr (Nat.sub_le q 1)) (Nat.cast_nonneg _))
      | some j =>
        let slot : PK × CT × Option M := (p', ct, if d j ct = some m then none else some m)
        let ans : K × Bool := (T slot, decide (d j ct = some m))
        have post := ih ans (q - 1) (hk ans)
        calc
          _ ≤ mean (fun s : Fin u → M => multiDist pk d T (k ans) x s + if m = s j then 1 else 0) := by
            apply mean_le; intro s
            by_cases guess : m = s j
            · simp only [if_pos guess]
              exact (runit_dist _ _ _).trans (le_add_of_nonneg_left (abs_nonneg _))
            · simp only [if_neg guess, add_zero]
              have addr : multiRoute pk d s (p', m, ct) = slot := by
                simp [multiRoute, ho, slot, getD_iff_ne (d j ct) m (s j) guess]
              change |rmass (multiRaw pk d s (multiHashed pk d s T) (rowKnown (p', m, ct) >>= k)) x -
                  rmass (multiRows pk d T (rowKnown (p', m, ct) >>= k)) x| ≤ _
              rw [multiRaw_bind, multiRows_bind, multiRaw_known, multiRows_known, pure_bind, pure_bind]
              simp only [ho, multiHashed, Function.comp_def, addr, decide_eq_true_eq]
              rfl
          _ = mean (multiDist pk d T (k ans) x) + 1 / (Fintype.card M : ℝ) := by
            rw [UCCAAverage.mean_add, mean_coord_eq j m]
          _ ≤ (q : ℝ) / Fintype.card M := by
            have ar : ((q - 1 : ℕ) : ℝ) + 1 = q := by exact_mod_cast Nat.sub_add_cancel hc
            exact (add_le_add_left post _).trans_eq (by rw [← add_div, ar])
    · obtain ⟨j, ct⟩ := a
      let ans : K := T (pk j, ct, none)
      have eq (s : Fin u → M) :
          multiDist pk d T (rowHidden j ct >>= k) x s = multiDist pk d T (k ans) x s := by
        unfold multiDist
        rw [multiRaw_bind, multiRows_bind, multiRaw_hidden, multiRows_hidden, pure_bind, pure_bind]
        simp only [multiHashed, Function.comp_def, multiRoute, findOwner_self hinj j, if_true, ans]
      change mean (fun s => multiDist pk d T (rowHidden j ct >>= k) x s) ≤ _
      simp_rw [eq]
      exact ih ans q (hk ans)

private theorem multi_uniform_hash [Fintype PK] [Fintype M] [Fintype CT] [Fintype K] [Nonempty K]
    (pk : Fin u → PK) (d : Fin u → CT → Option M) (s : Fin u → M)
    (v : (PK × M × CT → K) → ℝ) :
    mean v = mean (fun T => v (multiHashed pk d s T)) := by
  let e := multiSplit (K := K) pk d s
  let f := fun b : ((PK × M × CT → K) × (PK × CT → K)) => v b.1
  have h : mean (fun T => f (e T)) = mean f := by
    unfold mean; rw [e.sum_comp, Fintype.card_congr e]
  exact (h.trans ((mean_prod f).trans (by simp [f]))).symm

/-- Multi-user row-simulator coupling with ZERO `u` factor: replacing the real
key-tagged `F` table and all `u` independent fallback secrets `s : Fin u → M`
by the fallback-free row table `T` changes any event probability by at most
`qF / |M|`, provided the `u` public keys are pairwise distinct. -/
theorem multi_rows_bound_event [Fintype PK] [Fintype M] [Nonempty M] [Fintype CT] [Fintype K] [Nonempty K]
    (pk : Fin u → PK) (hinj : Function.Injective pk) (d : Fin u → CT → Option M)
    (p : OracleComp (RowSpec u PK M CT K) α) (E : α → Prop)
    (q : ℕ) (budget : Within rowKnownCost p q) :
    |mean (fun s : Fin u → M => mean (fun F : PK × M × CT → K =>
        (probEvent (multiRaw pk d s F p) E).toReal)) -
      mean (fun T : RowTable PK M CT K => (probEvent (multiRows pk d T p) E).toReal)| ≤
      (q : ℝ) / Fintype.card M := by
  let test := fun x : α => decide (E x)
  have obs (r : ProbComp α) : probOutput (test <$> r) true = probEvent r E := by
    rw [← probEvent_eq_eq_probOutput, probEvent_map]
    simp [test, Function.comp_def]
  have hpt :
      |mean (fun s : Fin u → M => mean (fun F : PK × M × CT → K => rmass (multiRaw pk d s F (test <$> p)) true)) -
       mean (fun T : RowTable PK M CT K => rmass (multiRows pk d T (test <$> p)) true)| ≤
      (q : ℝ) / Fintype.card M := by
    have law (s : Fin u → M) := multi_uniform_hash pk d s (fun F => rmass (multiRaw pk d s F (test <$> p)) true)
    simp_rw [law]
    rw [mean_comm]
    calc
      _ ≤ mean (fun T => |mean (fun s => rmass (multiRaw pk d s (multiHashed pk d s T) (test <$> p)) true) -
            rmass (multiRows pk d T (test <$> p)) true|) := rmix _ _
      _ ≤ mean (fun T => mean (multiDist pk d T (test <$> p) true)) := by
        apply mean_le; intro T
        have h := rmix (fun s => rmass (multiRaw pk d s (multiHashed pk d s T) (test <$> p)) true)
          (fun _ => rmass (multiRows pk d T (test <$> p)) true)
        simpa only [mean_const] using! h
      _ ≤ _ := (mean_le _ (fun _ => (q : ℝ) / Fintype.card M)
          (fun T => multi_coupled pk hinj d T (test <$> p) true q (budget.map test))).trans_eq (mean_const _)
  simpa only [rmass, multiRaw, multiRows, simulateQ_map, obs] using hpt

end MultiRows

/-! ### Step 2: Key-tagged `indCCA` → `UChallenge.touch` and provenance split -/

section TightCCA

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq Salt] [DecidableEq R]
  [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K]
  [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((TagOracles PK M Salt C R K).range j)]
  [∀ j, SelectableType ((STU.Oracles M Salt C R K).range j)]

private def tagHandler (G : M → Salt → R) (F : TagAddr PK M C Salt → K) :
    QueryImpl (TagOracles PK M Salt C R K) ProbComp where
  impl | query i x => match i, x with
    | .inl (), (m, s) => pure (G m s)
    | .inr (), a => pure (F a)

private def tagEval (G : M → Salt → R) (F : TagAddr PK M C Salt → K)
    (p : PublicComp (TagOracles PK M Salt C R K) α) : ProbComp α :=
  simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp) p

private def tagFixG (G : M → Salt → R) (p : PublicComp (TagOracles PK M Salt C R K) α) :
    PublicComp (TagAddr PK M C Salt →ₒ K) α :=
  simulateQ ⟨fun | query j t => match j, t with
    | .inl n, u => UChallenge.coin n u
    | .inr (.inl ()), (m, s) => pure (G m s)
    | .inr (.inr ()), a => UChallenge.read a⟩ p

private theorem fixed_tagFixG (G : M → Salt → R) (F : TagAddr PK M C Salt → K)
    (p : PublicComp (TagOracles PK M Salt C R K) α) :
    UChallenge.fixed F (tagFixG G p) = tagEval G F p := by
  induction p using OracleComp.inductionOn with
  | pure => simp [tagFixG, UChallenge.fixed, tagEval]
  | failure => simp [tagFixG, UChallenge.fixed, tagEval]
  | query_bind j t k ih =>
    unfold tagFixG UChallenge.fixed tagEval
    simp only [simulateQ_query_bind, simulateQ_bind, Function.comp_def]
    congr 1
    · rcases j with n | (⟨⟩ | ⟨⟩)
      · change simulateQ _ (UChallenge.coin n t) = _; rw [UChallenge.coin, simulateQ_query]; rfl
      · rcases t with ⟨m, s⟩; change simulateQ _ (pure _) = _; rw [simulateQ_pure]; rfl
      · change simulateQ _ (UChallenge.read t) = _; rw [UChallenge.read, simulateQ_query]; rfl
    · funext x; exact ih x

private def pairTagTables : JointROM.Tables (TagOracles PK M Salt C R K) ≃
    ((M × Salt → R) × (TagAddr PK M C Salt → K)) where
  toFun T := (T (.inl ()), T (.inr ()))
  invFun t | .inl () => t.1 | .inr () => t.2
  left_inv T := by funext j; rcases j with ⟨⟩ | ⟨⟩ <;> rfl
  right_inv _ := rfl

private theorem tag_fixed_eq (g : M × Salt → R) (f : TagAddr PK M C Salt → K)
    (p : PublicComp (TagOracles PK M Salt C R K) α) :
    JointROM.fixed (pairTagTables.symm (g, f)) p = tagEval (fun m s => g (m, s)) f p := by
  apply congrArg (fun impl => simulateQ impl p)
  apply QueryImpl.ext; funext a z
  cases z with
  | query j t => rcases j with j | (⟨⟩ | ⟨⟩)
                 · rfl
                 · rcases t with ⟨m, s⟩; rfl
                 · rfl

private instance tagDomFin (j : Unit ⊕ Unit) : Fintype ((TagOracles PK M Salt C R K).domain j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Fintype (M × Salt))
  · exact inferInstanceAs (Fintype (TagAddr PK M C Salt))
private instance tagRanFin (j : Unit ⊕ Unit) : Fintype ((TagOracles PK M Salt C R K).range j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Fintype R)
  · exact inferInstanceAs (Fintype K)
private instance tagRanNe (j : Unit ⊕ Unit) : Nonempty ((TagOracles PK M Salt C R K).range j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Nonempty R)
  · exact inferInstanceAs (Nonempty K)

private theorem tag_averageG (p : PublicComp (TagOracles PK M Salt C R K) α) (x : α) :
    (probOutput (Games.runROM p) x).toReal =
      mean (fun g : M × Salt → R => (probOutput (Games.runROM (tagFixG (fun m s => g (m, s)) p)) x).toReal) := by
  rw [JointROM.runROM_as_mean]
  let e := pairTagTables (PK := PK) (M := M) (Salt := Salt) (C := C) (R := R) (K := K)
  let f := fun (T : JointROM.Tables (TagOracles PK M Salt C R K)) => (probOutput (JointROM.fixed T p) x).toReal
  have h : mean f = mean (fun t => f (e.symm t)) := by
    unfold mean; rw [e.symm.sum_comp, Fintype.card_congr e]
  rw [show mean (fun T => (probOutput (JointROM.fixed T p) x).toReal) = mean f from rfl, h, mean_prod]
  apply congrArg mean; funext g
  rw [MixedROM.runROM_as_mean (tagFixG (fun m s => g (m, s)) p) x]
  apply congrArg mean; funext t
  simp only [f, e, tag_fixed_eq]
  exact congrArg (fun q => (probOutput q x).toReal) (fixed_tagFixG (fun m s => g (m, s)) t p).symm

private theorem tag_complete_fixed (p : PublicComp (TagOracles PK M Salt C R K) Bool)
    (ok : probFailure (Games.runROM p) = 0) (g : M × Salt → R) :
    probFailure (Games.runROM (tagFixG (fun m s => g (m, s)) p)) = 0 := by
  have hfail : (probFailure (Games.runROM p)).toReal =
      mean (fun g : M × Salt → R => (probFailure (Games.runROM (tagFixG (fun m s => g (m, s)) p))).toReal) := by
    have bm (q : ProbComp Bool) : (probFailure q).toReal = 1 - (probOutput q true).toReal - (probOutput q false).toReal := by
      have hh := congrArg ENNReal.toReal (probFailure_add_tsum_probOutput q)
      rw [tsum_fintype, Fintype.sum_bool, ENNReal.toReal_add probFailure_ne_top
        (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top, probOutput_ne_top⟩),
        ENNReal.toReal_add probOutput_ne_top probOutput_ne_top, ENNReal.toReal_one] at hh
      linarith
    simp only [bm, ← mean_sub]
    rw [mean_const, tag_averageG p true, tag_averageG p false]
  let f := fun h : M × Salt → R => (probFailure (Games.runROM (tagFixG (fun m s => h (m, s)) p))).toReal
  have h0 : mean f = 0 := by simpa only [ok, ENNReal.toReal_zero] using hfail.symm
  have card : (Fintype.card (M × Salt → R) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  have sum : ∑ h, f h = 0 := (div_eq_zero_iff.mp h0).resolve_right card
  have z := (Finset.sum_eq_zero_iff_of_nonneg (fun _ _ => ENNReal.toReal_nonneg)).mp sum g (Finset.mem_univ _)
  exact (ENNReal.toReal_eq_zero_iff _).mp z |>.resolve_right probFailure_ne_top

/-- Provenance-tagged key-tagged `U_⊥` execution using `UMultiTouch.Prog`. -/
abbrev TagProg (u : ℕ) (PK M C Salt K α : Type) :=
  UMultiTouch.Prog (Fin u) (TagAddr PK M C Salt) K α

private def tagMarkForward (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) :
    QueryImpl (PublicOracles (TagOracles PK M Salt C R K))
      (TagProg u PK M C Salt K) where
  impl | query i x => match i, x with
    | .inl j, t => OracleComp.lift (query (Sum.inl j) t)
    | .inr (.inl ()), (m, s) => pure (G m s)
    | .inr (.inr ()), a =>
      UMultiTouch.tagged (.publicF a (fun j =>
        decide (a.1 = (keys j).1 ∧ STU.checked P G (keys j).2.1.2 (keys j).2.1.1 a.2.2 = some a.2.1)))

private def tagMarkService (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) :
    QueryImpl (ccaSpec u (C × Salt) K)
      (StateT (Hist u cap (C × Salt)) (TagProg u PK M C Salt K)) where
  impl | query j t => match j, t with
    | .inl (), i => challenge i (do
        let m ← liftM (STU.draw M)
        let salt ← liftM (STU.draw Salt)
        let ct := (P.enc (keys i).1 m (G m salt), salt)
        let k ← UMultiTouch.tagged (.challenge i ((keys i).1, m, ct))
        return ((ct, k), ct))
    | .inr (), (i, ct) => fun hist =>
        if ct ∈ hist.entries i then pure (none, hist) else do
          let ((sk, pk), s) := (keys i).2
          let m := (STU.checked P G pk sk ct).getD s
          return (some (← UMultiTouch.tagged (.decaps i (pk, m, ct))), hist)

def tagMarkedPlay (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (A : OracleComp (Source u PK M Salt C R K) α)
    (hist : Hist u cap (C × Salt)) :
    TagProg u PK M C Salt K (α × Hist u cap (C × Salt)) :=
  (simulateQ (tagMarkForward P G keys ++ₛₒ tagMarkService (cap := cap) P G keys :
    QueryImpl _ (StateT (Hist u cap (C × Salt)) (TagProg u PK M C Salt K))) A).run hist

def tagMarked (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : Attack u PK M Salt C R K) : TagProg u PK M C Salt K Bool := do
  let keys ← drawKeys (do
    let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
    let s ← liftM (STU.draw M)
    return (pk, (sk, pk), s)) u
  let (guess, _) ← tagMarkedPlay P G keys (A fun i => (keys i).1) (Hist.empty : Hist u cap (C × Salt))
  return guess

private def tagObserve (b : Bool) (F : TagAddr PK M C Salt → K) :
    QueryImpl (PublicOracles ((TagAddr PK M C Salt ⊕ TagAddr PK M C Salt) →ₒ K)) ProbComp :=
  (idOracle ++ₛₒ UChallenge.fixedHandler F) ∘ₛ UChallenge.eraseHandler b

private theorem tagObserve_eq (b : Bool) (F : TagAddr PK M C Salt → K)
    (p : UChallenge.Prog (TagAddr PK M C Salt) K α) :
    UChallenge.fixed F (UChallenge.erase b p) = simulateQ (tagObserve b F) p :=
  (QueryImpl.simulateQ_compose _ _ p).symm

private theorem tagObserve_draw (b : Bool) (F : TagAddr PK M C Salt → K) (p : ProbComp α) :
    simulateQ (tagObserve b F) (liftM p : UChallenge.Prog (TagAddr PK M C Salt) K α) = p := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp
  | query_bind j t k ih =>
    change simulateQ (tagObserve b F)
      ((liftM (query (spec := PublicOracles ((TagAddr PK M C Salt ⊕ TagAddr PK M C Salt) →ₒ K)) (.inl j) t) :
          UChallenge.Prog (TagAddr PK M C Salt) K _) >>=
        fun x => (liftM (k x) : UChallenge.Prog (TagAddr PK M C Salt) K α)) = _
    rw [simulateQ_query_bind]
    change (simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
      (UChallenge.coin j t) >>= fun x =>
      simulateQ (tagObserve b F) (liftM (k x) : UChallenge.Prog (TagAddr PK M C Salt) K α)) = _
    rw [UChallenge.coin, simulateQ_query]; simp only [ih]; rfl

private theorem tagObserve_inl (b : Bool) (F : TagAddr PK M C Salt → K) (a : TagAddr PK M C Salt) :
    simulateQ (tagObserve b F) (UChallengeGame.label (.inl a)) = pure (F a) := by
  rw [UChallengeGame.label, simulateQ_query]
  change simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp) (UChallenge.read a) = _
  rw [UChallenge.read, simulateQ_query]; rfl

private theorem tagObserve_inr (b : Bool) (F : TagAddr PK M C Salt → K) (a : TagAddr PK M C Salt) :
    simulateQ (tagObserve b F) (UChallengeGame.label (.inr a)) = if b then ($ᵗ K) else pure (F a) := by
  cases b
  · rw [UChallengeGame.label, simulateQ_query]
    change simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp) (UChallenge.read a) = _
    rw [UChallenge.read, simulateQ_query]; rfl
  · rw [UChallengeGame.label, simulateQ_query]
    change simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
      (liftM ($ᵗ K) : PublicComp (TagAddr PK M C Salt →ₒ K) K) = _
    exact UChallengeGame.unif_forward _ _

private theorem tagEval_coin (G : M → Salt → R) (F : TagAddr PK M C Salt → K) (p : ProbComp α) :
    tagEval G F (liftCoins p) = p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind j i k ih =>
    change simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
      ((liftM (query (spec := PublicOracles (TagOracles PK M Salt C R K)) (Sum.inl j) i) :
          PublicComp (TagOracles PK M Salt C R K) _) >>= fun x => liftCoins (k x)) = _
    rw [simulateQ_query_bind]
    change (liftM (query (spec := unifSpec) j i) >>= fun x => tagEval G F (liftCoins (k x))) = _
    simp only [ih]

private theorem tag_dec_eval (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : TagAddr PK M C Salt → K) (pk : PK) (sk : SK) (s : M) (ct : C × Salt) :
    tagEval G F ((uTagged P).decaps ((sk, pk), s) ct) =
      pure (F (pk, (STU.checked P G pk sk ct).getD s, ct)) := by
  have hg (m : M) (salt : Salt) :
      simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
        (gCall (PK := PK) (C := C) (K := K) m salt) = pure (G m salt) := by
    unfold gCall
    exact simulateQ_query (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
      (query (spec := PublicOracles (TagOracles PK M Salt C R K)) (Sum.inr (Sum.inl ())) (m, salt))
  have hf (p' : PK) (x : M) (c' : C × Salt) :
      simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
        (fCall p' x c') = pure (F (p', x, c')) := by
    unfold fCall
    exact simulateQ_query (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
      (query (spec := PublicOracles (TagOracles PK M Salt C R K)) (Sum.inr (Sum.inr ())) (p', x, c'))
  unfold uTagged stTagged tagEval
  simp only [PKE.dec, simulateQ_bind, simulateQ_pure, Function.comp_def]
  cases h : P.dec sk ct.1 with
  | none =>
    simp [STU.checked, h, hf]
  | some m =>
    change simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
      ((gCall (PK := PK) (C := C) (K := K) m ct.2 >>= fun r =>
          pure (if ct.1 = P.enc pk m r then some m else none)) >>=
        fun m' => fCall pk (m'.getD s) ct) = _
    rw [simulateQ_bind]
    simp only [simulateQ_bind, hg, pure_bind, simulateQ_pure]
    rw [STU.checked, h]
    by_cases hc : ct.1 = P.enc pk m (G m ct.2) <;> simp [hc, hf]

private theorem tag_fixed_branch (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : TagAddr PK M C Salt → K) (u cap : ℕ) (b : Bool) (A : Attack u PK M Salt C R K) :
    evalDist (tagEval G F (Games.indCCAFixed (uTagged P) u cap b A)) =
    evalDist ((fun guess => guess == b) <$> UChallenge.fixed F
      (UChallenge.erase b (UMultiTouch.forget (tagMarked P G u cap A)))) := by
  rw [tagObserve_eq]
  have forget_draw {γ : Type} (q : ProbComp γ) :
      UMultiTouch.forget (liftM q : TagProg u PK M C Salt K γ) =
      (liftM q : UChallenge.Prog (TagAddr PK M C Salt) K γ) := by
    induction q using OracleComp.inductionOn with
    | pure => simp [UMultiTouch.forget]
    | failure => simp [UMultiTouch.forget]
    | query_bind n t k ih =>
      have h1 : (liftM ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= k) :
          TagProg u PK M C Salt K γ) =
        (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
          (.inl n) t) : TagProg u PK M C Salt K _) >>= fun x =>
          (liftM (k x) : TagProg u PK M C Salt K γ) := OracleComp.liftComp_bind _ _ _
      have h2 : (liftM ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= k) :
          UChallenge.Prog (TagAddr PK M C Salt) K γ) =
        (liftM (query (spec := PublicOracles ((TagAddr PK M C Salt ⊕ TagAddr PK M C Salt) →ₒ K))
          (.inl n) t) : UChallenge.Prog (TagAddr PK M C Salt) K _) >>= fun x =>
          (liftM (k x) : UChallenge.Prog (TagAddr PK M C Salt) K γ) := OracleComp.liftComp_bind _ _ _
      rw [h1, h2]
      unfold UMultiTouch.forget
      rw [simulateQ_query_bind]
      change ((liftM (query (spec := PublicOracles ((TagAddr PK M C Salt ⊕ TagAddr PK M C Salt) →ₒ K))
          (.inl n) t) : UChallenge.Prog (TagAddr PK M C Salt) K _) >>=
        fun x => UMultiTouch.forget (liftM (k x) : TagProg u PK M C Salt K γ)) = _
      simp only [ih]
  have hkeys :
      simulateQ (tagObserve b F) (UMultiTouch.forget (drawKeys (do
        let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
        let s ← liftM (STU.draw M)
        return (pk, (sk, pk), s)) u)) =
      tagEval G F (drawKeys (uTagged P).keygen u) := by
    have hone :
        simulateQ (tagObserve b F) (UMultiTouch.forget (do
          let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
          let s ← liftM (STU.draw M)
          return (pk, (sk, pk), s))) =
        tagEval G F (uTagged P).keygen := by
      have hl2 : tagEval G F (uTagged P).keygen =
          (do let (pk, sk) ← P.keygen; let s ← STU.draw M; return (pk, (sk, pk), s)) := by
        unfold uTagged stTagged tagEval
        simp only [simulateQ_bind, simulateQ_pure, Function.comp_def, bind_assoc, pure_bind]
        have hc1 := tagEval_coin G F P.keygen
        have hc2 := tagEval_coin G F (STU.draw M)
        unfold tagEval at hc1 hc2
        rw [hc1]; congr 1; funext ⟨pk, sk⟩; rw [hc2]
      rw [hl2]
      unfold UMultiTouch.forget
      simp only [simulateQ_bind, simulateQ_pure, Function.comp_def]
      change simulateQ (tagObserve b F) (UMultiTouch.forget (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))) >>= _ = _
      rw [forget_draw, tagObserve_draw]
      congr 1; funext ⟨pk, sk⟩
      change simulateQ (tagObserve b F) (UMultiTouch.forget (liftM (STU.draw M) : TagProg u PK M C Salt K M)) >>= _ = _
      rw [forget_draw, tagObserve_draw]
    have haux : ∀ n : ℕ,
        simulateQ (tagObserve b F) (UMultiTouch.forget (drawKeys (do
          let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
          let s ← liftM (STU.draw M)
          return (pk, (sk, pk), s)) n)) =
        tagEval G F (drawKeys (uTagged P).keygen n) := by
      intro n
      induction n with
      | zero => simp [drawKeys, UMultiTouch.forget, tagEval]
      | succ n ih =>
        simp only [drawKeys, UMultiTouch.forget, simulateQ_bind, simulateQ_pure,
          tagEval, Function.comp_def] at hone ih ⊢
        rw [hone, ih]
    exact haux u
  have hplay (keys : Fin u → PK × (SK × PK) × M) (B : OracleComp (Source u PK M Salt C R K) Bool)
      (h : Hist u cap (C × Salt)) :
      evalDist (simulateQ (tagObserve b F) (UMultiTouch.forget (tagMarkedPlay P G keys B h))) =
      evalDist (tagEval G F (Games.play (ccaHandler (uTagged P) keys b) B h)) := by
    let pl := (tagObserve b F) ∘ₛ (⟨fun | query i x => match i, x with
      | .inl n, t => OracleComp.lift (query (Sum.inl n) t)
      | .inr (), a => UChallengeGame.label (UMultiTouch.project a)⟩ :
      QueryImpl (PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
        (UChallenge.Prog (TagAddr PK M C Salt) K))
    have hfor_eq {γ : Type} (q : TagProg u PK M C Salt K γ) :
        simulateQ pl q = simulateQ (tagObserve b F) (UMultiTouch.forget q) := by
      unfold pl UMultiTouch.forget
      rw [QueryImpl.simulateQ_compose]
      congr 1
      apply congrArg (fun impl => simulateQ impl q)
      apply QueryImpl.ext; funext a z
      cases z with
      | query i x => rcases i with n | ⟨⟩ <;> rfl
    rw [← hfor_eq]
    unfold tagMarkedPlay Games.play tagEval
    apply UChallengeGame.sim_state_congr
    intro j t s
    have hpl_draw {γ : Type} (q : ProbComp γ) : simulateQ pl (liftM q : TagProg u PK M C Salt K γ) = q := by
      rw [hfor_eq, forget_draw, tagObserve_draw]
    cases j with
    | inl j =>
      rcases j with n | (⟨⟩ | ⟨⟩)
      · simp only [StateT.run_lift, simulateQ_map, tagMarkForward, simulateQ_query, pl]
        rw [QueryImpl.simulateQ_compose]
        change evalDist ((fun x => (x, s)) <$> simulateQ (tagObserve b F) (UChallenge.coin n t)) = _
        rw [UChallenge.coin, simulateQ_query]; rfl
      · rcases t with ⟨m, salt⟩
        simp only [StateT.run_lift, simulateQ_map, tagMarkForward, simulateQ_pure, simulateQ_query, tagHandler]
        rfl
      · simp only [StateT.run_lift, simulateQ_map, tagMarkForward, UMultiTouch.tagged, simulateQ_query, pl]
        rw [QueryImpl.simulateQ_compose]
        change evalDist ((fun x => (x, s)) <$> simulateQ (tagObserve b F) (UChallengeGame.label (.inl t))) =
          evalDist ((fun x => (x, s)) <$> pure (F t))
        rw [tagObserve_inl]
    | inr j =>
      rcases j with ⟨⟩ | ⟨⟩
      · apply UChallengeGame.challenge_congr
        have h1 : simulateQ pl (do
            let m ← (liftM (STU.draw M) : TagProg u PK M C Salt K M)
            let salt ← liftM (STU.draw Salt)
            let ct := (P.enc (keys t).1 m (G m salt), salt)
            let k ← UMultiTouch.tagged (.challenge t ((keys t).1, m, ct))
            return ((ct, k), ct)) =
          (do let m ← STU.draw M
              let salt ← STU.draw Salt
              let ct := (P.enc (keys t).1 m (G m salt), salt)
              (if b then ($ᵗ K) else pure (F ((keys t).1, m, ct))) >>= fun k => pure ((ct, k), ct)) := by
          simp only [simulateQ_bind, simulateQ_pure, hpl_draw, UMultiTouch.tagged, Function.comp_def]
          apply congrArg (STU.draw M).bind; funext m
          apply congrArg (STU.draw Salt).bind; funext salt
          have hlab : simulateQ pl (OracleComp.lift (query (Sum.inr ())
              (UMultiTouch.Request.challenge t ((keys t).1, m, P.enc (keys t).1 m (G m salt), salt)))) =
              if b then ($ᵗ K) else pure (F ((keys t).1, m, P.enc (keys t).1 m (G m salt), salt)) := by
            unfold pl; rw [QueryImpl.simulateQ_compose]
            have hq : simulateQ (⟨fun | query i x => match i, x with
                | .inl n, t => OracleComp.lift (query (Sum.inl n) t)
                | .inr (), a => UChallengeGame.label (UMultiTouch.project a)⟩ :
                QueryImpl (PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                  (UChallenge.Prog (TagAddr PK M C Salt) K))
                (OracleComp.lift (query (Sum.inr ())
                  (UMultiTouch.Request.challenge t ((keys t).1, m, P.enc (keys t).1 m (G m salt), salt)))) =
                UChallengeGame.label (.inr ((keys t).1, m, P.enc (keys t).1 m (G m salt), salt)) :=
              simulateQ_query _ _
            rw [hq]; exact tagObserve_inr b F _
          rw [hlab]
        have h2 : simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp) (do
            let (ct, realKey) ← (uTagged P).encaps (keys t).1
            let fresh ← (@liftM ProbComp (PublicComp (TagOracles PK M Salt C R K))
              (instMonadLiftTOfMonadLift ProbComp (OracleComp unifSpec) (PublicComp (TagOracles PK M Salt C R K)))
              K (Games.uniform K))
            return ((ct, if b then fresh else realKey), ct)) =
          (do let m ← STU.draw M
              let salt ← STU.draw Salt
              let ct := (P.enc (keys t).1 m (G m salt), salt)
              let fresh ← Games.uniform K
              return ((ct, if b then fresh else F ((keys t).1, m, ct)), ct)) := by
          have hg (m : M) (salt : Salt) : simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
              (gCall (PK := PK) (C := C) (K := K) m salt) = pure (G m salt) := by
            unfold gCall
            exact simulateQ_query (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
              (query (spec := PublicOracles (TagOracles PK M Salt C R K)) (Sum.inr (Sum.inl ())) (m, salt))
          have hf (m : M) (ct : C × Salt) : simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
              (fCall (keys t).1 m ct) = pure (F ((keys t).1, m, ct)) := by
            unfold fCall
            exact simulateQ_query (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp)
              (query (spec := PublicOracles (TagOracles PK M Salt C R K)) (Sum.inr (Sum.inr ())) ((keys t).1, m, ct))
          have hc1 := tagEval_coin G F (STU.draw M)
          have hc2 := tagEval_coin G F (STU.draw Salt)
          have hu := UChallengeGame.unif_forward (tagHandler G F) (Games.uniform K)
          unfold tagEval at hc1 hc2
          unfold uTagged stTagged
          simp only [PKE.enc, simulateQ_bind, simulateQ_pure, hc1, hc2, hg, hf, hu,
            bind_assoc, pure_bind, Function.comp_def]
        rw [h1, h2]
        rw [evalDist_bind (STU.draw M), evalDist_bind (STU.draw M)]; congr 1; funext m
        dsimp only [Function.comp_apply]
        rw [evalDist_bind (STU.draw Salt), evalDist_bind (STU.draw Salt)]; congr 1; funext salt
        dsimp only [Function.comp_apply]
        exact UChallengeGame.key_answer b (F ((keys t).1, m, P.enc (keys t).1 m (G m salt), salt))
          (fun k => (((P.enc (keys t).1 m (G m salt), salt), k), (P.enc (keys t).1 m (G m salt), salt)))
      · obtain ⟨i, ct⟩ := t
        change evalDist (simulateQ pl (if ct ∈ s.entries i then pure (none, s) else _)) =
          evalDist (tagEval G F (do let r ← allowedDecaps (uTagged P) (fun j => (keys j).2) s i ct; pure (r, s)))
        by_cases mem : ct ∈ s.entries i
        · simp [allowedDecaps, mem, tagEval]
        · simp only [if_neg mem, allowedDecaps, tagEval, simulateQ_bind, simulateQ_map, simulateQ_pure,
            Function.comp_def]
          have hd := tag_dec_eval P G F (keys i).2.1.2 (keys i).2.1.1 (keys i).2.2 ct
          change simulateQ (idOracle ++ₛₒ tagHandler G F : QueryImpl _ ProbComp) _ = _ at hd
          rw [hd, map_pure, pure_bind]
          have hl : simulateQ pl (UMultiTouch.tagged (.decaps i ((keys i).2.1.2,
              (STU.checked P G (keys i).2.1.2 (keys i).2.1.1 ct).getD (keys i).2.2, ct))) =
              pure (F ((keys i).2.1.2, (STU.checked P G (keys i).2.1.2 (keys i).2.1.1 ct).getD (keys i).2.2, ct)) := by
            unfold pl UMultiTouch.tagged; rw [QueryImpl.simulateQ_compose]
            have hq : simulateQ (⟨fun | query i x => match i, x with
                | .inl n, t => OracleComp.lift (query (Sum.inl n) t)
                | .inr (), a => UChallengeGame.label (UMultiTouch.project a)⟩ :
                QueryImpl (PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                  (UChallenge.Prog (TagAddr PK M C Salt) K))
                (OracleComp.lift (query (Sum.inr ())
                  (UMultiTouch.Request.decaps i ((keys i).2.1.2,
                    (STU.checked P G (keys i).2.1.2 (keys i).2.1.1 ct).getD (keys i).2.2, ct)))) =
                UChallengeGame.label (.inl ((keys i).2.1.2,
                  (STU.checked P G (keys i).2.1.2 (keys i).2.1.1 ct).getD (keys i).2.2, ct)) :=
              simulateQ_query _ _
            rw [hq]; exact tagObserve_inl b F _
          rw [hl, pure_bind]
  simp only [Games.indCCAFixed, tagMarked, UMultiTouch.forget, simulateQ_bind, simulateQ_pure,
    tagEval, map_eq_bind_pure_comp, bind_assoc, pure_bind, Function.comp_def] at hkeys ⊢
  rw [hkeys]
  simp only [evalDist_bind, Function.comp_def, evalDist_pure]
  congr 1; funext keys
  have hp := hplay keys (A fun i => (keys i).1) (Hist.empty : Hist u cap (C × Salt))
  unfold tagEval UMultiTouch.forget at hp
  rw [hp]

private theorem tag_indCCA_to_touch (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : Attack u PK M Salt C R K)
    (ok : probFailure (runROM (Games.indCCA (uTagged P) u cap A)) = 0) :
    indAdvantage (runROM (Games.indCCA (uTagged P) u cap A)) ok ≤
      mean (fun g : M × Salt → R =>
        (probOutput (UChallenge.touch (UMultiTouch.forget (tagMarked P (fun m s => g (m, s)) u cap A))) true).toReal) := by
  let game := Games.indCCA (uTagged P) u cap A
  let sc := fun g : M × Salt → R => Games.runROM (tagFixG (fun m s => g (m, s)) game)
  let T := fun g : M × Salt → R =>
    (probOutput (UChallenge.touch (UMultiTouch.forget (tagMarked P (fun m s => g (m, s)) u cap A))) true).toReal
  have E : (probOutput (runROM game) true).toReal = mean (fun g => (probOutput (sc g) true).toReal) :=
    tag_averageG game true
  rw [Games.indAdvantage_eq]
  change 2 * |(probOutput (runROM game) true).toReal - 1 / 2| ≤ mean T
  rw [E, ← mean_const (X := M × Salt → R) (1 / 2), mean_sub]
  calc
    _ ≤ 2 * mean (fun g => |(probOutput (sc g) true).toReal - 1 / 2|) :=
      mul_le_mul_of_nonneg_left (abs_mean_le _) (by norm_num)
    _ = mean (fun g => 2 * |(probOutput (sc g) true).toReal - 1 / 2|) := by
      simp only [mean, ← Finset.mul_sum, mul_div_assoc]
    _ ≤ mean T := by
      apply mean_le; intro g
      let p := UMultiTouch.forget (tagMarked P (fun m s => g (m, s)) u cap A)
      have hok : probFailure (sc g) = 0 := tag_complete_fixed game ok g
      have hmix (y : Bool) :
          2 * (probOutput (sc g) y).toReal =
            (probOutput (UChallenge.world false p) (if y then false else true)).toReal +
            (probOutput (UChallenge.world true p) (if y then true else false)).toReal := by
        unfold sc UChallenge.world
        rw [MixedROM.runROM_as_mean, MixedROM.runROM_as_mean, MixedROM.runROM_as_mean]
        apply UScoring.avg_linear; intro F
        rw [fixed_tagFixG]
        have hlaw : tagEval (fun m s => g (m, s)) F game =
            Games.uniform Bool >>= fun b => tagEval (fun m s => g (m, s)) F (Games.indCCAFixed (uTagged P) u cap b A) := by
          unfold game Games.indCCA tagEval
          rw [simulateQ_bind]
          congr 1
          exact UChallengeGame.unif_forward (tagHandler (fun m s => g (m, s)) F) (Games.uniform Bool)
        rw [hlaw, UScoring.fair]
        have each (b : Bool) :
            (probOutput (tagEval (fun m s => g (m, s)) F (Games.indCCAFixed (uTagged P) u cap b A)) y).toReal =
            (probOutput (UChallenge.fixed F (UChallenge.erase b p)) (if y then b else !b)).toReal :=
          (congrArg (fun d : OptionT PMF Bool => (d.run (some y)).toReal)
            (tag_fixed_branch P (fun m s => g (m, s)) F u cap b A)).trans (UScoring.score_bit _ b y)
        change (probOutput (tagEval (fun m s => g (m, s)) F (Games.indCCAFixed (uTagged P) u cap false A)) y).toReal +
            (probOutput (tagEval (fun m s => g (m, s)) F (Games.indCCAFixed (uTagged P) u cap true A)) y).toReal = _
        rw [each false, each true]
        cases y <;> rfl
      have htot := UScoring.bool_total (sc g)
      have htf := UScoring.bool_total (UChallenge.world false p)
      have htt := UScoring.bool_total (UChallenge.world true p)
      have hmt := hmix true
      have hmf := hmix false
      simp only [if_true, Bool.false_eq_true, if_false] at hmt hmf
      have hfail0 : (probFailure (sc g)).toReal = 0 := by simp [hok]
      have hf_nn : 0 ≤ (probFailure (UChallenge.world false p)).toReal := ENNReal.toReal_nonneg
      have ht_nn : 0 ≤ (probFailure (UChallenge.world true p)).toReal := ENNReal.toReal_nonneg
      have hgap := UChallenge.challenge_gap p
      have h2 : |(2 : ℝ)| = 2 := abs_of_pos (by norm_num)
      have hdbl : 2 * |(probOutput (sc g) true).toReal - 1 / 2| =
          |2 * (probOutput (sc g) true).toReal - 1| := by
        calc 2 * |(probOutput (sc g) true).toReal - 1 / 2|
            = |(2 : ℝ)| * |(probOutput (sc g) true).toReal - 1 / 2| := by rw [h2]
          _ = |(2 : ℝ) * ((probOutput (sc g) true).toReal - 1 / 2)| := (abs_mul ..).symm
          _ = _ := by congr 1; ring
      rw [hdbl]
      have hwf0 : (probFailure (UChallenge.world false p)).toReal = 0 := by linarith
      have hsgn : 2 * (probOutput (sc g) true).toReal - 1 =
          (probOutput (UChallenge.world true p) true).toReal -
          (probOutput (UChallenge.world false p) true).toReal := by linarith
      rw [hsgn, abs_sub_comm]
      exact hgap

/-! ### Step 3: Tight per-user counting of `repeated`, `earlierSame`, `laterOther = 0` on injective keys -/

private def tagEvent (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ) (A : Attack u PK M Salt C R K)
    (r : UMultiTouch.Reason) : ℝ :=
  (probEvent (UMultiTouch.diagnose (tagMarkedPlay P G ks (A fun i => (ks i).1)
    (Hist.empty : Hist u cap (C × Salt)))) (UMultiTouch.hasReason r)).toReal

private theorem diag_split (d : ProbComp (UMultiTouch.Cert (TagAddr PK M C Salt))) :
    (probOutput (Option.isSome <$> d) true).toReal =
      (probEvent d (UMultiTouch.hasReason .candidate)).toReal +
      (probEvent d (UMultiTouch.hasReason .incorrect)).toReal +
      (probEvent d (UMultiTouch.hasReason .earlierSame)).toReal +
      (probEvent d (UMultiTouch.hasReason .earlierOther)).toReal +
      (probEvent d (UMultiTouch.hasReason .laterSame)).toReal +
      (probEvent d (UMultiTouch.hasReason .laterOther)).toReal +
      (probEvent d (UMultiTouch.hasReason .repeated)).toReal := by
  have heq : probOutput (Option.isSome <$> d) true =
      probEvent d (UMultiTouch.hasReason .candidate) +
      probEvent d (UMultiTouch.hasReason .incorrect) +
      probEvent d (UMultiTouch.hasReason .earlierSame) +
      probEvent d (UMultiTouch.hasReason .earlierOther) +
      probEvent d (UMultiTouch.hasReason .laterSame) +
      probEvent d (UMultiTouch.hasReason .laterOther) +
      probEvent d (UMultiTouch.hasReason .repeated) := by
    simp only [probOutput_map_eq_tsum_ite, probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
    apply tsum_congr
    rintro (_ | ⟨r, a⟩)
    · simp [UMultiTouch.hasReason]
    · cases r <;> simp [UMultiTouch.hasReason]
  rw [heq]
  have h0 : ∀ r, probEvent d (UMultiTouch.hasReason r) ≠ ⊤ := fun _ => probEvent_ne_top
  have h2 := ENNReal.add_ne_top.mpr ⟨h0 .candidate, h0 .incorrect⟩
  have h3 := ENNReal.add_ne_top.mpr ⟨h2, h0 .earlierSame⟩
  have h4 := ENNReal.add_ne_top.mpr ⟨h3, h0 .earlierOther⟩
  have h5 := ENNReal.add_ne_top.mpr ⟨h4, h0 .laterSame⟩
  have h6 := ENNReal.add_ne_top.mpr ⟨h5, h0 .laterOther⟩
  rw [ENNReal.toReal_add h6 (h0 .repeated), ENNReal.toReal_add h5 (h0 .laterOther),
      ENNReal.toReal_add h4 (h0 .laterSame), ENNReal.toReal_add h3 (h0 .earlierOther),
      ENNReal.toReal_add h2 (h0 .earlierSame), ENNReal.toReal_add (h0 .candidate) (h0 .incorrect)]

private theorem diag_bind_keys (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : Attack u PK M Salt C R K) :
    (probOutput (UChallenge.touch (UMultiTouch.forget (tagMarked P G u cap A))) true).toReal =
      UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u) fun ks =>
        (probOutput (Option.isSome <$> UMultiTouch.diagnose
          (tagMarkedPlay P G ks (A fun i => (ks i).1) (Hist.empty : Hist u cap (C × Salt)))) true).toReal := by
  rw [UMultiTouch.touch_eq]
  unfold tagMarked
  have liftBind {X Y : Type} (d : ProbComp X) (f : X → ProbComp Y) :
      (liftM (d >>= f) : TagProg u PK M C Salt K Y) = (liftM d >>= fun x => liftM (f x)) :=
    OracleComp.liftComp_bind _ _ _
  have hkeys :
      drawKeys (do
        let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
        let s ← liftM (STU.draw M)
        return (pk, (sk, pk), s)) u =
      (liftM (STEventTrace.keys (UKeySeparation.keyDraw P) u) :
        TagProg u PK M C Salt K (Fin u → PK × (SK × PK) × M)) := by
    have hone : (do
        let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
        let s ← liftM (STU.draw M)
        return (pk, (sk, pk), s)) =
        (liftM (UKeySeparation.keyDraw P) : TagProg u PK M C Salt K (PK × (SK × PK) × M)) := by
      unfold UKeySeparation.keyDraw
      rw [liftBind]; congr 1; funext ⟨pk, sk⟩; rw [liftBind]; rfl
    have haux : ∀ n : ℕ,
        drawKeys (do
          let (pk, sk) ← (liftM P.keygen : TagProg u PK M C Salt K (PK × SK))
          let s ← liftM (STU.draw M)
          return (pk, (sk, pk), s)) n =
        (liftM (STEventTrace.keys (UKeySeparation.keyDraw P) n) :
          TagProg u PK M C Salt K (Fin n → PK × (SK × PK) × M)) := by
      intro n
      induction n with
      | zero => simp [drawKeys, STEventTrace.keys]
      | succ n ih =>
        simp only [drawKeys, STEventTrace.keys]
        rw [ih, hone, liftBind]; congr 1; funext x; rw [liftBind]; congr 1
    exact haux u
  rw [hkeys]
  have hdiag_draw {X Y : Type} (d : ProbComp X) (f : X → TagProg u PK M C Salt K Y) :
      probOutput (Option.isSome <$> UMultiTouch.diagnose ((liftM d : TagProg u PK M C Salt K X) >>= f)) true =
      probOutput (d >>= fun x => Option.isSome <$> UMultiTouch.diagnose (f x)) true := by
    induction d using OracleComp.inductionOn with
    | pure x => simp [UMultiTouch.diagnose]
    | failure =>
      have hf : (liftM (failure : ProbComp X) : TagProg u PK M C Salt K X) = failure := rfl
      rw [hf, failure_bind, failure_bind]
      simp [UMultiTouch.diagnose, UMultiTouch.diagnoseTree]
    | query_bind n t k ih =>
      have hl : (liftM ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= k) : TagProg u PK M C Salt K X) =
          (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K)) (.inl n) t) :
            TagProg u PK M C Salt K _) >>=
            fun y => (liftM (k y) : TagProg u PK M C Salt K X) := OracleComp.liftComp_bind _ _ _
      rw [hl, bind_assoc, bind_assoc]
      change probOutput (Option.isSome <$> ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= fun y =>
        UMultiTouch.diagnose ((liftM (k y) : TagProg u PK M C Salt K X) >>= f))) true = _
      rw [map_bind, probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
      apply tsum_congr; intro y; rw [ih y]
  have hmap_bind {X Y : Type} (p : TagProg u PK M C Salt K X) (g : X → Y) :
      UMultiTouch.diagnose (p >>= fun x => pure (g x)) = UMultiTouch.diagnose p := by
    have aux (c : UMultiTouch.Seen (Fin u) (TagAddr PK M C Salt) K)
        (own : TagAddr PK M C Salt → Option (Fin u)) :
        UMultiTouch.diagnoseTree (p >>= fun x => pure (g x)).run c own =
        UMultiTouch.diagnoseTree p.run c own := by
      induction p using OracleComp.inductionOn generalizing c own with
      | pure _ | failure => rfl
      | query_bind i x k ih =>
        rcases i with n | ⟨⟩
        · change (liftM (query (spec := unifSpec) n x) : ProbComp _) >>= _ = _
          congr 1; funext y; exact ih y c own
        · cases x with
          | publicF a v =>
            change UMultiTouch.ordinary c own a (.pub v) _ = UMultiTouch.ordinary c own a (.pub v) _
            unfold UMultiTouch.ordinary
            cases own a with
            | some _ => rfl
            | none => cases c a with
              | some _ => exact ih _ _ own
              | none => exact congrArg ($ᵗ K).bind (funext fun y => ih y _ own)
          | decaps j a =>
            change UMultiTouch.ordinary c own a (.dec j) _ = UMultiTouch.ordinary c own a (.dec j) _
            unfold UMultiTouch.ordinary
            cases own a with
            | some _ => rfl
            | none => cases c a with
              | some _ => exact ih _ _ own
              | none => exact congrArg ($ᵗ K).bind (funext fun y => ih y _ own)
          | challenge j a =>
            change UMultiTouch.diagnoseTree (.roll (query (spec := PublicOracles _) (.inr ()) (.challenge j a)) _) c own =
              UMultiTouch.diagnoseTree (.roll (query (spec := PublicOracles _) (.inr ()) (.challenge j a)) _) c own
            simp only [UMultiTouch.diagnoseTree]
            cases own a with
            | some _ => rfl
            | none => cases c a with
              | some _ => rfl
              | none => exact congrArg ($ᵗ K).bind (funext fun y => ih y c _)
    exact aux _ _
  rw [hdiag_draw]
  simp only [hmap_bind]
  exact UCCAAverage.bind_mass _ _ true

/-- Key-tagged invariant on `own` and `c`: every owned address `(pk', m, ct)`
with owner `j` satisfies `pk' = (ks j).1` and `ct ∈ h.entries j`; every
decapsulation-cached address `(pk', m, ct)` with source `.dec j` satisfies
`pk' = (ks j).1`. Under injective `pk`, this forces `laterSame = 0`,
`laterOther = 0`, and `earlierOther = 0`! -/
private def invOwn (ks : Fin u → PK × (SK × PK) × M) (h : Hist u cap (C × Salt))
    (own : TagAddr PK M C Salt → Option (Fin u)) : Prop :=
  ∀ a j, own a = some j → a.1 = (ks j).1 ∧ a.2.2 ∈ h.entries j

private def invSeen (ks : Fin u → PK × (SK × PK) × M)
    (c : UMultiTouch.Seen (Fin u) (TagAddr PK M C Salt) K) : Prop :=
  ∀ a v j, c a = some (v, .dec j) → a.1 = (ks j).1

private def noBadReason : UMultiTouch.Cert (TagAddr PK M C Salt) → Prop
  | some (.laterSame, _) | some (.laterOther, _) | some (.earlierOther, _) => False
  | _ => True

private theorem tag_no_cross_or_later (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (hpk_eq : ∀ j, (ks j).2.1.2 = (ks j).1)
    (hinj : Function.Injective fun i => (ks i).1)
    (atk : OracleComp (Source u PK M Salt C R K) α)
    (h : Hist u cap (C × Salt)) (c : UMultiTouch.Seen (Fin u) (TagAddr PK M C Salt) K)
    (own : TagAddr PK M C Salt → Option (Fin u))
    (ho : invOwn ks h own) (hc : invSeen ks c) :
    ∀ x ∈ (UMultiTouch.diagnoseTree (tagMarkedPlay P G ks atk h).run c own).support, noBadReason x := by
  induction atk using OracleComp.inductionOn generalizing h c own with
  | pure _ | failure =>
    intro x hx; simp [tagMarkedPlay, UMultiTouch.diagnoseTree] at hx; subst hx; trivial
  | query_bind i t k ih =>
    simp only [tagMarkedPlay, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · intro x hx
      obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hx
      exact ih y h c own ho hc x hy
    · rcases t with ⟨m, s⟩
      exact ih (G m s) h c own ho hc
    · intro x hx
      let fpub := fun j => decide (t.1 = (ks j).1 ∧ STU.checked P G (ks j).2.1.2 (ks j).2.1.1 t.2.2 = some t.2.1)
      change x ∈ (UMultiTouch.ordinary c own t (.pub fpub) (fun v c' =>
          UMultiTouch.diagnoseTree (tagMarkedPlay P G ks (k v) h).run c' own)).support at hx
      unfold UMultiTouch.ordinary at hx
      cases ho' : own t with
      | some j =>
        simp [ho'] at hx; subst hx
        simp only [UMultiTouch.classify, UMultiTouch.publicReason]
        split <;> trivial
      | none =>
        simp [ho'] at hx
        cases hc' : c t with
        | some z =>
          obtain ⟨v, old⟩ := z
          simp [hc'] at hx
          have hc2 : invSeen ks (Function.update c t (some (v, UMultiTouch.latest (.pub fpub) old))) := by
            intro a w j heq
            by_cases e : a = t
            · subst e; simp [UMultiTouch.latest] at heq
            · rw [Function.update_of_ne e] at heq; exact hc a w j heq
          exact ih v h _ own ho hc2 x hx
        | none =>
          simp [hc'] at hx
          obtain ⟨v, hv⟩ := hx
          have hc2 : invSeen ks (Function.update c t (some (v, .pub fpub))) := by
            intro a w j heq
            by_cases e : a = t
            · subst e; simp at heq
            · rw [Function.update_of_ne e] at heq; exact hc a w j heq
          exact ih v h _ own ho hc2 x hv
    · change ∀ x ∈ (UMultiTouch.diagnoseTree ((Games.challenge t _ h >>= _).run) c own).support, _
      by_cases room : (h.entries t).length < cap
      · rw [Games.challenge, dif_pos room]
        simp only [bind_assoc, pure_bind]
        intro x hx
        have hdraw {X : Type} (d : ProbComp X)
            (f : X → TagProg u PK M C Salt K (α × Hist u cap (C × Salt)))
            (z : UMultiTouch.Cert (TagAddr PK M C Salt))
            (hz : z ∈ (UMultiTouch.diagnoseTree ((liftM d >>= f).run) c own).support) :
            z = none ∨ ∃ y : X, z ∈ (UMultiTouch.diagnoseTree (f y).run c own).support := by
          induction d using OracleComp.inductionOn generalizing z with
          | pure a => exact Or.inr ⟨a, hz⟩
          | failure =>
            left
            change z ∈ (pure (none : UMultiTouch.Cert (TagAddr PK M C Salt)) : ProbComp _).support at hz
            simpa using hz
          | query_bind n q r ihr =>
            have hl : (liftM ((liftM (query (spec := unifSpec) n q) : ProbComp _) >>= r) :
                TagProg u PK M C Salt K X) =
              (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                (.inl n) q) : TagProg u PK M C Salt K _) >>=
                fun y => (liftM (r y) : TagProg u PK M C Salt K X) := OracleComp.liftComp_bind _ _ _
            rw [hl, bind_assoc] at hz
            change z ∈ ((liftM (query (spec := unifSpec) n q) : ProbComp _) >>= fun y =>
              UMultiTouch.diagnoseTree (((liftM (r y) : TagProg u PK M C Salt K X) >>= f).run) c own).support at hz
            obtain ⟨y, _, hz'⟩ := (mem_support_bind_iff ..).mp hz
            exact ihr y z hz'
        rcases hdraw (STU.draw M) _ x hx with rfl | ⟨m, hx1⟩
        · trivial
        rcases hdraw (STU.draw Salt) _ x hx1 with rfl | ⟨s, hx2⟩
        · trivial
        let t' : Fin u := t
        let ct := (P.enc (ks t').1 m (G m s), s)
        let a : TagAddr PK M C Salt := ((ks t').1, m, ct)
        change x ∈ (UMultiTouch.diagnoseTree (.roll
          (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K)) (.inr ())
            (.challenge t' a))
          (fun y => (tagMarkedPlay P G ks (k (ct, y)) (h.record t' ct room)).run)) c own).support at hx2
        rw [UMultiTouch.diagnoseTree] at hx2
        cases ho' : own a with
        | some j => simp [ho'] at hx2; subst hx2; trivial
        | none =>
          simp [ho'] at hx2
          cases hc' : c a with
          | some z =>
            obtain ⟨v, src⟩ := z
            simp [hc'] at hx2; subst hx2
            cases src with
            | pub f =>
              simp only [UMultiTouch.classify, UMultiTouch.publicReason]
              by_cases hf : f t' = true <;> simp [hf, noBadReason]
            | dec j =>
              have hpk : a.1 = (ks j).1 := hc a v j hc'
              have hj : t' = j := hinj hpk
              subst hj; simp [UMultiTouch.classify, noBadReason]
          | none =>
            simp [hc'] at hx2
            obtain ⟨y, hy⟩ := hx2
            have ho2 : invOwn ks (h.record t' ct room) (Function.update own a (some t')) := by
              intro b j hbj
              by_cases e : b = a
              · subst e; simp at hbj; subst hbj; exact ⟨rfl, by rw [Hist.record_self]; exact List.mem_cons_self⟩
              · rw [Function.update_of_ne e] at hbj
                obtain ⟨h1, h2⟩ := ho b j hbj
                by_cases ej : j = t'
                · subst ej; exact ⟨h1, by rw [Hist.record_self]; exact List.mem_cons_of_mem _ h2⟩
                · exact ⟨h1, by simp [Hist.record_other, ej, h2]⟩
            exact ih (ct, y) (h.record t' ct room) c _ ho2 hc x hy
      · rw [Games.challenge, dif_neg room]
        intro x hx; simp [UMultiTouch.diagnoseTree] at hx; subst hx; trivial
    · obtain ⟨j, ct⟩ := t
      let m' := (STU.checked P G (ks j).2.1.2 (ks j).2.1.1 ct).getD (ks j).2.2
      let a : TagAddr PK M C Salt := ((ks j).2.1.2, m', ct)
      let step : TagProg u PK M C Salt K (Option K × Hist u cap (C × Salt)) :=
        if ct ∈ h.entries j then pure (none, h)
        else (do let v ← UMultiTouch.tagged (.decaps j a); pure (some v, h))
      have heq_step :
          ((tagMarkForward P G ks ++ₛₒ tagMarkService (cap := cap) P G ks :
            QueryImpl (Source u PK M Salt C R K) (StateT (Hist u cap (C × Salt)) (TagProg u PK M C Salt K))).impl
              (query (spec := Source u PK M Salt C R K) (.inr (.inr ())) (j, ct))).run h = step := rfl
      rw [heq_step]
      by_cases mem : ct ∈ h.entries j
      · intro x hx
        simp only [step, if_pos mem, pure_bind] at hx
        exact ih none h c own ho hc x hx
      · intro x hx
        simp only [step, if_neg mem, bind_assoc, pure_bind] at hx
        have hx' : x ∈ (UMultiTouch.ordinary c own a (.dec j) (fun v c' =>
            UMultiTouch.diagnoseTree (tagMarkedPlay P G ks (k (some v)) h).run c' own)).support := hx
        unfold UMultiTouch.ordinary at hx'
        cases ho' : own a with
        | some i =>
          obtain ⟨hpk, hct⟩ := ho a i ho'
          have hji : j = i := hinj ((hpk_eq j).symm.trans hpk)
          subst hji
          exact False.elim (mem hct)
        | none =>
          simp [ho'] at hx'
          cases hc' : c a with
          | some z =>
            obtain ⟨v, old⟩ := z
            simp [hc'] at hx'
            have hc2 : invSeen ks (Function.update c a (some (v, UMultiTouch.latest (.dec j) old))) := by
              intro b w i hbi
              by_cases e : b = a
              · subst e; simp at hbi
                cases old with
                | pub _ => simp [UMultiTouch.latest] at hbi
                | dec _ =>
                  simp only [UMultiTouch.latest, UMultiTouch.SourceOfRead.dec.injEq] at hbi
                  obtain ⟨_, rfl⟩ := hbi; exact hpk_eq j
              · rw [Function.update_of_ne e] at hbi; exact hc b w i hbi
            exact ih (some v) h _ own ho hc2 x hx'
          | none =>
            simp [hc'] at hx'
            obtain ⟨v, hv⟩ := hx'
            have hc2 : invSeen ks (Function.update c a (some (v, .dec j))) := by
              intro b w i hbi
              by_cases e : b = a
              · subst e; simp only [Function.update_self, Option.some.injEq, Prod.mk.injEq,
                  UMultiTouch.SourceOfRead.dec.injEq] at hbi
                obtain ⟨_, rfl⟩ := hbi; exact hpk_eq j
              · rw [Function.update_of_ne e] at hbi; exact hc b w i hbi
            exact ih (some v) h _ own ho hc2 x hv

/-- Tight within-user repeated-challenge + pre-challenge decapsulation bound on
injective keys: `u * C(cap, 2) / (|M|*|S|) + cap * qD / (|M|*|S|)` (ZERO `u`
factor on `qD`!). -/
private def repOrEarly : UMultiTouch.Cert (TagAddr PK M C Salt) → Bool
  | some (.repeated, _) | some (.earlierSame, _) => true
  | _ => false

private theorem tag_rep_early_bound (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (hpk_eq : ∀ j, (ks j).2.1.2 = (ks j).1)
    (hinj : Function.Injective fun i => (ks i).1)
    (cap qD : ℕ) (A : Attack u PK M Salt C R K)
    (hd : ∀ pub, Within dCost (A pub) qD) :
    tagEvent P G ks cap A .repeated + tagEvent P G ks cap A .earlierSame ≤
      ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
        ((Fintype.card M : ℝ) * Fintype.card Salt) := by
  let den : ℝ := (Fintype.card M : ℝ) * Fintype.card Salt
  have hden : 0 < den := mul_pos (Nat.cast_pos.mpr Fintype.card_pos) (Nat.cast_pos.mpr Fintype.card_pos)
  let pot (h : Hist u cap (C × Salt)) (ds : Fin u → Finset (M × Salt)) (n : ℕ) : ℝ :=
    ((∑ j : Fin u, (((cap - (h.entries j).length) * (h.entries j).length +
        (cap - (h.entries j).length).choose 2 +
        (cap - (h.entries j).length) * (ds j).card : ℕ) : ℝ)) +
     (cap : ℝ) * (n : ℝ)) / den
  have hpot_nn (h : Hist u cap (C × Salt)) (ds : Fin u → Finset (M × Salt)) (n : ℕ) : 0 ≤ pot h ds n :=
    div_nonneg (add_nonneg (Finset.sum_nonneg fun _ _ => Nat.cast_nonneg _) (mul_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _))) hden.le
  let win := fun p : ProbComp (UMultiTouch.Cert (TagAddr PK M C Salt)) =>
    (probOutput (repOrEarly <$> p) true).toReal
  have hbound :
      ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool)
        (h : Hist u cap (C × Salt)) (c : UMultiTouch.Seen (Fin u) (TagAddr PK M C Salt) K)
        (own : TagAddr PK M C Salt → Option (Fin u))
        (ds : Fin u → Finset (M × Salt)) (n : ℕ),
        (∀ a j, own a = some j → a.1 = (ks j).1) →
        (∀ j, (Finset.univ.filter fun ms : M × Salt =>
          own ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) = some j).card ≤ (h.entries j).length) →
        (∀ a v j, c a = some (v, .dec j) → a.1 = (ks j).1 ∧ (a.2.1, a.2.2.2) ∈ ds j) →
        Within dCost atk n →
        win (UMultiTouch.diagnoseTree (tagMarkedPlay P G ks atk h).run c own) ≤ pot h ds n := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure _ | failure =>
      intro h c own ds n _ _ _ _
      change (probOutput (repOrEarly <$> pure none) true).toReal ≤ pot h ds n
      simp [repOrEarly, hpot_nn]
    | query_bind i t k ih =>
      intro h c own ds n ho_pk ho_card hc_cov wd
      obtain ⟨dcost, dk⟩ := wd
      simp only [tagMarkedPlay, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
      rcases i with (r | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · change (probOutput (repOrEarly <$> ((liftM (query (spec := unifSpec) r t) : ProbComp _) >>= _)) true).toReal ≤ _
        rw [map_bind]
        exact STChance.bounded_continuation _ _ _ (hpot_nn h ds n)
          (fun y => ih y h c own ds n ho_pk ho_card hc_cov (dk y))
      · rcases t with ⟨m, s⟩
        exact ih (G m s) h c own ds n ho_pk ho_card hc_cov (dk _)
      · let fpub := fun j => decide (t.1 = (ks j).1 ∧ STU.checked P G (ks j).2.1.2 (ks j).2.1.1 t.2.2 = some t.2.1)
        change win (UMultiTouch.ordinary c own t (.pub fpub) (fun v c' =>
          UMultiTouch.diagnoseTree (tagMarkedPlay P G ks (k v) h).run c' own)) ≤ pot h ds n
        unfold UMultiTouch.ordinary
        cases ho' : own t with
        | some j =>
          change (probOutput (repOrEarly <$> pure _) true).toReal ≤ _
          simp only [UMultiTouch.classify, UMultiTouch.publicReason, map_pure]
          split <;> simp [repOrEarly, hpot_nn]
        | none =>
          cases hc' : c t with
          | some z =>
            obtain ⟨v, old⟩ := z
            apply ih v h _ own ds n ho_pk ho_card _ (dk v)
            intro a w j heq
            by_cases e : a = t
            · subst e; simp [UMultiTouch.latest] at heq
            · rw [Function.update_of_ne e] at heq; exact hc_cov a w j heq
          | none =>
            change (probOutput (repOrEarly <$> (($ᵗ K) >>= _)) true).toReal ≤ _
            rw [map_bind]
            apply STChance.bounded_continuation _ _ _ (hpot_nn h ds n); intro v
            apply ih v h _ own ds n ho_pk ho_card _ (dk v)
            intro a w j heq
            by_cases e : a = t
            · subst e; simp at heq
            · rw [Function.update_of_ne e] at heq; exact hc_cov a w j heq
      · change win (UMultiTouch.diagnoseTree ((Games.challenge t _ h >>= _).run) c own) ≤ pot h ds n
        by_cases room : (h.entries t).length < cap
        · rw [Games.challenge, dif_pos room]
          simp only [bind_assoc, pure_bind]
          have havg_m : ∀ (f : M → TagProg u PK M C Salt K (Bool × Hist u cap (C × Salt))),
              win (UMultiTouch.diagnoseTree ((liftM (STU.draw M) >>= f).run) c own) =
              mean (fun m => win (UMultiTouch.diagnoseTree (f m).run c own)) := by
            intro f
            have hd' : ∀ (d : ProbComp M),
                probOutput (repOrEarly <$> UMultiTouch.diagnoseTree ((liftM d >>= f).run) c own) true =
                probOutput (d >>= fun m => repOrEarly <$> UMultiTouch.diagnoseTree (f m).run c own) true := by
              intro d
              induction d using OracleComp.inductionOn with
              | pure x => simp
              | failure =>
                have hf : ((liftM (failure : ProbComp M) : TagProg u PK M C Salt K M) >>= f).run = pure none := by
                  have h0 : (liftM (failure : ProbComp M) : TagProg u PK M C Salt K M) = failure := rfl
                  rw [h0, failure_bind]; rfl
                rw [hf, failure_bind]
                simp [UMultiTouch.diagnoseTree, repOrEarly]
              | query_bind m' z' r' ihr' =>
                have hl : (liftM ((liftM (query (spec := unifSpec) m' z') : ProbComp _) >>= r') :
                    TagProg u PK M C Salt K M) =
                  (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                    (.inl m') z') : TagProg u PK M C Salt K _) >>=
                    fun y => (liftM (r' y) : TagProg u PK M C Salt K M) := OracleComp.liftComp_bind _ _ _
                rw [hl, bind_assoc, bind_assoc]
                have hq : probOutput (repOrEarly <$> ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K M) >>= f).run) c own)) true =
                    probOutput ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => repOrEarly <$> UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K M) >>= f).run) c own) true := by
                  rw [map_bind]
                change probOutput (repOrEarly <$> ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K M) >>= f).run) c own)) true = _
                rw [hq, probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
                apply tsum_congr; intro y; rw [ihr' y]
            simp only [win, hd', URepeated.avg_draw]
          have havg_s : ∀ (f : Salt → TagProg u PK M C Salt K (Bool × Hist u cap (C × Salt))),
              win (UMultiTouch.diagnoseTree ((liftM (STU.draw Salt) >>= f).run) c own) =
              mean (fun s => win (UMultiTouch.diagnoseTree (f s).run c own)) := by
            intro f
            have hd' : ∀ (d : ProbComp Salt),
                probOutput (repOrEarly <$> UMultiTouch.diagnoseTree ((liftM d >>= f).run) c own) true =
                probOutput (d >>= fun s => repOrEarly <$> UMultiTouch.diagnoseTree (f s).run c own) true := by
              intro d
              induction d using OracleComp.inductionOn with
              | pure x => simp
              | failure =>
                have hf : ((liftM (failure : ProbComp Salt) : TagProg u PK M C Salt K Salt) >>= f).run = pure none := by
                  have h0 : (liftM (failure : ProbComp Salt) : TagProg u PK M C Salt K Salt) = failure := rfl
                  rw [h0, failure_bind]; rfl
                rw [hf, failure_bind]
                simp [UMultiTouch.diagnoseTree, repOrEarly]
              | query_bind m' z' r' ihr' =>
                have hl : (liftM ((liftM (query (spec := unifSpec) m' z') : ProbComp _) >>= r') :
                    TagProg u PK M C Salt K Salt) =
                  (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                    (.inl m') z') : TagProg u PK M C Salt K _) >>=
                    fun y => (liftM (r' y) : TagProg u PK M C Salt K Salt) := OracleComp.liftComp_bind _ _ _
                rw [hl, bind_assoc, bind_assoc]
                have hq : probOutput (repOrEarly <$> ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K Salt) >>= f).run) c own)) true =
                    probOutput ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => repOrEarly <$> UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K Salt) >>= f).run) c own) true := by
                  rw [map_bind]
                change probOutput (repOrEarly <$> ((liftM (query (spec := unifSpec) m' z') : ProbComp (Fin (m' + 1))) >>=
                    fun y => UMultiTouch.diagnoseTree (((liftM (r' y) : TagProg u PK M C Salt K Salt) >>= f).run) c own)) true = _
                rw [hq, probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
                apply tsum_congr; intro y; rw [ihr' y]
            simp only [win, hd', URepeated.avg_draw]
          rw [havg_m]; simp_rw [havg_s]
          let t' : Fin u := t
          have hroom : (h.entries t').length < cap := room
          let S_own : Finset (M × Salt) := Finset.univ.filter fun ms : M × Salt =>
            own ((ks t').1, ms.1, P.enc (ks t').1 ms.1 (G ms.1 ms.2), ms.2) = some t'
          let S_bad : Finset (M × Salt) := S_own ∪ ds t'
          let nextLen (j : Fin u) : ℕ := if j = t' then (h.entries t').length + 1 else (h.entries j).length
          let tailB : ℝ :=
            ((∑ j : Fin u, (((cap - nextLen j) * nextLen j +
                (cap - nextLen j).choose 2 + (cap - nextLen j) * (ds j).card : ℕ) : ℝ)) +
             (cap : ℝ) * (n : ℝ)) / den
          have htailB_nn : 0 ≤ tailB :=
            div_nonneg (add_nonneg (Finset.sum_nonneg fun _ _ => Nat.cast_nonneg _) (mul_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _))) hden.le
          have hpt (m : M) (s : Salt) :
              win (UMultiTouch.diagnoseTree (.roll
                (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K)) (.inr ())
                  (.challenge t' ((ks t').1, m, P.enc (ks t').1 m (G m s), s)))
                (fun y => (tagMarkedPlay P G ks (k ((P.enc (ks t').1 m (G m s), s), y))
                  (h.record t' (P.enc (ks t').1 m (G m s), s) hroom)).run)) c own) ≤
              (if (m, s) ∈ S_bad then (1 : ℝ) else 0) + tailB := by
            let ct := (P.enc (ks t').1 m (G m s), s)
            let a : TagAddr PK M C Salt := ((ks t').1, m, ct)
            rw [UMultiTouch.diagnoseTree]
            cases ho' : own a with
            | some j =>
              have hjt : j = t' := hinj (ho_pk a j ho').symm
              subst hjt
              have hmem : (m, s) ∈ S_bad := Finset.mem_union_left _ (Finset.mem_filter.mpr ⟨Finset.mem_univ _, ho'⟩)
              simp only [if_pos hmem, win, map_pure, repOrEarly, probOutput_pure, if_true, ENNReal.toReal_one]
              exact le_add_of_nonneg_right htailB_nn
            | none =>
              cases hc' : c a with
              | some z =>
                obtain ⟨v, src⟩ := z
                cases src with
                | pub f =>
                  simp only [win, map_pure, UMultiTouch.classify, UMultiTouch.publicReason]
                  have h0 : repOrEarly (some (if f t' = true then .candidate else .incorrect, a)) = false := by
                    split <;> rfl
                  rw [h0]; simp [probOutput_pure]; exact add_nonneg (by split <;> norm_num) htailB_nn
                | dec j =>
                  obtain ⟨hpk, hms⟩ := hc_cov a v j hc'
                  have hjt : j = t' := hinj hpk.symm
                  have hmem : (m, s) ∈ S_bad := Finset.mem_union_right _ (hjt ▸ hms)
                  simp only [if_pos hmem, win, map_pure, UMultiTouch.classify, hjt, Bool.false_eq_true,
                    ↓reduceIte, repOrEarly, probOutput_pure, ENNReal.toReal_one]
                  exact le_add_of_nonneg_right htailB_nn
              | none =>
                change (probOutput (repOrEarly <$> (($ᵗ K) >>= _)) true).toReal ≤ _
                rw [map_bind]
                refine (STChance.bounded_continuation _ _ tailB htailB_nn fun y => ?_).trans
                  (le_add_of_nonneg_left (by split <;> norm_num))
                have hrec := ih (ct, y) (h.record t' ct hroom) c (Function.update own a (some t')) ds n
                  (fun b j hbj => by
                    by_cases eb : b = a
                    · subst eb; simp at hbj; subst hbj; rfl
                    · rw [Function.update_of_ne eb] at hbj; exact ho_pk b j hbj)
                  (fun j => by
                    by_cases ej : j = t'
                    · subst ej
                      have hsub : (Finset.univ.filter fun ms : M × Salt =>
                          Function.update own a (some j) ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) = some j) ⊆
                          insert (m, s) S_own := by
                        intro ms hms
                        have h1 := (Finset.mem_filter.mp hms).2
                        by_cases em : ms = (m, s)
                        · exact em ▸ Finset.mem_insert_self _ _
                        · have hne : ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) ≠ a := by
                            intro heq; apply em
                            exact Prod.ext (congrArg (fun x => x.2.1) heq) (congrArg (fun x => x.2.2.2) heq)
                          rw [Function.update_of_ne hne] at h1
                          exact Finset.mem_insert_of_mem (Finset.mem_filter.mpr ⟨Finset.mem_univ _, h1⟩)
                      calc _ ≤ (insert (m, s) S_own).card := Finset.card_le_card hsub
                        _ ≤ S_own.card + 1 := Finset.card_insert_le _ _
                        _ ≤ (h.entries j).length + 1 := Nat.add_le_add_right (ho_card j) 1
                        _ = ((h.record j ct hroom).entries j).length := by simp
                    · have hsub : (Finset.univ.filter fun ms : M × Salt =>
                          Function.update own a (some t') ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) = some j) ⊆
                          Finset.univ.filter fun ms : M × Salt =>
                            own ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) = some j := by
                        intro ms hms
                        have h1 := (Finset.mem_filter.mp hms).2
                        have hne : ((ks j).1, ms.1, P.enc (ks j).1 ms.1 (G ms.1 ms.2), ms.2) ≠ a := fun heq => by
                          have hfst : (ks j).1 = (ks t').1 := congrArg (fun x : TagAddr PK M C Salt => x.1) heq
                          exact ej (hinj hfst)
                        rw [Function.update_of_ne hne] at h1
                        exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, h1⟩
                      exact (Finset.card_le_card hsub).trans (by simpa [Hist.record_other, ej] using ho_card j))
                  hc_cov (dk _)
                have heq_len : ∀ j, ((h.record t' ct hroom).entries j).length = nextLen j := by
                  intro j; by_cases ej : j = t' <;> simp [nextLen, ej, Hist.record_other]
                have hpeq : pot (h.record t' ct hroom) ds n = tailB := by
                  simp only [pot, tailB, heq_len]
                exact hpeq ▸ hrec
          have hmean_bad :
              mean (fun m : M => mean (fun s : Salt => if (m, s) ∈ S_bad then (1 : ℝ) else 0)) =
              (S_bad.card : ℝ) / den := by
            have hmp := (mean_prod (fun ms : M × Salt => if ms ∈ S_bad then (1 : ℝ) else 0)).symm
            rw [hmp]; unfold mean den
            rw [Fintype.card_prod, Nat.cast_mul, Finset.sum_boole]; simp
          have hcard_bad : S_bad.card ≤ (h.entries t').length + (ds t').card :=
            (Finset.card_union_le S_own (ds t')).trans (Nat.add_le_add_right (ho_card t') _)
          have havg_step := mean_le _ _ (fun m => mean_le _ _ (fun s => hpt m s))
          simp_rw [UCCAAverage.mean_add, mean_const] at havg_step
          rw [hmean_bad] at havg_step
          apply havg_step.trans
          have hsum_diff :
              (∑ j : Fin u, (((cap - (h.entries j).length) * (h.entries j).length +
                (cap - (h.entries j).length).choose 2 +
                (cap - (h.entries j).length) * (ds j).card : ℕ) : ℝ)) =
              (∑ j : Fin u, (((cap - nextLen j) * nextLen j +
                (cap - nextLen j).choose 2 +
                (cap - nextLen j) * (ds j).card : ℕ) : ℝ)) +
              (((h.entries t').length : ℝ) + ((ds t').card : ℝ)) := by
            rw [← Finset.add_sum_erase _ _ (Finset.mem_univ t'),
                ← Finset.add_sum_erase _ _ (Finset.mem_univ t')]
            have hrest :
                (∑ x ∈ Finset.univ.erase t', (((cap - (h.entries x).length) * (h.entries x).length +
                  (cap - (h.entries x).length).choose 2 +
                  (cap - (h.entries x).length) * (ds x).card : ℕ) : ℝ)) =
                ∑ x ∈ Finset.univ.erase t', (((cap - nextLen x) * nextLen x +
                  (cap - nextLen x).choose 2 +
                  (cap - nextLen x) * (ds x).card : ℕ) : ℝ) := by
              apply Finset.sum_congr rfl; intro x hx
              simp [nextLen, (Finset.mem_erase.mp hx).1]
            rw [hrest]
            have hnt : nextLen t' = (h.entries t').length + 1 := by simp [nextLen]
            rw [hnt]
            have h1 : cap - (h.entries t').length = (cap - ((h.entries t').length + 1)) + 1 := by omega
            have hch : (cap - (h.entries t').length).choose 2 =
                (cap - ((h.entries t').length + 1)).choose 2 + (cap - ((h.entries t').length + 1)) := by
              rw [h1, Nat.choose_succ_succ, Nat.choose_one_right, add_comm]
            have hnat : (cap - (h.entries t').length) * (h.entries t').length +
                (cap - (h.entries t').length).choose 2 + (cap - (h.entries t').length) * (ds t').card =
                ((cap - ((h.entries t').length + 1)) * ((h.entries t').length + 1) +
                  (cap - ((h.entries t').length + 1)).choose 2 +
                  (cap - ((h.entries t').length + 1)) * (ds t').card) +
                ((h.entries t').length + (ds t').card) := by
              rw [hch, h1]; ring
            have hreal : (((cap - (h.entries t').length) * (h.entries t').length +
                (cap - (h.entries t').length).choose 2 + (cap - (h.entries t').length) * (ds t').card : ℕ) : ℝ) =
                (((cap - ((h.entries t').length + 1)) * ((h.entries t').length + 1) +
                  (cap - ((h.entries t').length + 1)).choose 2 +
                  (cap - ((h.entries t').length + 1)) * (ds t').card : ℕ) : ℝ) +
                (((h.entries t').length : ℝ) + ((ds t').card : ℝ)) := by
              exact_mod_cast hnat
            linarith
          have hbad_le : (S_bad.card : ℝ) ≤ ((h.entries t').length : ℝ) + ((ds t').card : ℝ) := by
            exact_mod_cast hcard_bad
          unfold tailB pot
          rw [← add_div]
          apply div_le_div_of_nonneg_right _ hden.le
          linarith
        · rw [Games.challenge, dif_neg room]
          change (probOutput (repOrEarly <$> pure none) true).toReal ≤ pot h ds n
          simp [repOrEarly, hpot_nn]
      · obtain ⟨j, ct⟩ := t
        change 1 ≤ n at dcost
        let m' := (STU.checked P G (ks j).2.1.2 (ks j).2.1.1 ct).getD (ks j).2.2
        let a : TagAddr PK M C Salt := ((ks j).2.1.2, m', ct)
        change win (UMultiTouch.diagnoseTree (((if ct ∈ h.entries j then pure (none, h)
          else (do let v ← UMultiTouch.tagged (.decaps j a); pure (some v, h))) :
          TagProg u PK M C Salt K (Option K × Hist u cap (C × Salt))) >>=
            fun p => tagMarkedPlay P G ks (k p.1) p.2).run c own) ≤ pot h ds n
        by_cases mem : ct ∈ h.entries j
        · rw [if_pos mem, pure_bind]
          have hrec := ih none h c own ds (n - 1) ho_pk ho_card hc_cov (dk none)
          apply hrec.trans
          unfold pot
          apply div_le_div_of_nonneg_right _ hden.le
          have hn : ((n - 1 : ℕ) : ℝ) ≤ (n : ℝ) := Nat.cast_le.mpr (Nat.sub_le n 1)
          have hcap_nn : (0 : ℝ) ≤ cap := Nat.cast_nonneg _
          nlinarith
        · rw [if_neg mem, bind_assoc]; simp only [pure_bind]
          let ds' := Function.update ds j (insert (m', ct.2) (ds j))
          have hpot : pot h ds' (n - 1) ≤ pot h ds n := by
            unfold pot
            apply div_le_div_of_nonneg_right _ hden.le
            have hsum_le :
                (∑ i : Fin u, (((cap - (h.entries i).length) * (h.entries i).length +
                  (cap - (h.entries i).length).choose 2 +
                  (cap - (h.entries i).length) * (ds' i).card : ℕ) : ℝ)) ≤
                (∑ i : Fin u, (((cap - (h.entries i).length) * (h.entries i).length +
                  (cap - (h.entries i).length).choose 2 +
                  (cap - (h.entries i).length) * (ds i).card : ℕ) : ℝ)) + (cap : ℝ) := by
              rw [← Finset.add_sum_erase _ _ (Finset.mem_univ j),
                  ← Finset.add_sum_erase _ _ (Finset.mem_univ j)]
              have hrest :
                  (∑ i ∈ Finset.univ.erase j, (((cap - (h.entries i).length) * (h.entries i).length +
                    (cap - (h.entries i).length).choose 2 +
                    (cap - (h.entries i).length) * (ds' i).card : ℕ) : ℝ)) =
                  ∑ i ∈ Finset.univ.erase j, (((cap - (h.entries i).length) * (h.entries i).length +
                    (cap - (h.entries i).length).choose 2 +
                    (cap - (h.entries i).length) * (ds i).card : ℕ) : ℝ) := by
                apply Finset.sum_congr rfl; intro i hi
                simp [ds', Function.update_of_ne (Finset.mem_erase.mp hi).1]
              rw [hrest]
              have hins : (ds' j).card ≤ (ds j).card + 1 := by
                simp [ds', Function.update_self]; exact Finset.card_insert_le _ _
              have hterm : ((cap - (h.entries j).length) * (ds' j).card : ℕ) ≤
                  (cap - (h.entries j).length) * (ds j).card + cap := by
                calc _ ≤ (cap - (h.entries j).length) * ((ds j).card + 1) :=
                      Nat.mul_le_mul_left _ hins
                  _ = (cap - (h.entries j).length) * (ds j).card + (cap - (h.entries j).length) := by
                      rw [Nat.mul_add, Nat.mul_one]
                  _ ≤ _ := Nat.add_le_add_left (Nat.sub_le cap _) _
              have hterm' : (((cap - (h.entries j).length) * (h.entries j).length +
                  (cap - (h.entries j).length).choose 2 +
                  (cap - (h.entries j).length) * (ds' j).card : ℕ) : ℝ) ≤
                  (((cap - (h.entries j).length) * (h.entries j).length +
                  (cap - (h.entries j).length).choose 2 +
                  (cap - (h.entries j).length) * (ds j).card : ℕ) : ℝ) + (cap : ℝ) := by
                exact_mod_cast (show _ ≤ _ + cap by omega)
              linarith
            have hn : (n : ℝ) = ((n - 1 : ℕ) : ℝ) + 1 := by
              exact_mod_cast (Nat.sub_add_cancel dcost).symm
            linarith [show (cap : ℝ) * (n : ℝ) = (cap : ℝ) * ((n - 1 : ℕ) : ℝ) + (cap : ℝ) by rw [hn]; ring]
          change win (UMultiTouch.ordinary c own a (.dec j) (fun v c' =>
            UMultiTouch.diagnoseTree (tagMarkedPlay P G ks (k (some v)) h).run c' own)) ≤ pot h ds n
          unfold UMultiTouch.ordinary
          cases ho' : own a with
          | some i =>
            change (probOutput (repOrEarly <$> pure _) true).toReal ≤ pot h ds n
            simp only [UMultiTouch.classify, map_pure]
            by_cases he : j = i <;> simp [he, repOrEarly, hpot_nn]
          | none =>
            cases hc' : c a with
            | some z =>
              obtain ⟨v, old⟩ := z
              have hcov' : ∀ b w i, Function.update c a (some (v, UMultiTouch.latest (.dec j) old)) b = some (w, .dec i) →
                  b.1 = (ks i).1 ∧ (b.2.1, b.2.2.2) ∈ ds' i := by
                intro b w i hbi
                by_cases eb : b = a
                · subst eb; simp at hbi
                  cases old with
                  | pub _ => simp [UMultiTouch.latest] at hbi
                  | dec _ =>
                    simp only [UMultiTouch.latest, UMultiTouch.SourceOfRead.dec.injEq] at hbi
                    obtain ⟨_, rfl⟩ := hbi
                    exact ⟨hpk_eq j, by simp [ds', Function.update_self, a]⟩
                · rw [Function.update_of_ne eb] at hbi
                  obtain ⟨h1, h2⟩ := hc_cov b w i hbi
                  refine ⟨h1, ?_⟩
                  by_cases ei : i = j
                  · subst ei; simp [ds', Function.update_self, h2]
                  · simp [ds', Function.update_of_ne ei, h2]
              exact (ih (some v) h _ own ds' (n - 1) ho_pk ho_card hcov' (dk (some v))).trans hpot
            | none =>
              change (probOutput (repOrEarly <$> (($ᵗ K) >>= _)) true).toReal ≤ pot h ds n
              rw [map_bind]
              apply STChance.bounded_continuation _ _ (pot h ds n) (hpot_nn h ds n); intro v
              have hcov' : ∀ b w i, Function.update c a (some (v, .dec j)) b = some (w, .dec i) →
                  b.1 = (ks i).1 ∧ (b.2.1, b.2.2.2) ∈ ds' i := by
                intro b w i hbi
                by_cases eb : b = a
                · subst eb; simp only [Function.update_self, Option.some.injEq, Prod.mk.injEq,
                    UMultiTouch.SourceOfRead.dec.injEq] at hbi
                  obtain ⟨_, rfl⟩ := hbi
                  exact ⟨hpk_eq j, by simp [ds', Function.update_self, a]⟩
                · rw [Function.update_of_ne eb] at hbi
                  obtain ⟨h1, h2⟩ := hc_cov b w i hbi
                  refine ⟨h1, ?_⟩
                  by_cases ei : i = j
                  · subst ei; simp [ds', Function.update_self, h2]
                  · simp [ds', Function.update_of_ne ei, h2]
              exact (ih (some v) h _ own ds' (n - 1) ho_pk ho_card hcov' (dk (some v))).trans hpot
  have hsum :
      tagEvent P G ks cap A .repeated + tagEvent P G ks cap A .earlierSame =
      win (UMultiTouch.diagnose (tagMarkedPlay P G ks (A fun i => (ks i).1)
        (Hist.empty : Hist u cap (C × Salt)))) := by
    unfold tagEvent win
    rw [← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top]
    apply congrArg ENNReal.toReal
    simp only [probOutput_map_eq_tsum_ite, probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
    apply tsum_congr
    rintro (_ | ⟨r, a⟩)
    · simp [repOrEarly, UMultiTouch.hasReason]
    · cases r <;> simp [repOrEarly, UMultiTouch.hasReason]
  rw [hsum]
  have h0 := hbound (A fun i => (ks i).1) (Hist.empty : Hist u cap (C × Salt))
    (fun _ => none) (fun _ => none) (fun _ => ∅) qD
    (fun _ _ h => by cases h) (fun _ => by simp [Hist.empty])
    (fun _ _ _ h => by cases h) (hd _)
  simpa [UMultiTouch.diagnose, pot, Hist.empty, den, Finset.sum_const, nsmul_eq_mul] using h0

/-! ### Step 4: Completed transcript, multi-user `OW_{cap, u}-PCA` solver `B_tight`, and main tight theorems -/

abbrev TagOut (u cap : ℕ) (PK M C Salt : Type) :=
  List (TagAddr PK M C Salt) × Hist u cap (M × (C × Salt))

/-- Completed trace running `A` with fixed `G`, real `F` (via `RowSpec`),
and independent random challenge keys, recording all public `F` queries and
challenge `(m, ct)` pairs. -/
def tagMachine (P : STU.Base PK SK C M R) (G : M × Salt → R) (pk : Fin u → PK)
    (A : OracleComp (Source u PK M Salt C R K) α) :
    Hist u cap (M × (C × Salt)) → List (TagAddr PK M C Salt) →
      OracleComp (RowSpec u PK M (C × Salt) K) (TagOut u cap PK M C Salt) :=
  A.construct' (fun _ h xs => pure (xs, h)) (fun i t _ next h xs => match i, t, next with
    | .inl (.inl n), t, k =>
      rowDraw (OracleComp.lift (query (spec := unifSpec) n t)) >>= fun y => k y h xs
    | .inl (.inr (.inl ())), a, k => k (G a) h xs
    | .inl (.inr (.inr ())), a, k => rowKnown a >>= fun v => k v.1 h (a :: xs)
    | .inr (.inl ()), j, k => if room : (h.entries j).length < cap then do
        let m ← rowDraw (STU.draw M)
        let s ← rowDraw (STU.draw Salt)
        let z ← rowDraw (Games.uniform K)
        let ct := (P.enc (pk j) m (G (m, s)), s)
        k (ct, z) (h.record j (m, ct) room) xs
      else pure (xs, h)
    | .inr (.inr ()), (j, ct), k =>
      if ct ∈ (h.entries j).map Prod.snd then k none h xs
      else rowHidden j ct >>= fun v => k (some v) h xs) (fun h xs => pure (xs, h))

private theorem tagMachine_budget (P : STU.Base PK SK C M R) (G : M × Salt → R) (pk : Fin u → PK)
    (A : OracleComp (Source u PK M Salt C R K) α) (h : Hist u cap (M × (C × Salt)))
    (xs : List (TagAddr PK M C Salt)) (qF : ℕ) (hf : Within fCost A qF) :
    Within rowKnownCost (tagMachine P G pk A h xs) qF := by
  have free_draw : ∀ {X : Type} (d : ProbComp X), Within rowKnownCost (rowDraw (u := u) (PK := PK) (M := M) (CT := C × Salt) (K := K) d) 0 := by
    intro X d
    induction d using OracleComp.inductionOn with
    | pure | failure => trivial
    | query_bind _ _ _ ih => exact ⟨Nat.zero_le _, ih⟩
  have free_bind : ∀ {X Y : Type} (d : ProbComp X) (f : X → OracleComp (RowSpec u PK M (C × Salt) K) Y) (q : ℕ),
      (∀ x, Within rowKnownCost (f x) q) → Within rowKnownCost (rowDraw d >>= f) q :=
    fun d f q h => Nat.zero_add q ▸ Within.bind (free_draw d) h
  induction A using OracleComp.inductionOn generalizing h xs qF with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨cf, kf⟩ := hf
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · apply free_bind; intro v; exact ih v h xs qF (kf v)
    · exact ih (G t) h xs qF (kf _)
    · exact ⟨cf, fun v => ih v.1 h (t :: xs) (qF - 1) (kf v.1)⟩
    · change Within rowKnownCost (if room : (h.entries t).length < cap then _ else _) _
      split
      · apply free_bind; intro m; apply free_bind; intro s; apply free_bind; intro z
        exact ih _ _ _ qF (kf _)
      · trivial
    · rcases t with ⟨j, ct⟩
      change Within rowKnownCost (if ct ∈ (h.entries j).map Prod.snd then _ else _) _
      split
      · exact ih none h xs qF (kf none)
      · exact ⟨Nat.zero_le _, fun v => ih (some v) h xs qF (kf (some v))⟩

/-- A public `F` query matched SOME user `j`'s challenge `(pk_j, m, ct)`. -/
def anyFound (pk : Fin u → PK) (z : TagOut u cap PK M C Salt) : Prop :=
  ∃ j : Fin u, ∃ a ∈ z.1, a.1 = pk j ∧ (a.2.1, a.2.2) ∈ z.2.entries j

/-- Some honest challenge across ANY user failed checked decryption. -/
def anyBad (d : Fin u → C × Salt → Option M) (h : Hist u cap (M × (C × Salt))) : Prop :=
  ∃ j : Fin u, ∃ a ∈ h.entries j, d j a.2 ≠ some a.1

/-- Deterministic public selection of `(j, m)` from the accepted `F` queries
whose ciphertext appears in `h.entries j`. -/
def selectMulti (pk : Fin u → PK) (d : Fin u → C × Salt → Option M)
    (h : Hist u cap (C × Salt)) (xs : List (TagAddr PK M C Salt)) : Option (Fin u × M) :=
  (xs.filterMap fun a =>
    match findOwner pk a.1 with
    | some j => if decide (d j a.2.2 = some a.2.1) && decide (a.2.2 ∈ h.entries j)
                then some (j, a.2.1) else none
    | none => none).head?

def pickMulti {u : ℕ} [NeZero u] (dummy : M) (pk : Fin u → PK) (d : Fin u → C × Salt → Option M)
    (z : TagOut u cap PK M C Salt) : Fin u × M :=
  (selectMulti pk d ⟨fun j => (z.2.entries j).map Prod.snd, fun j => by simpa using z.2.bounded j⟩ z.1).getD (0, dummy)

def anyRecovered {u : ℕ} [NeZero u] (dummy : M) (pk : Fin u → PK) (d : Fin u → C × Salt → Option M)
    (z : TagOut u cap PK M C Salt) : Prop :=
  let out := pickMulti dummy pk d z
  out.2 ∈ (z.2.entries out.1).map Prod.fst

theorem anyFound_le_recovered_or_bad {u : ℕ} [NeZero u] (dummy : M) (pk : Fin u → PK)
    (hinj : Function.Injective pk) (d : Fin u → C × Salt → Option M)
    (z : TagOut u cap PK M C Salt) :
    anyFound pk z → anyRecovered dummy pk d z ∨ anyBad d z.2 := by
  intro hhit
  by_cases herr : anyBad d z.2
  · exact Or.inr herr
  left
  have hcorr : ∀ j, ∀ a ∈ z.2.entries j, d j a.2 = some a.1 := fun j a ha =>
    by_contra fun hne => herr ⟨j, a, ha, hne⟩
  obtain ⟨j₀, a₀, ha₀_mem, ha₀_pk, ha₀_h⟩ := hhit
  let hct : Hist u cap (C × Salt) := ⟨fun j => (z.2.entries j).map Prod.snd, fun j => by simpa using z.2.bounded j⟩
  let f : TagAddr PK M C Salt → Option (Fin u × M) := fun a =>
    match findOwner pk a.1 with
    | some j => if decide (d j a.2.2 = some a.2.1) && decide (a.2.2 ∈ hct.entries j)
                then some (j, a.2.1) else none
    | none => none
  have hne : (z.1.filterMap f) ≠ [] := by
    intro hemp
    have hfa₀ : f a₀ = some (j₀, a₀.2.1) := by
      simp only [f, ha₀_pk, findOwner_self hinj j₀, hcorr j₀ (a₀.2.1, a₀.2.2) ha₀_h, decide_true,
        Bool.true_and, hct, List.mem_map_of_mem (f := Prod.snd) ha₀_h, if_true]
    have hmem : (j₀, a₀.2.1) ∈ z.1.filterMap f := List.mem_filterMap.mpr ⟨a₀, ha₀_mem, hfa₀⟩
    rw [hemp] at hmem; cases hmem
  cases hlist : z.1.filterMap f with
  | nil => exact False.elim (hne hlist)
  | cons p₀ rest =>
    have hp₀_mem : p₀ ∈ z.1.filterMap f := by rw [hlist]; exact List.mem_cons_self
    obtain ⟨a, _, hfa⟩ := List.mem_filterMap.mp hp₀_mem
    cases ho : findOwner pk a.1 with
    | none => simp [f, ho] at hfa
    | some j =>
      simp only [f, ho] at hfa
      split_ifs at hfa with hcond
      · have hpair : (j, a.2.1) = p₀ := Option.some.inj hfa
        obtain ⟨hd_ok, hct_ok⟩ := Bool.and_eq_true_iff.mp hcond
        have hd_eq : d j a.2.2 = some a.2.1 := of_decide_eq_true hd_ok
        have hct_mem : a.2.2 ∈ (z.2.entries j).map Prod.snd := of_decide_eq_true hct_ok
        obtain ⟨b, hb_mem, hb_ct⟩ := List.mem_map.mp hct_mem
        have hb_dec : d j b.2 = some b.1 := hcorr j b hb_mem
        have hm_eq : b.1 = a.2.1 := Option.some.inj (hb_dec.symm.trans (hb_ct ▸ hd_eq))
        have hpick : pickMulti dummy pk d z = (j, a.2.1) := by
          unfold pickMulti selectMulti
          change (z.1.filterMap f).head?.getD (0, dummy) = (j, a.2.1)
          rw [hlist, List.head?_cons, Option.getD_some, hpair]
        unfold anyRecovered
        rw [hpick, ← hm_eq]
        exact List.mem_map_of_mem (f := Prod.fst) hb_mem

private theorem mean_nn {X : Type} [Fintype X] [Nonempty X] (f : X → ℝ) (h : ∀ x, 0 ≤ f x) :
    0 ≤ mean f := by
  rw [← mean_const (X := X) (0 : ℝ)]; exact mean_le _ _ h

private theorem bind_probEvent_le {X Y : Type} (d : ProbComp X) (f : X → ProbComp Y) (E : Y → Prop)
    (b : ℝ) (hb : 0 ≤ b) (hk : ∀ x, (probEvent (f x) E).toReal ≤ b) :
    (probEvent (d >>= f) E).toReal ≤ b := by
  let test : Y → Bool := fun y => decide (E y)
  have h1 (q : ProbComp Y) : probEvent q E = probOutput (test <$> q) true := by
    rw [← probEvent_eq_eq_probOutput, probEvent_map]; simp [test, Function.comp_def]
  rw [h1, map_bind]
  exact STChance.bounded_continuation d (fun x => test <$> f x) b hb (fun x => by rw [← h1]; exact hk x)

private theorem bind_probEvent_draw {X Y : Type} [Fintype X] [Nonempty X]
    (f : X → ProbComp Y) (E : Y → Prop) :
    (probEvent (STU.draw X >>= f) E).toReal = mean (fun x => (probEvent (f x) E).toReal) := by
  rw [probEvent_bind_eq_sum_fintype,
      ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  unfold STU.draw Games.uniform mean
  simp [probOutput_uniformSelectFinset, ENNReal.toReal_mul, ENNReal.toReal_inv,
    div_eq_inv_mul, Finset.mul_sum]

private def liftComp (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ)
    (atk : OracleComp (Source u PK M Salt C R K) α) :
    Hist u cap (M × (C × Salt)) → List (TagAddr PK M C Salt) →
      PublicComp (TagAddr PK M C Salt →ₒ K) (TagOut u cap PK M C Salt) :=
  atk.construct' (fun _ h xs => pure (xs, h)) (fun i t _ next h xs => match i, t, next with
    | .inl (.inl n), t, k => UChallenge.coin n t >>= fun y => k y h xs
    | .inl (.inr (.inl ())), a, k => k (G a) h xs
    | .inl (.inr (.inr ())), a, k => UChallenge.read a >>= fun v => k v h (a :: xs)
    | .inr (.inl ()), j, k => if room : (h.entries j).length < cap then do
        let m ← liftM (STU.draw M)
        let s ← liftM (STU.draw Salt)
        let z ← liftM (Games.uniform K)
        let ct := (P.enc (ks j).1 m (G (m, s)), s)
        k (ct, z) (h.record j (m, ct) room) xs
      else pure (xs, h)
    | .inr (.inr ()), (j, ct), k =>
      if ct ∈ (h.entries j).map Prod.snd then k none h xs
      else UChallenge.read ((ks j).1, (STU.checked P (fun m s => G (m, s)) (ks j).2.1.2 (ks j).2.1.1 ct).getD (ks j).2.2, ct) >>=
        fun v => k (some v) h xs)
    (fun h xs => pure (xs, h))

private theorem liftComp_fixed (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ) (F : TagAddr PK M C Salt → K)
    (atk : OracleComp (Source u PK M Salt C R K) Bool)
    (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt)) :
    UChallenge.fixed F (liftComp P G ks cap atk h xs) =
    multiRaw (fun i => (ks i).1)
      (fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1)
      (fun i => (ks i).2.2) F (tagMachine P G (fun i => (ks i).1) atk h xs) := by
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1
  let fb := fun i => (ks i).2.2
  induction atk using OracleComp.inductionOn generalizing h xs with
  | pure _ => rfl
  | failure => rfl
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change UChallenge.fixed F (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs) =
        multiRaw pk dec fb F (rowDraw (OracleComp.lift (query (spec := unifSpec) n t)) >>=
          fun y => tagMachine P G pk (k y) h xs)
      rw [UChallenge.fixed, simulateQ_bind, multiRaw_bind, multiRaw_draw]
      have hc : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
          (UChallenge.coin n t) = OracleComp.lift (query (spec := unifSpec) n t) := by
        unfold UChallenge.coin; exact simulateQ_query _ _
      rw [hc]
      congr 1; funext y; exact ih y h xs
    · exact ih (G t) h xs
    · change UChallenge.fixed F (UChallenge.read t >>= fun v => liftComp P G ks cap (k v) h (t :: xs)) =
        multiRaw pk dec fb F (rowKnown t >>= fun v => tagMachine P G pk (k v.1) h (t :: xs))
      rw [UChallenge.fixed, simulateQ_bind, multiRaw_bind, multiRaw_known, pure_bind]
      have hr : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
          (UChallenge.read t) = pure (F t) := by
        unfold UChallenge.read; exact simulateQ_query _ _
      rw [hr, pure_bind]; exact ih (F t) h (t :: xs)
    · change UChallenge.fixed F (if room : (h.entries t).length < cap then
          (liftM (STU.draw M) >>= fun m => liftM (STU.draw Salt) >>= fun s => liftM (Games.uniform K) >>= fun z =>
            liftComp P G ks cap (k ((P.enc (pk t) m (G (m, s)), s), z))
              (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)
          else pure (xs, h)) =
        multiRaw pk dec fb F (if room : (h.entries t).length < cap then
          (rowDraw (STU.draw M) >>= fun m => rowDraw (STU.draw Salt) >>= fun s => rowDraw (Games.uniform K) >>= fun z =>
            tagMachine P G pk (k ((P.enc (pk t) m (G (m, s)), s), z))
              (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)
          else pure (xs, h))
      by_cases room : (h.entries t).length < cap
      · rw [dif_pos room, dif_pos room]
        have hu {X : Type} (d : ProbComp X) (f : X → PublicComp (TagAddr PK M C Salt →ₒ K) (TagOut u cap PK M C Salt)) :
            UChallenge.fixed F (liftM d >>= f) = d >>= fun x => UChallenge.fixed F (f x) := by
          rw [UChallenge.fixed, simulateQ_bind, UChallengeGame.unif_forward]; rfl
        simp only [hu, multiRaw_bind, multiRaw_draw]
        congr 1; funext m; congr 1; funext s; congr 1; funext z
        exact ih _ _ _
      · rw [dif_neg room, dif_neg room]; rfl
    · rcases t with ⟨j, ct⟩
      change UChallenge.fixed F (if ct ∈ (h.entries j).map Prod.snd then liftComp P G ks cap (k none) h xs
          else UChallenge.read (pk j, (dec j ct).getD (fb j), ct) >>= fun v => liftComp P G ks cap (k (some v)) h xs) =
        multiRaw pk dec fb F (if ct ∈ (h.entries j).map Prod.snd then tagMachine P G pk (k none) h xs
          else rowHidden j ct >>= fun v => tagMachine P G pk (k (some v)) h xs)
      by_cases mem : ct ∈ (h.entries j).map Prod.snd
      · rw [if_pos mem, if_pos mem]; exact ih none h xs
      · rw [if_neg mem, if_neg mem, UChallenge.fixed, simulateQ_bind, multiRaw_bind, multiRaw_hidden, pure_bind]
        have hr : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
            (UChallenge.read (pk j, (dec j ct).getD (fb j), ct)) = pure (F (pk j, (dec j ct).getD (fb j), ct)) := by
          unfold UChallenge.read; exact simulateQ_query _ _
        rw [hr, pure_bind]; exact ih _ h xs

private theorem liftComp_total (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ)
    (atk : OracleComp (Source u PK M Salt C R K) Bool)
    (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt))
    (ic : UChallenge.Cache (TagAddr PK M C Salt) K) :
    probFailure (UChallenge.close ic (liftComp P G ks cap atk h xs)) = 0 := by
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1
  let fb := fun i => (ks i).2.2
  induction atk using OracleComp.inductionOn generalizing h xs ic with
  | pure _ | failure =>
    change probFailure (UChallenge.close ic (pure (xs, h))) = 0
    simp [UChallenge.close]
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change probFailure (UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs)) = 0
      have hcoin : UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs) =
          (liftM (query (spec := unifSpec) n t) : ProbComp _) >>= fun y =>
            UChallenge.close ic (liftComp P G ks cap (k y) h xs) :=
        UChallenge.close_draw ic (liftM (query (spec := unifSpec) n t) : ProbComp _) _
      rw [hcoin, probFailure_bind_eq_tsum]; simp [ih]
    · exact ih (G t) h xs ic
    · change probFailure (UChallenge.close ic (UChallenge.read t >>= fun v => liftComp P G ks cap (k v) h (t :: xs))) = 0
      cases hq : ic () t with
      | some v => rw [UChallenge.close_hit ic t v hq]; exact ih v h (t :: xs) ic
      | none => rw [UChallenge.close_miss ic t hq, probFailure_bind_eq_tsum]; simp [ih]
    · change probFailure (UChallenge.close ic (if room : (h.entries t).length < cap then
          (liftM (STU.draw M) >>= fun m => liftM (STU.draw Salt) >>= fun s => liftM (Games.uniform K) >>= fun z =>
            liftComp P G ks cap (k ((P.enc (pk t) m (G (m, s)), s), z))
              (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)
          else pure (xs, h))) = 0
      by_cases room : (h.entries t).length < cap
      · rw [dif_pos room]
        have hdm : probFailure (STU.draw M) = 0 := by unfold STU.draw Games.uniform; simp [probFailure_uniformSelectFinset]
        have hds : probFailure (STU.draw Salt) = 0 := by unfold STU.draw Games.uniform; simp [probFailure_uniformSelectFinset]
        have hdk : probFailure (Games.uniform K) = 0 := by unfold Games.uniform; simp [probFailure_uniformSelectFinset]
        rw [UChallenge.close_draw, probFailure_bind_eq_tsum, hdm, zero_add]
        have hs0 : ∀ m : M, ∑' s, probOutput (STU.draw Salt) s *
            probFailure (UChallenge.close ic (liftM (Games.uniform K) >>= fun z =>
              liftComp P G ks cap (k ((P.enc (pk t) m (G (m, s)), s), z))
                (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)) = 0 := by
          intro m
          apply ENNReal.tsum_eq_zero.mpr; intro s
          rw [UChallenge.close_draw, probFailure_bind_eq_tsum, hdk, zero_add]
          rw [ENNReal.tsum_eq_zero.mpr (fun z => by rw [ih, mul_zero]), mul_zero]
        rw [ENNReal.tsum_eq_zero.mpr (fun m => by
          rw [UChallenge.close_draw, probFailure_bind_eq_tsum, hds, zero_add, hs0 m, mul_zero])]
      · rw [dif_neg room]; simp [UChallenge.close]
    · rcases t with ⟨j, ct⟩
      let a := (pk j, (dec j ct).getD (fb j), ct)
      change probFailure (UChallenge.close ic (if ct ∈ (h.entries j).map Prod.snd then liftComp P G ks cap (k none) h xs
          else UChallenge.read a >>= fun v => liftComp P G ks cap (k (some v)) h xs)) = 0
      by_cases mem : ct ∈ (h.entries j).map Prod.snd
      · rw [if_pos mem]; exact ih none h xs ic
      · rw [if_neg mem]
        cases hq : ic () a with
        | some v => rw [UChallenge.close_hit ic a v hq]; exact ih (some v) h xs ic
        | none => rw [UChallenge.close_miss ic a hq, probFailure_bind_eq_tsum]; simp [ih]

private theorem liftComp_mono (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ)
    (atk : OracleComp (Source u PK M Salt C R K) Bool)
    (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt))
    (ic : UChallenge.Cache (TagAddr PK M C Salt) K)
    (hfound : anyFound (fun i => (ks i).1) (xs, h)) :
    probEvent (UChallenge.close ic (liftComp P G ks cap atk h xs)) (anyFound fun i => (ks i).1) = 1 := by
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1
  let fb := fun i => (ks i).2.2
  have hsupp : ∀ z ∈ (UChallenge.close ic (liftComp P G ks cap atk h xs)).support, anyFound pk z := by
    induction atk using OracleComp.inductionOn generalizing h xs ic with
    | pure _ | failure =>
      intro z hz
      change z ∈ (UChallenge.close ic (pure (xs, h))).support at hz
      simp [UChallenge.close] at hz; subst hz; exact hfound
    | query_bind i t k ih =>
      intro z hz
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · change z ∈ (UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs)).support at hz
        have hcoin : UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs) =
            (liftM (query (spec := unifSpec) n t) : ProbComp _) >>= fun y =>
              UChallenge.close ic (liftComp P G ks cap (k y) h xs) :=
          UChallenge.close_draw ic (liftM (query (spec := unifSpec) n t) : ProbComp _) _
        rw [hcoin] at hz
        obtain ⟨y, _, hy⟩ := (mem_support_bind_iff _ _ z).mp hz
        exact ih y h xs ic hfound z hy
      · exact ih (G t) h xs ic hfound z hz
      · change z ∈ (UChallenge.close ic (UChallenge.read t >>= fun v => liftComp P G ks cap (k v) h (t :: xs))).support at hz
        have hf' : anyFound pk (t :: xs, h) := by
          obtain ⟨j, a, ha, h1, h2⟩ := hfound; exact ⟨j, a, List.mem_cons_of_mem t ha, h1, h2⟩
        cases hq : ic () t with
        | some v => rw [UChallenge.close_hit ic t v hq] at hz; exact ih v h (t :: xs) ic hf' z hz
        | none =>
          rw [UChallenge.close_miss ic t hq] at hz
          obtain ⟨v, _, hv⟩ := (mem_support_bind_iff _ _ z).mp hz
          exact ih v h (t :: xs) _ hf' z hv
      · change z ∈ (UChallenge.close ic (if room : (h.entries t).length < cap then
            (liftM (STU.draw M) >>= fun m => liftM (STU.draw Salt) >>= fun s => liftM (Games.uniform K) >>= fun y =>
              liftComp P G ks cap (k ((P.enc (pk t) m (G (m, s)), s), y))
                (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)
            else pure (xs, h))).support at hz
        by_cases room : (h.entries t).length < cap
        · rw [dif_pos room, UChallenge.close_draw] at hz
          obtain ⟨m, _, hm⟩ := (mem_support_bind_iff _ _ z).mp hz
          rw [UChallenge.close_draw] at hm
          obtain ⟨s, _, hs⟩ := (mem_support_bind_iff _ _ z).mp hm
          rw [UChallenge.close_draw] at hs
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff _ _ z).mp hs
          have hf' : anyFound pk (xs, h.record t (m, P.enc (pk t) m (G (m, s)), s) room) := by
            obtain ⟨j, a, ha, h1, h2⟩ := hfound
            refine ⟨j, a, ha, h1, ?_⟩
            by_cases ej : j = t
            · subst ej; simp [h2]
            · simp [Hist.record_other, ej, h2]
          exact ih _ _ xs ic hf' z hy
        · rw [dif_neg room] at hz; simp [UChallenge.close] at hz; subst hz; exact hfound
      · rcases t with ⟨j, ct⟩
        let a := (pk j, (dec j ct).getD (fb j), ct)
        change z ∈ (UChallenge.close ic (if ct ∈ (h.entries j).map Prod.snd then liftComp P G ks cap (k none) h xs
            else UChallenge.read a >>= fun v => liftComp P G ks cap (k (some v)) h xs)).support at hz
        by_cases mem : ct ∈ (h.entries j).map Prod.snd
        · rw [if_pos mem] at hz; exact ih none h xs ic hfound z hz
        · rw [if_neg mem] at hz
          cases hq : ic () a with
          | some v => rw [UChallenge.close_hit ic a v hq] at hz; exact ih (some v) h xs ic hfound z hz
          | none =>
            rw [UChallenge.close_miss ic a hq] at hz
            obtain ⟨v, _, hv⟩ := (mem_support_bind_iff _ _ z).mp hz
            exact ih (some v) h xs _ hfound z hv
  have h1 := tsum_probOutput_add_probFailure (UChallenge.close ic (liftComp P G ks cap atk h xs))
  rw [liftComp_total P G ks cap atk h xs ic, add_zero] at h1
  rw [probEvent_eq_tsum_ite, ← h1]
  apply tsum_congr; intro z
  by_cases hz : anyFound pk z
  · rw [if_pos hz]
  · rw [if_neg hz]
    exact ((probOutput_eq_zero_iff ..).mpr (fun hm => hz (hsupp z hm))).symm

/-- Compare the stopped provenance events `.candidate` and `.incorrect` to
`anyFound` on the completed `multiRaw` trace (averaged over uniform `F`). -/
private theorem public_le_anyFound (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (hpk_eq : ∀ j, (ks j).2.1.2 = (ks j).1)
    (cap : ℕ) (A : Attack u PK M Salt C R K) :
    tagEvent P (fun m s => G (m, s)) ks cap A .candidate +
    tagEvent P (fun m s => G (m, s)) ks cap A .incorrect ≤
      mean (fun F : TagAddr PK M C Salt → K =>
        (probEvent (multiRaw (fun i => (ks i).1)
          (fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1)
          (fun i => (ks i).2.2) F
          (tagMachine P G (fun i => (ks i).1) (A fun i => (ks i).1)
            (Hist.empty : Hist u cap (M × (C × Salt))) []))
          (anyFound fun i => (ks i).1)).toReal) := by
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1
  let fb := fun i => (ks i).2.2
  have hmean_eq :
      mean (fun F : TagAddr PK M C Salt → K =>
        (probEvent (multiRaw pk dec fb F (tagMachine P G pk (A pk)
          (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyFound pk)).toReal) =
      (probEvent (UChallenge.close ∅ (liftComp P G ks cap (A pk) (Hist.empty : Hist u cap (M × (C × Salt))) []))
        (anyFound pk)).toReal := by
    let test := fun z : TagOut u cap PK M C Salt => decide (anyFound pk z)
    have h1 (q : ProbComp (TagOut u cap PK M C Salt)) :
        probEvent q (anyFound pk) = probOutput (test <$> q) true := by
      rw [← probEvent_eq_eq_probOutput, probEvent_map]; simp [test, Function.comp_def]
    rw [h1]
    have hrun := MixedROM.runROM_as_mean (test <$> liftComp P G ks cap (A pk) (Hist.empty : Hist u cap (M × (C × Salt))) []) true
    have hrom : Games.runROM (test <$> liftComp P G ks cap (A pk) (Hist.empty : Hist u cap (M × (C × Salt))) []) =
        test <$> UChallenge.close ∅ (liftComp P G ks cap (A pk) (Hist.empty : Hist u cap (M × (C × Salt))) []) := by
      unfold Games.runROM UChallenge.close
      simp only [simulateQ_map, StateT.run'_eq, StateT.run_map, Functor.map_map, Function.comp_def]
    rw [hrom] at hrun
    rw [hrun]
    apply congrArg mean; funext F
    rw [h1, ← liftComp_fixed P G ks cap F (A pk) Hist.empty []]
    simp [UChallenge.fixed, simulateQ_map]
  rw [hmean_eq]
  let isPub : UMultiTouch.Cert (TagAddr PK M C Salt) → Bool
    | some (.candidate, _) | some (.incorrect, _) => true
    | _ => false
  have hpub_eq :
      tagEvent P (fun m s => G (m, s)) ks cap A .candidate +
      tagEvent P (fun m s => G (m, s)) ks cap A .incorrect =
      (probOutput (isPub <$> UMultiTouch.diagnose (tagMarkedPlay P (fun m s => G (m, s)) ks (A pk)
        (Hist.empty : Hist u cap (C × Salt)))) true).toReal := by
    unfold tagEvent
    rw [← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top]
    apply congrArg ENNReal.toReal
    simp only [probOutput_map_eq_tsum_ite, probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
    apply tsum_congr
    rintro (_ | ⟨r, a⟩)
    · simp [isPub, UMultiTouch.hasReason]
    · cases r <;> simp [isPub, UMultiTouch.hasReason] <;> rfl
  rw [hpub_eq]
  have htsum_unif : ∑' v : K, probOutput ($ᵗ K) v = 1 := by
    have h := tsum_probOutput_add_probFailure ($ᵗ K)
    simpa using h
  have htsum_gunif : ∑' v : K, probOutput (Games.uniform K) v = 1 := by
    have h := tsum_probOutput_add_probFailure (Games.uniform K)
    have hf : probFailure (Games.uniform K) = 0 := by unfold Games.uniform; simp [probFailure_uniformSelectFinset]
    simpa [hf] using h
  have hle :
      ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool)
        (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt))
        (ic : UChallenge.Cache (TagAddr PK M C Salt) K)
        (c : UMultiTouch.Seen (Fin u) (TagAddr PK M C Salt) K)
        (own : TagAddr PK M C Salt → Option (Fin u)),
        UMultiTouch.Agrees ic c →
        (∀ a j, own a = some j → a.1 = pk j ∧ (a.2.1, a.2.2) ∈ h.entries j) →
        (∀ a v f, c a = some (v, .pub f) → a ∈ xs) →
        probOutput (isPub <$> UMultiTouch.diagnoseTree (tagMarkedPlay P (fun m s => G (m, s)) ks atk
          ⟨fun j => (h.entries j).map Prod.snd, fun j => by simpa using h.bounded j⟩).run c own) true ≤
        probEvent (UChallenge.close ic (liftComp P G ks cap atk h xs)) (anyFound pk) := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure _ | failure =>
      intro _ _ _ _ _ _ _ _
      simp [tagMarkedPlay, UMultiTouch.diagnoseTree, isPub]
    | query_bind i t k ih =>
      intro h xs ic c own hag hown hpub
      let hct : Hist u cap (C × Salt) := ⟨fun j => (h.entries j).map Prod.snd, fun j => by simpa using h.bounded j⟩
      simp only [tagMarkedPlay, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · change probOutput (isPub <$> ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= fun y =>
            UMultiTouch.diagnoseTree (tagMarkedPlay P (fun m s => G (m, s)) ks (k y) hct).run c own)) true ≤
          probEvent (UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs)) (anyFound pk)
        have hcoin : UChallenge.close ic (UChallenge.coin n t >>= fun y => liftComp P G ks cap (k y) h xs) =
            (liftM (query (spec := unifSpec) n t) : ProbComp _) >>= fun y =>
              UChallenge.close ic (liftComp P G ks cap (k y) h xs) :=
          UChallenge.close_draw ic (liftM (query (spec := unifSpec) n t) : ProbComp _) _
        rw [hcoin, map_bind, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
        exact ENNReal.tsum_le_tsum fun y => mul_le_mul_left' (ih y h xs ic c own hag hown hpub) _
      · rcases t with ⟨m, s⟩
        exact ih (G (m, s)) h xs ic c own hag hown hpub
      · let fpub := fun j => decide (t.1 = (ks j).1 ∧ STU.checked P (fun m s => G (m, s)) (ks j).2.1.2 (ks j).2.1.1 t.2.2 = some t.2.1)
        change probOutput (isPub <$> UMultiTouch.ordinary c own t (.pub fpub) (fun v c' =>
            UMultiTouch.diagnoseTree (tagMarkedPlay P (fun m s => G (m, s)) ks (k v) hct).run c' own)) true ≤
          probEvent (UChallenge.close ic (UChallenge.read t >>= fun v => liftComp P G ks cap (k v) h (t :: xs))) (anyFound pk)
        unfold UMultiTouch.ordinary
        cases ho' : own t with
        | some j =>
          obtain ⟨hpkj, hmemj⟩ := hown t j ho'
          have hf' : anyFound pk (t :: xs, h) := ⟨j, t, List.mem_cons_self, hpkj, hmemj⟩
          have hrhs : probEvent (UChallenge.close ic (UChallenge.read t >>= fun v =>
              liftComp P G ks cap (k v) h (t :: xs))) (anyFound pk) = 1 := by
            cases hq : ic () t with
            | some v => rw [UChallenge.close_hit ic t v hq]; exact liftComp_mono P G ks cap (k v) h (t :: xs) ic hf'
            | none =>
              rw [UChallenge.close_miss ic t hq, probEvent_bind_eq_tsum]
              have hm : ∀ v : K, probEvent (UChallenge.close (ic.cacheQuery () t v)
                  (liftComp P G ks cap (k v) h (t :: xs))) (anyFound pk) = 1 :=
                fun v => liftComp_mono P G ks cap (k v) h (t :: xs) (ic.cacheQuery () t v) hf'
              simp_rw [hm, mul_one]; exact htsum_unif
          rw [hrhs]; exact probOutput_le_one
        | none =>
          cases hc' : c t with
          | some z =>
            obtain ⟨v, old⟩ := z
            have hq : ic () t = some v := by have := hag t; rw [hc'] at this; exact this
            rw [UChallenge.close_hit ic t v hq]
            refine ih v h (t :: xs) ic _ own ?_ hown ?_
            · intro a; by_cases ea : a = t
              · subst ea; simp [hq]
              · rw [Function.update_of_ne ea]; exact hag a
            · intro a w f haf
              by_cases ea : a = t
              · subst ea; exact List.mem_cons_self
              · rw [Function.update_of_ne ea] at haf; exact List.mem_cons_of_mem t (hpub a w f haf)
          | none =>
            have hq : ic () t = none := by have := hag t; rw [hc'] at this; exact this
            rw [UChallenge.close_miss ic t hq, map_bind, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
            apply ENNReal.tsum_le_tsum; intro v
            apply mul_le_mul_left'
            refine ih v h (t :: xs) (ic.cacheQuery () t v) _ own (UMultiTouch.agrees_miss hag t v (.pub fpub)) hown ?_
            · intro a w f haf
              by_cases ea : a = t
              · subst ea; exact List.mem_cons_self
              · rw [Function.update_of_ne ea] at haf; exact List.mem_cons_of_mem t (hpub a w f haf)
      · change probOutput (isPub <$> UMultiTouch.diagnoseTree ((Games.challenge t _ hct >>= _).run) c own) true ≤
          probEvent (UChallenge.close ic (if room : (h.entries t).length < cap then
            (liftM (STU.draw M) >>= fun m => liftM (STU.draw Salt) >>= fun s => liftM (Games.uniform K) >>= fun z =>
              liftComp P G ks cap (k ((P.enc (pk t) m (G (m, s)), s), z))
                (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs)
            else pure (xs, h))) (anyFound pk)
        by_cases room : (h.entries t).length < cap
        · have room' : (hct.entries t).length < cap := by simpa [hct] using room
          rw [Games.challenge, dif_pos room', dif_pos room]
          simp only [bind_assoc, pure_bind]
          have hdiag_draw {X Y : Type} (d : ProbComp X) (f : X → TagProg u PK M C Salt K Y) :
              probOutput (isPub <$> UMultiTouch.diagnoseTree ((liftM d : TagProg u PK M C Salt K X) >>= f).run c own) true =
              probOutput (d >>= fun x => isPub <$> UMultiTouch.diagnoseTree (f x).run c own) true := by
            induction d using OracleComp.inductionOn with
            | pure x => simp
            | failure =>
              have hf : ((liftM (failure : ProbComp X) : TagProg u PK M C Salt K X) >>= f).run = pure none := by
                have h0 : (liftM (failure : ProbComp X) : TagProg u PK M C Salt K X) = failure := rfl
                rw [h0, failure_bind]; rfl
              rw [hf, failure_bind]
              simp [UMultiTouch.diagnoseTree, isPub]
            | query_bind n q r ihr =>
              have hl : (liftM ((liftM (query (spec := unifSpec) n q) : ProbComp _) >>= r) :
                  TagProg u PK M C Salt K X) =
                (liftM (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K))
                  (.inl n) q) : TagProg u PK M C Salt K _) >>=
                  fun y => (liftM (r y) : TagProg u PK M C Salt K X) := OracleComp.liftComp_bind _ _ _
              rw [hl, bind_assoc, bind_assoc]
              have hm' : probOutput (isPub <$> ((liftM (query (spec := unifSpec) n q) : ProbComp (Fin (n + 1))) >>= fun y =>
                  UMultiTouch.diagnoseTree (((liftM (r y) : TagProg u PK M C Salt K X) >>= f).run) c own)) true =
                  probOutput ((liftM (query (spec := unifSpec) n q) : ProbComp (Fin (n + 1))) >>= fun y =>
                  isPub <$> UMultiTouch.diagnoseTree (((liftM (r y) : TagProg u PK M C Salt K X) >>= f).run) c own) true := by
                rw [map_bind]
              change probOutput (isPub <$> ((liftM (query (spec := unifSpec) n q) : ProbComp (Fin (n + 1))) >>= fun y =>
                  UMultiTouch.diagnoseTree (((liftM (r y) : TagProg u PK M C Salt K X) >>= f).run) c own)) true = _
              rw [hm', probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
              apply tsum_congr; intro y; rw [ihr y]
          rw [hdiag_draw, UChallenge.close_draw, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
          apply ENNReal.tsum_le_tsum; intro m; apply mul_le_mul_left'
          rw [hdiag_draw, UChallenge.close_draw, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
          apply ENNReal.tsum_le_tsum; intro s; apply mul_le_mul_left'
          let ct := (P.enc (pk t) m (G (m, s)), s)
          let a : TagAddr PK M C Salt := (pk t, m, ct)
          let h' := h.record t (m, ct) room
          change probOutput (isPub <$> UMultiTouch.diagnoseTree (.roll
            (query (spec := PublicOracles (UMultiTouch.Request (Fin u) (TagAddr PK M C Salt) →ₒ K)) (.inr ())
              (.challenge t a))
            (fun y => (tagMarkedPlay P (fun m s => G (m, s)) ks (k (ct, y)) (hct.record t ct room')).run)) c own) true ≤
            probEvent (UChallenge.close ic (liftM (Games.uniform K) >>= fun z => liftComp P G ks cap (k (ct, z)) h' xs)) (anyFound pk)
          rw [UMultiTouch.diagnoseTree]
          cases ho' : own a with
          | some _ => simp [isPub]
          | none =>
            cases hc' : c a with
            | some z =>
              obtain ⟨v, src⟩ := z
              cases src with
              | dec j =>
                simp only [UMultiTouch.classify]
                by_cases he : j = t <;> simp [he, isPub]
              | pub f =>
                have hax : a ∈ xs := hpub a v f hc'
                have hf' : anyFound pk (xs, h') := ⟨t, a, hax, rfl, by simp [h', a]⟩
                rw [UChallenge.close_draw, probEvent_bind_eq_tsum]
                have hm : ∀ z : K, probEvent (UChallenge.close ic (liftComp P G ks cap (k (ct, z)) h' xs))
                    (anyFound pk) = 1 :=
                  fun z => liftComp_mono P G ks cap (k (ct, z)) h' xs ic hf'
                simp_rw [hm, mul_one, htsum_gunif]
                exact probOutput_le_one
            | none =>
              rw [UChallenge.close_draw, map_bind, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
              apply ENNReal.tsum_le_tsum; intro y
              have hpy : probOutput ($ᵗ K) y = probOutput (Games.uniform K) y := by
                classical simp [Games.uniform]
              rw [hpy]
              apply mul_le_mul_left'
              have hrec_eq : hct.record t ct room' =
                  ⟨fun j => (h'.entries j).map Prod.snd, fun j => by simpa using h'.bounded j⟩ := by
                have hf : (hct.record t ct room').entries = fun j => (h'.entries j).map Prod.snd := by
                  funext j; by_cases ej : j = t
                  · subst ej; simp [hct, h']
                  · simp [hct, h', Hist.record_other, ej]
                cases h1 : hct.record t ct room'
                rw [h1] at hf; simp only at hf; subst hf; rfl
              rw [hrec_eq]
              refine ih (ct, y) h' xs ic c (Function.update own a (some t)) hag ?_ hpub
              intro b j hbj
              by_cases eb : b = a
              · subst eb; simp at hbj; subst hbj; exact ⟨rfl, by simp [h', a]⟩
              · rw [Function.update_of_ne eb] at hbj
                obtain ⟨h1, h2⟩ := hown b j hbj
                refine ⟨h1, ?_⟩
                by_cases ej : j = t
                · subst ej; simp [h', h2]
                · simp [h', Hist.record_other, ej, h2]
        · have room' : ¬ (hct.entries t).length < cap := by simpa [hct] using room
          rw [Games.challenge, dif_neg room', dif_neg room]
          simp [UMultiTouch.diagnoseTree, isPub]
      · rcases t with ⟨j, ct⟩
        let a : TagAddr PK M C Salt := (pk j, (dec j ct).getD (fb j), ct)
        let step : TagProg u PK M C Salt K (Option K × Hist u cap (C × Salt)) :=
          if ct ∈ hct.entries j then pure (none, hct)
          else (do let v ← UMultiTouch.tagged (.decaps j ((ks j).2.1.2, (dec j ct).getD (fb j), ct)); pure (some v, hct))
        have heq_step :
            ((tagMarkForward P (fun m s => G (m, s)) ks ++ₛₒ tagMarkService (cap := cap) P (fun m s => G (m, s)) ks :
              QueryImpl (Source u PK M Salt C R K) (StateT (Hist u cap (C × Salt)) (TagProg u PK M C Salt K))).impl
                (query (spec := Source u PK M Salt C R K) (.inr (.inr ())) (j, ct))).run hct = step := rfl
        rw [heq_step]
        change probOutput (isPub <$> UMultiTouch.diagnoseTree ((step >>= fun p =>
            tagMarkedPlay P (fun m s => G (m, s)) ks (k p.1) p.2).run) c own) true ≤
          probEvent (UChallenge.close ic (if ct ∈ (h.entries j).map Prod.snd then liftComp P G ks cap (k none) h xs
            else UChallenge.read a >>= fun v => liftComp P G ks cap (k (some v)) h xs)) (anyFound pk)
        by_cases mem : ct ∈ (h.entries j).map Prod.snd
        · have mem' : ct ∈ hct.entries j := mem
          simp only [step, if_pos mem', pure_bind, if_pos mem]
          exact ih none h xs ic c own hag hown hpub
        · have mem' : ct ∉ hct.entries j := mem
          simp only [step, if_neg mem', if_neg mem, bind_assoc, hpk_eq j, pure_bind]
          change probOutput (isPub <$> UMultiTouch.ordinary c own a (.dec j) (fun v c' =>
              UMultiTouch.diagnoseTree (tagMarkedPlay P (fun m s => G (m, s)) ks (k (some v)) hct).run c' own)) true ≤
            probEvent (UChallenge.close ic (UChallenge.read a >>= fun v => liftComp P G ks cap (k (some v)) h xs)) (anyFound pk)
          unfold UMultiTouch.ordinary
          cases ho' : own a with
          | some i =>
            simp only [UMultiTouch.classify]
            by_cases he : j = i <;> simp [he, isPub]
          | none =>
            cases hc' : c a with
            | some z =>
              obtain ⟨v, old⟩ := z
              have hq : ic () a = some v := by have := hag a; rw [hc'] at this; exact this
              rw [UChallenge.close_hit ic a v hq]
              refine ih (some v) h xs ic _ own ?_ hown ?_
              · intro b; by_cases eb : b = a
                · subst eb; simp [hq]
                · rw [Function.update_of_ne eb]; exact hag b
              · intro b w f hbf
                by_cases eb : b = a
                · subst eb; simp at hbf
                  cases old with
                  | pub f' =>
                    simp [UMultiTouch.latest] at hbf; exact hpub a v f' hc'
                  | dec _ => simp [UMultiTouch.latest] at hbf
                · rw [Function.update_of_ne eb] at hbf; exact hpub b w f hbf
            | none =>
              have hq : ic () a = none := by have := hag a; rw [hc'] at this; exact this
              rw [UChallenge.close_miss ic a hq, map_bind, probOutput_bind_eq_tsum, probEvent_bind_eq_tsum]
              apply ENNReal.tsum_le_tsum; intro v; apply mul_le_mul_left'
              refine ih (some v) h xs (ic.cacheQuery () a v) _ own (UMultiTouch.agrees_miss hag a v (.dec j)) hown ?_
              · intro b w f hbf
                by_cases eb : b = a
                · subst eb; simp at hbf
                · rw [Function.update_of_ne eb] at hbf; exact hpub b w f hbf
  exact ENNReal.toReal_mono probEvent_ne_top (hle (A pk) Hist.empty [] ∅ (fun _ => none) (fun _ => none)
    (fun _ => rfl) (fun _ _ h => by cases h) (fun _ _ _ h => by cases h))

/-- Honest decryption failure on any of the at most `u * cap` challenges in
`tagMachine` is bounded per fixed `(G, ks)` by `cap * ∑ j, risk P G ks j`. -/
private theorem anyBad_le_risk (P : STU.Base PK SK C M R) (G : M × Salt → R)
    (ks : Fin u → PK × (SK × PK) × M) (cap : ℕ) (A : Attack u PK M Salt C R K)
    (F : TagAddr PK M C Salt → K) :
    (probEvent (multiRaw (fun i => (ks i).1)
      (fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1)
      (fun i => (ks i).2.2) F
      (tagMachine P G (fun i => (ks i).1) (A fun i => (ks i).1)
        (Hist.empty : Hist u cap (M × (C × Salt))) []))
      (fun z => anyBad (fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1) z.2)).toReal ≤
    (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => G (m, s)) ks j := by
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).2.1.2 (ks i).2.1.1
  let fb := fun i => (ks i).2.2
  have hrisk_nn (j : Fin u) : 0 ≤ UIncorrect.risk P (fun m s => G (m, s)) ks j := by
    unfold UIncorrect.risk; apply mean_nn; intro _; apply mean_nn; intro _; split <;> norm_num
  have hrec :
      ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool)
        (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt)),
        ¬ anyBad dec h →
        (probEvent (multiRaw pk dec fb F (tagMachine P G pk atk h xs)) (fun z => anyBad dec z.2)).toReal ≤
        ∑ j : Fin u, ((cap - (h.entries j).length : ℕ) : ℝ) * UIncorrect.risk P (fun m s => G (m, s)) ks j := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure _ | failure =>
      intro h xs hok
      have h0 : probEvent (pure (xs, h) : ProbComp _) (fun z => anyBad dec z.2) = 0 := by
        simp [probEvent_pure, hok]
      change (probEvent (pure (xs, h) : ProbComp _) _).toReal ≤ _
      rw [h0, ENNReal.toReal_zero]
      exact Finset.sum_nonneg fun j _ => mul_nonneg (Nat.cast_nonneg _) (hrisk_nn j)
    | query_bind i t k ih =>
      intro h xs hok
      have hnn : 0 ≤ ∑ j : Fin u, ((cap - (h.entries j).length : ℕ) : ℝ) * UIncorrect.risk P (fun m s => G (m, s)) ks j :=
        Finset.sum_nonneg fun j _ => mul_nonneg (Nat.cast_nonneg _) (hrisk_nn j)
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · change (probEvent (multiRaw pk dec fb F (rowDraw _ >>= _)) _).toReal ≤ _
        rw [multiRaw_bind, multiRaw_draw]
        exact bind_probEvent_le _ _ _ _ hnn fun y => ih y h xs hok
      · exact ih (G t) h xs hok
      · change (probEvent (multiRaw pk dec fb F (rowKnown t >>= _)) _).toReal ≤ _
        rw [multiRaw_bind, multiRaw_known, pure_bind]
        exact ih (F t) h (t :: xs) hok
      · change (probEvent (multiRaw pk dec fb F (if room : (h.entries t).length < cap then _ else _)) _).toReal ≤ _
        split_ifs with room
        · simp only [multiRaw_bind, multiRaw_draw]
          rw [bind_probEvent_draw]
          simp_rw [bind_probEvent_draw]
          let rest : ℝ :=
            ∑ j : Fin u, ((cap - (if j = t then (h.entries t).length + 1 else (h.entries j).length) : ℕ) : ℝ) *
              UIncorrect.risk P (fun m s => G (m, s)) ks j
          have hstep (m : M) (s : Salt) :
              mean (fun y : K => (probEvent (multiRaw pk dec fb F
                (tagMachine P G pk (k ((P.enc (pk t) m (G (m, s)), s), y))
                  (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs))
                (fun z => anyBad dec z.2)).toReal) ≤
              (if dec t (P.enc (pk t) m (G (m, s)), s) = some m then (0 : ℝ) else 1) + rest := by
            by_cases hgood : dec t (P.enc (pk t) m (G (m, s)), s) = some m
            · simp only [if_pos hgood, zero_add]
              have hok' : ¬ anyBad dec (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) := by
                rintro ⟨j, b, hb, hbad⟩
                by_cases ej : j = t
                · subst ej
                  simp only [Hist.record_self, List.mem_cons] at hb
                  rcases hb with rfl | hb
                  · exact hbad hgood
                  · exact hok ⟨j, b, hb, hbad⟩
                · rw [Hist.record_other _ _ _ _ _ ej] at hb
                  exact hok ⟨j, b, hb, hbad⟩
              refine (mean_le _ (fun _ => rest) fun y => ?_).trans_eq (mean_const rest)
              have h1 := ih ((P.enc (pk t) m (G (m, s)), s), y) (h.record t (m, P.enc (pk t) m (G (m, s)), s) room) xs hok'
              have hlen : ∀ j, ((h.record t (m, P.enc (pk t) m (G (m, s)), s) room).entries j).length =
                  if j = t then (h.entries t).length + 1 else (h.entries j).length := by
                intro j; by_cases ej : j = t <;> simp [ej, Hist.record_other]
              simpa only [rest, hlen] using h1
            · simp only [if_neg hgood]
              have hrest_nn : 0 ≤ rest := Finset.sum_nonneg fun j _ => mul_nonneg (Nat.cast_nonneg _) (hrisk_nn j)
              refine (mean_le _ (fun _ => (1 : ℝ)) fun y =>
                (ENNReal.toReal_mono ENNReal.one_ne_top probEvent_le_one).trans_eq ENNReal.toReal_one).trans ?_
              rw [mean_const]; linarith
          calc
            _ ≤ mean (fun m => mean (fun s =>
                (if dec t (P.enc (pk t) m (G (m, s)), s) = some m then (0 : ℝ) else 1) + rest)) :=
              mean_le _ _ fun m => mean_le _ _ fun s => hstep m s
            _ = UIncorrect.risk P (fun m s => G (m, s)) ks t + rest := by
              simp_rw [UCCAAverage.mean_add, mean_const]
              congr 1; unfold UIncorrect.risk UIncorrect.valid UKeySeparation.sourceCt
              apply congrArg mean; funext m; apply congrArg mean; funext s
              by_cases hgood : STU.checked P (fun m s => G (m, s)) (ks t).2.1.2 (ks t).2.1.1 (P.enc (ks t).1 m (G (m, s)), s) = some m
              · rw [if_pos hgood, if_pos hgood]
              · rw [if_neg hgood, if_neg hgood]
            _ = _ := by
              unfold rest
              let t' : Fin u := t
              have hroom : (h.entries t').length < cap := room
              rw [← Finset.add_sum_erase _ _ (Finset.mem_univ t'),
                  ← Finset.add_sum_erase _ _ (Finset.mem_univ t')]
              have hrest :
                  (∑ j ∈ Finset.univ.erase t', ((cap - (if j = t' then (h.entries t').length + 1 else (h.entries j).length) : ℕ) : ℝ) *
                    UIncorrect.risk P (fun m s => G (m, s)) ks j) =
                  ∑ j ∈ Finset.univ.erase t', ((cap - (h.entries j).length : ℕ) : ℝ) *
                    UIncorrect.risk P (fun m s => G (m, s)) ks j := by
                apply Finset.sum_congr rfl; intro j hj; simp [(Finset.mem_erase.mp hj).1]
              change _ = ((cap - (h.entries t').length : ℕ) : ℝ) * UIncorrect.risk P (fun m s => G (m, s)) ks t' + _
              rw [hrest, if_pos rfl]
              have h1 : ((cap - (h.entries t').length : ℕ) : ℝ) = ((cap - ((h.entries t').length + 1) : ℕ) : ℝ) + 1 := by
                exact_mod_cast (show cap - (h.entries t').length = (cap - ((h.entries t').length + 1)) + 1 by omega)
              rw [h1]; ring
        · have h0 : probEvent (pure (xs, h) : ProbComp _) (fun z => anyBad dec z.2) = 0 := by
            simp [probEvent_pure, hok]
          change (probEvent (pure (xs, h) : ProbComp _) _).toReal ≤ _
          rw [h0, ENNReal.toReal_zero]; exact hnn
      · rcases t with ⟨j, ct⟩
        change (probEvent (multiRaw pk dec fb F (if ct ∈ (h.entries j).map Prod.snd then _ else _)) _).toReal ≤ _
        split_ifs with mem
        · exact ih none h xs hok
        · rw [multiRaw_bind, multiRaw_hidden, pure_bind]
          exact ih (some _) h xs hok
  have h0 := hrec (A pk) Hist.empty [] (by rintro ⟨j, a, ha, _⟩; simp [Hist.empty] at ha)
  simpa [Hist.empty, Finset.mul_sum] using h0

private def privateDraw {u : ℕ} {X : Type} (p : ProbComp X) :
    OracleComp (STCoinReplace.Full u M Salt C R) X :=
  simulateQ ⟨fun q => match q with
    | query n t => OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inl n)) t)⟩ p

private theorem privateDraw_query_bind {u : ℕ} {X : Type} (n : ℕ) (t : unifSpec.domain n)
    (r : unifSpec.range n → ProbComp X) :
    privateDraw (u := u) (M := M) (Salt := Salt) (C := C) (R := R)
      ((liftM (query (spec := unifSpec) n t) : ProbComp _) >>= r) =
    (OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inl n)) t) >>=
      fun y => privateDraw (r y)) :=
  simulateQ_query_bind _ _ _

/-- The tight `u`-user, `cap`-challenge `OW_{cap, u}-PCA` solver for GHS25 Figure 13. -/
def tightRecord (T : RowTable PK M (C × Salt) K) (pub : Fin u → PK)
    (A : OracleComp (Source u PK M Salt C R K) α) :
    Hist u cap (C × Salt) → List (Fin u × M × (C × Salt)) →
      OracleComp (STCoinReplace.Full u M Salt C R)
        (List (Fin u × M × (C × Salt)) × Hist u cap (C × Salt)) :=
  A.construct' (fun _ h xs => pure (xs, h)) (fun i t _ next h xs => match i, t, next with
    | .inl (.inl n), x, k =>
      OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inl n)) x) >>= fun y => k y h xs
    | .inl (.inr (.inl ())), x, k =>
      OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inr ())) x) >>= fun y => k y h xs
    | .inl (.inr (.inr ())), (p', m, ct), k =>
      match findOwner pub p' with
      | some j => do
        let yes : Bool ← OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inr ())) (j, m, ct))
        k (T (p', ct, if yes then none else some m)) h (if yes then (j, m, ct) :: xs else xs)
      | none => k (T (p', ct, some m)) h xs
    | .inr (.inl ()), j, k =>
      if room : (h.entries j).length < cap then do
        let ct ← OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inl ())) j)
        let z ← privateDraw (Games.uniform K)
        k (ct, z) (h.record j ct room) xs
      else pure (xs, h)
    | .inr (.inr ()), (j, ct), k =>
      if ct ∈ h.entries j then k none h xs
      else k (some (T (pub j, ct, none))) h xs) (fun h xs => pure (xs, h))

def tightSolver {u : ℕ} [NeZero u] (cap : ℕ) (dummy : M)
    (A : Attack u PK M Salt C R K) (pub : Fin u → PK) :
    OracleComp (STCoinReplace.Full u M Salt C R) (Fin u × M) := do
  let T ← privateDraw (Games.uniform (RowTable PK M (C × Salt) K))
  let (xs, h) ← tightRecord T pub (A pub) (Hist.empty : Hist u cap (C × Salt)) []
  let picked := (xs.filterMap fun x =>
    if decide (x.2.2 ∈ h.entries x.1) then some (x.1, x.2.1) else none).head?
  return picked.getD (0, dummy)

theorem tightSolver_hashCost {u : ℕ} [NeZero u] (cap qG : ℕ) (dummy : M)
    (A : Attack u PK M Salt C R K) (hg : ∀ pub, Within gCost (A pub) qG) (pub : Fin u → PK) :
    Within STEventTrace.hashCost (tightSolver (K := K) cap dummy A pub) qG := by
  have hdraw : ∀ {X : Type} (d : ProbComp X),
      Within STEventTrace.hashCost (privateDraw (u := u) (M := M) (Salt := Salt) (C := C) (R := R) d) 0 := by
    intro X d
    induction d using OracleComp.inductionOn with
    | pure _ | failure => simp [privateDraw]; trivial
    | query_bind n t r ih =>
      rw [privateDraw_query_bind n t r]
      exact ⟨Nat.zero_le _, ih⟩
  have hrec : ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool) (T : RowTable PK M (C × Salt) K)
      (h : Hist u cap (C × Salt)) (xs : List (Fin u × M × (C × Salt))) (q : ℕ),
      Within gCost atk q → Within STEventTrace.hashCost (tightRecord T pub atk h xs) q := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure | failure => intro _ _ _ _ _; trivial
    | query_bind i t k ih =>
      intro T h xs q hq
      obtain ⟨c, hk⟩ := hq
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · exact ⟨Nat.zero_le _, fun y => ih y T h xs q (hk y)⟩
      · exact ⟨c, fun y => ih y T h xs (q - 1) (hk y)⟩
      · rcases t with ⟨p', m, ct⟩
        change Within STEventTrace.hashCost (match findOwner pub p' with | some j => _ | none => _) q
        cases findOwner pub p' with
        | none => exact ih _ T h xs q (hk _)
        | some j => exact ⟨Nat.zero_le _, fun yes => ih _ T h _ q (hk _)⟩
      · change Within STEventTrace.hashCost (if room : (h.entries t).length < cap then _ else _) q
        split
        · exact ⟨Nat.zero_le _, fun ct => Nat.zero_add q ▸ Within.bind (hdraw _) fun z => ih (ct, z) T _ xs q (hk _)⟩
        · trivial
      · rcases t with ⟨j, ct⟩
        change Within STEventTrace.hashCost (if ct ∈ h.entries j then _ else _) q
        split
        · exact ih none T h xs q (hk none)
        · exact ih (some _) T h xs q (hk (some _))
  unfold tightSolver
  refine Nat.zero_add qG ▸ Within.bind (hdraw _) fun T => ?_
  exact Nat.add_zero qG ▸ Within.bind (hrec (A pub) T Hist.empty [] qG (hg pub)) fun _ => trivial

theorem tightSolver_pcoCost {u : ℕ} [NeZero u] (cap qF : ℕ) (dummy : M)
    (A : Attack u PK M Salt C R K) (hf : ∀ pub, Within fCost (A pub) qF) (pub : Fin u → PK) :
    Within USimulation.pcoCost (tightSolver (K := K) cap dummy A pub) qF := by
  have hdraw : ∀ {X : Type} (d : ProbComp X),
      Within USimulation.pcoCost (privateDraw (u := u) (M := M) (Salt := Salt) (C := C) (R := R) d) 0 := by
    intro X d
    induction d using OracleComp.inductionOn with
    | pure _ | failure => simp [privateDraw]; trivial
    | query_bind n t r ih =>
      rw [privateDraw_query_bind n t r]
      exact ⟨Nat.zero_le _, ih⟩
  have hrec : ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool) (T : RowTable PK M (C × Salt) K)
      (h : Hist u cap (C × Salt)) (xs : List (Fin u × M × (C × Salt))) (q : ℕ),
      Within fCost atk q → Within USimulation.pcoCost (tightRecord T pub atk h xs) q := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure | failure => intro _ _ _ _ _; trivial
    | query_bind i t k ih =>
      intro T h xs q hq
      obtain ⟨c, hk⟩ := hq
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · exact ⟨Nat.zero_le _, fun y => ih y T h xs q (hk y)⟩
      · exact ⟨Nat.zero_le _, fun y => ih y T h xs q (hk y)⟩
      · rcases t with ⟨p', m, ct⟩
        change Within USimulation.pcoCost (match findOwner pub p' with | some j => _ | none => _) q
        cases findOwner pub p' with
        | none =>
          have hsub : q - 1 ≤ q := Nat.sub_le q 1
          exact (ih _ T h xs (q - 1) (hk _)).mono hsub
        | some j => exact ⟨c, fun yes => ih _ T h _ (q - 1) (hk _)⟩
      · change Within USimulation.pcoCost (if room : (h.entries t).length < cap then _ else _) q
        split
        · exact ⟨Nat.zero_le _, fun ct => Nat.zero_add q ▸ Within.bind (hdraw _) fun z => ih (ct, z) T _ xs q (hk _)⟩
        · trivial
      · rcases t with ⟨j, ct⟩
        change Within USimulation.pcoCost (if ct ∈ h.entries j then _ else _) q
        split
        · exact ih none T h xs q (hk none)
        · exact ih (some _) T h xs q (hk (some _))
  unfold tightSolver
  refine Nat.zero_add qF ▸ Within.bind (hdraw _) fun T => ?_
  exact Nat.add_zero qF ▸ Within.bind (hrec (A pub) T Hist.empty [] qF (hf pub)) fun _ => trivial

/-- Exact fixed-`G` identity between `tightSolver` running in `owPCA (STU.st P) u cap`
and the fallback-free `multiRows` experiment on `anyRecovered`! -/
private theorem tightSolver_fixed_eq {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (G : M × Salt → R) (cap : ℕ) (dummy : M) (A : Attack u PK M Salt C R K) :
    UChallenge.fixed G (STSecret.game P true u cap (tightSolver (K := K) cap dummy A)) =
      (do let ks ← STEventTrace.keys P.keygen u
          let T ← Games.uniform (RowTable PK M (C × Salt) K)
          let pk := fun i => (ks i).1
          let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).1 (ks i).2
          let z ← multiRows pk dec T (tagMachine P G pk (A pk)
            (Hist.empty : Hist u cap (M × (C × Salt))) [])
          return decide (anyRecovered dummy pk dec z)) := by
  have hdraw_fix : ∀ {X : Type} (d : ProbComp X),
      UChallenge.fixed G (liftM d : PublicComp (STCoinReplace.H M Salt R) X) = d :=
    UChallengeGame.unif_forward _
  have hkeys :
      UChallenge.fixed G (drawKeys (liftM P.keygen : PublicComp (STCoinReplace.H M Salt R) (PK × SK)) u) =
      STEventTrace.keys P.keygen u := by
    have haux : ∀ n : ℕ,
        UChallenge.fixed G (drawKeys (liftM P.keygen : PublicComp (STCoinReplace.H M Salt R) (PK × SK)) n) =
        STEventTrace.keys P.keygen n := by
      intro n
      induction n with
      | zero => simp [drawKeys, STEventTrace.keys, UChallenge.fixed]
      | succ n ih =>
        simp only [drawKeys, STEventTrace.keys, UChallenge.fixed, simulateQ_bind, simulateQ_pure,
          Function.comp_def] at ih ⊢
        have h1 : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
            (liftM P.keygen : PublicComp (STCoinReplace.H M Salt R) (PK × SK)) = P.keygen := hdraw_fix P.keygen
        rw [h1, ih]
    exact haux u
  unfold STSecret.game
  rw [UChallenge.fixed, simulateQ_bind]
  change UChallenge.fixed G (drawKeys _ u) >>= _ = _
  rw [hkeys]
  apply congrArg (STEventTrace.keys P.keygen u).bind; funext ks
  let pk := fun i => (ks i).1
  let dec := fun i => STU.checked P (fun m s => G (m, s)) (ks i).1 (ks i).2
  have hpriv : ∀ {X : Type} (d : ProbComp X) (f : X → OracleComp (STCoinReplace.Full u M Salt C R) (Fin u × M))
      (h : Hist u cap M),
      UChallenge.fixed G (STSecret.play P true ks (privateDraw d >>= f) h) =
      d >>= fun x => UChallenge.fixed G (STSecret.play P true ks (f x) h) := by
    intro X d f h
    induction d using OracleComp.inductionOn with
    | pure x => rfl
    | failure => rfl
    | query_bind n t r ih =>
      rw [privateDraw_query_bind n t r, bind_assoc]
      change UChallenge.fixed G ((OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inl n) t) :
          PublicComp (STCoinReplace.H M Salt R) _) >>= fun y =>
            STSecret.play P true ks (privateDraw (r y) >>= f) h) = _
      rw [UChallenge.fixed, simulateQ_bind]
      have hq : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
          (OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inl n) t)) =
          OracleComp.lift (query (spec := unifSpec) n t) :=
        simulateQ_query _ _
      rw [hq]
      apply congrArg (liftM (query (spec := unifSpec) n t) : ProbComp (Fin (n + 1))).bind
      funext y; exact ih y
  unfold tightSolver
  change UChallenge.fixed G (STSecret.play P true ks (privateDraw (Games.uniform (RowTable PK M (C × Salt) K)) >>= _) _) = _
  rw [hpriv]
  apply congrArg (Games.uniform (RowTable PK M (C × Salt) K)).bind; funext T
  let filterAcc (xs : List (TagAddr PK M C Salt)) : List (Fin u × M × (C × Salt)) :=
    xs.filterMap fun a =>
      match findOwner pk a.1 with
      | some j => if decide (dec j a.2.2 = some a.2.1) then some (j, a.2.1, a.2.2) else none
      | none => none
  have hsel_eq (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt)) :
      ((filterAcc xs).filterMap fun x =>
        if decide (x.2.2 ∈ (h.entries x.1).map Prod.snd) then some (x.1, x.2.1) else none) =
      xs.filterMap fun a =>
        match findOwner pk a.1 with
        | some j => if decide (dec j a.2.2 = some a.2.1) && decide (a.2.2 ∈ (h.entries j).map Prod.snd)
                    then some (j, a.2.1) else none
        | none => none := by
    induction xs with
    | nil => rfl
    | cons a l ih =>
      simp only [filterAcc, List.filterMap_cons]
      cases ho : findOwner pk a.1 with
      | none => simpa [filterAcc] using ih
      | some j =>
        by_cases hd : dec j a.2.2 = some a.2.1
        · by_cases hmem : a.2.2 ∈ (h.entries j).map Prod.snd
          · simp only [hd, hmem, decide_true, Bool.true_and, ↓reduceIte, List.filterMap_cons, filterAcc, ih]
          · simp only [hd, hmem, decide_true, decide_false, Bool.true_and, Bool.false_eq_true, ↓reduceIte, List.filterMap_cons, filterAcc, ih]
        · simp only [hd, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte, filterAcc, ih]
  have hrec :
      ∀ (atk : OracleComp (Source u PK M Salt C R K) Bool)
        (h : Hist u cap (M × (C × Salt))) (xs : List (TagAddr PK M C Salt)),
        let hct : Hist u cap (C × Salt) := ⟨fun j => (h.entries j).map Prod.snd, fun j => by simpa using h.bounded j⟩
        let hm : Hist u cap M := ⟨fun j => (h.entries j).map Prod.fst, fun j => by simpa using h.bounded j⟩
        UChallenge.fixed G (STSecret.play P true ks
          (tightRecord T pk atk hct (filterAcc xs) >>= fun z =>
            pure ((z.1.filterMap fun x =>
              if decide (x.2.2 ∈ z.2.entries x.1) then some (x.1, x.2.1) else none).head?.getD (0, dummy))) hm) =
        (multiRows pk dec T (tagMachine P G pk atk h xs) >>= fun z =>
          pure (decide (anyRecovered dummy pk dec z))) := by
    intro atk
    induction atk using OracleComp.inductionOn with
    | pure _ | failure =>
      intro h xs
      let hm : Hist u cap M := ⟨fun j => (h.entries j).map Prod.fst, fun j => by simpa using h.bounded j⟩
      let out := ((filterAcc xs).filterMap fun x =>
        if decide (x.2.2 ∈ (h.entries x.1).map Prod.snd) then some (x.1, x.2.1) else none).head?.getD (0, dummy)
      change UChallenge.fixed G (pure (decide (out.2 ∈ hm.entries out.1))) =
        pure (decide (anyRecovered dummy pk dec (xs, h)))
      rw [UChallenge.fixed, simulateQ_pure]
      simp only [out, hm, hsel_eq, anyRecovered, pickMulti, selectMulti]
    | query_bind i t k ih =>
      intro h xs
      let hct : Hist u cap (C × Salt) := ⟨fun j => (h.entries j).map Prod.snd, fun j => by simpa using h.bounded j⟩
      let hm : Hist u cap M := ⟨fun j => (h.entries j).map Prod.fst, fun j => by simpa using h.bounded j⟩
      let post := fun z : List (Fin u × M × (C × Salt)) × Hist u cap (C × Salt) =>
        (pure ((z.1.filterMap fun x =>
          if decide (x.2.2 ∈ z.2.entries x.1) then some (x.1, x.2.1) else none).head?.getD (0, dummy)) :
          OracleComp (STCoinReplace.Full u M Salt C R) (Fin u × M))
      rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
      · change UChallenge.fixed G (STSecret.play P true ks
          ((OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inl n)) t) >>=
            fun y => tightRecord T pk (k y) hct (filterAcc xs)) >>= post) hm) =
          (multiRows pk dec T (rowDraw (OracleComp.lift (query (spec := unifSpec) n t)) >>=
            fun y => tagMachine P G pk (k y) h xs) >>= fun z => pure (decide (anyRecovered dummy pk dec z)))
        rw [bind_assoc, multiRows_bind, multiRows_draw, bind_assoc]
        change UChallenge.fixed G ((OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inl n) t) :
            PublicComp (STCoinReplace.H M Salt R) _) >>= fun y =>
            STSecret.play P true ks (tightRecord T pk (k y) hct (filterAcc xs) >>= post) hm) = _
        rw [UChallenge.fixed, simulateQ_bind]
        have hq : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
            (OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inl n) t)) =
            OracleComp.lift (query (spec := unifSpec) n t) := simulateQ_query _ _
        rw [hq]; congr 1; funext y; exact ih y h xs
      · change UChallenge.fixed G (STSecret.play P true ks
          ((OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inl (.inr ())) t) >>=
            fun y => tightRecord T pk (k y) hct (filterAcc xs)) >>= post) hm) = _
        rw [bind_assoc]
        change UChallenge.fixed G ((OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inr ()) t) :
            PublicComp (STCoinReplace.H M Salt R) _) >>= fun y =>
            STSecret.play P true ks (tightRecord T pk (k y) hct (filterAcc xs) >>= post) hm) = _
        rw [UChallenge.fixed, simulateQ_bind]
        have hq : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
            (OracleComp.lift (query (spec := PublicOracles (STCoinReplace.H M Salt R)) (.inr ()) t)) =
            pure (G t) := simulateQ_query _ _
        rw [hq, pure_bind]; exact ih (G t) h xs
      · rcases t with ⟨p', m, ct⟩
        change UChallenge.fixed G (STSecret.play P true ks
          ((match findOwner pk p' with
            | some j => OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inr ())) (j, m, ct)) >>=
                fun (yes : Bool) => tightRecord T pk (k (T (p', ct, if yes then none else some m))) hct
                  (if yes then (j, m, ct) :: filterAcc xs else filterAcc xs)
            | none => tightRecord T pk (k (T (p', ct, some m))) hct (filterAcc xs)) >>= post) hm) =
          (multiRows pk dec T (rowKnown (p', m, ct) >>= fun v => tagMachine P G pk (k v.1) h ((p', m, ct) :: xs)) >>=
            fun z => pure (decide (anyRecovered dummy pk dec z)))
        rw [multiRows_bind, multiRows_known, pure_bind]
        cases ho : findOwner pk p' with
        | none =>
          have hf : filterAcc ((p', m, ct) :: xs) = filterAcc xs := by simp [filterAcc, ho]
          rw [← hf]
          exact ih (T (p', ct, some m)) h ((p', m, ct) :: xs)
        | some j =>
          rw [bind_assoc]
          change UChallenge.fixed G (UChallenge.read (m, ct.2) >>= fun r =>
            STSecret.play P true ks (tightRecord T pk
              (k (T (p', ct, if (decide (ct.1 = P.enc (ks j).1 m r) && (!true || decide (P.dec (ks j).2 ct.1 = some m)))
                then none else some m))) hct
              (if (decide (ct.1 = P.enc (ks j).1 m r) && (!true || decide (P.dec (ks j).2 ct.1 = some m)))
                then (j, m, ct) :: filterAcc xs else filterAcc xs) >>= post) hm) = _
          rw [UChallenge.fixed, simulateQ_bind]
          have hread : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
              (UChallenge.read (m, ct.2)) = pure (G (m, ct.2)) := by
            unfold UChallenge.read; exact simulateQ_query _ _
          rw [hread, pure_bind]
          dsimp only [Function.comp_apply]
          change UChallenge.fixed G (STSecret.play P true ks (tightRecord T pk
              (k (T (p', ct, if (decide (ct.1 = P.enc (ks j).1 m (G (m, ct.2))) && (!true || decide (P.dec (ks j).2 ct.1 = some m)))
                then none else some m))) hct
              (if (decide (ct.1 = P.enc (ks j).1 m (G (m, ct.2))) && (!true || decide (P.dec (ks j).2 ct.1 = some m)))
                then (j, m, ct) :: filterAcc xs else filterAcc xs) >>= post) hm) = _
          have hcheck : ∀ (d1 : Decidable (ct.1 = P.enc (ks j).1 m (G (m, ct.2))))
              (d2 : Decidable (P.dec (ks j).2 ct.1 = some m)),
              (@decide _ d1 && (!true || @decide _ d2)) = decide (dec j ct = some m) := by
            intro d1 d2
            apply Bool.eq_iff_iff.mpr
            simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_iff, dec, STU.checked]
            constructor
            · rintro ⟨h1, h2⟩; rw [h2]; simp [h1]
            · intro heq
              cases h3 : P.dec (ks j).2 ct.1 with
              | none => rw [h3] at heq; cases heq
              | some x =>
                rw [h3, Option.bind_some] at heq
                split_ifs at heq with h4
                · obtain rfl := Option.some.inj heq; exact ⟨h4, rfl⟩
          simp only [hcheck]
          by_cases hd : dec j ct = some m
          · have hf : (j, m, ct) :: filterAcc xs = filterAcc ((p', m, ct) :: xs) := by simp [filterAcc, ho, hd]
            have hdt : ∀ (d : Decidable (dec j ct = some m)), @decide _ d = true := fun _ => decide_eq_true hd
            simp only [hdt, hd, ↓reduceIte, hf]
            exact ih (T (p', ct, none)) h ((p', m, ct) :: xs)
          · have hf : filterAcc xs = filterAcc ((p', m, ct) :: xs) := by simp [filterAcc, ho, hd]
            have hdf : ∀ (d : Decidable (dec j ct = some m)), @decide _ d = false := fun _ => decide_eq_false hd
            simp only [hdf, hd, Bool.false_eq_true, ↓reduceIte, hf]
            exact ih (T (p', ct, some m)) h ((p', m, ct) :: xs)
      · let t' : Fin u := t
        change UChallenge.fixed G (STSecret.play P true ks
          ((if room : (hct.entries t').length < cap then
              OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inl ())) t') >>= fun ct =>
                privateDraw (Games.uniform K) >>= fun z =>
                  tightRecord T pk (k (ct, z)) (hct.record t' ct room) (filterAcc xs)
            else pure (filterAcc xs, hct)) >>= post) hm) =
          (multiRows pk dec T (if room : (h.entries t').length < cap then
              rowDraw (STU.draw M) >>= fun m => rowDraw (STU.draw Salt) >>= fun s => rowDraw (Games.uniform K) >>= fun z =>
                tagMachine P G pk (k ((P.enc (pk t') m (G (m, s)), s), z))
                  (h.record t' (m, P.enc (pk t') m (G (m, s)), s) room) xs
            else pure (xs, h)) >>= fun z => pure (decide (anyRecovered dummy pk dec z)))
        by_cases room : (h.entries t').length < cap
        · have room_ct : (hct.entries t').length < cap := by simpa [hct] using room
          have room_m : (hm.entries t').length < cap := by simpa [hm] using room
          rw [dif_pos room_ct, dif_pos room, bind_assoc]
          have hba : (OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inl ())) t') >>= fun ct =>
              (privateDraw (Games.uniform K) >>= fun z =>
                tightRecord T pk (k (ct, z)) (hct.record t' ct room_ct) (filterAcc xs)) >>= post) =
              (OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inl ())) t') >>= fun ct =>
                privateDraw (Games.uniform K) >>= fun z =>
                  tightRecord T pk (k (ct, z)) (hct.record t' ct room_ct) (filterAcc xs) >>= post) := by
            congr 1; funext ct; rw [bind_assoc]
          rw [hba]
          have hch_step :
              STSecret.play P true ks
                (OracleComp.lift (query (spec := STCoinReplace.Full u M Salt C R) (.inr (.inl ())) t') >>= fun ct =>
                  privateDraw (Games.uniform K) >>= fun z =>
                    tightRecord T pk (k (ct, z)) (hct.record t' ct room_ct) (filterAcc xs) >>= post) hm =
              (liftM (Games.uniform M) >>= fun m => liftM (Games.uniform Salt) >>= fun s => UChallenge.read (m, s) >>= fun r =>
                STSecret.play P true ks (privateDraw (Games.uniform K) >>= fun z =>
                  tightRecord T pk (k ((P.enc (ks t').1 m r, s), z))
                    (hct.record t' (P.enc (ks t').1 m r, s) room_ct) (filterAcc xs) >>= post)
                  (hm.record t' m room_m)) := by
            change (if room' : (hm.entries t').length < cap then
                liftM (Games.uniform M) >>= fun m => liftM (Games.uniform Salt) >>= fun s => UChallenge.read (m, s) >>= fun r =>
                  STSecret.play P true ks (privateDraw (Games.uniform K) >>= fun z =>
                    tightRecord T pk (k ((P.enc (ks t').1 m r, s), z))
                      (hct.record t' (P.enc (ks t').1 m r, s) room_ct) (filterAcc xs) >>= post)
                    (hm.record t' m room')
              else failure) = _
            rw [dif_pos room_m]
          rw [hch_step]
          have hu {X : Type} (d : ProbComp X) (f : X → PublicComp (STCoinReplace.H M Salt R) Bool) :
              UChallenge.fixed G (liftM d >>= f) = d >>= fun x => UChallenge.fixed G (f x) := by
            rw [UChallenge.fixed, simulateQ_bind]
            have h1 : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
                (liftM d : PublicComp (STCoinReplace.H M Salt R) X) = d := hdraw_fix d
            rw [h1]; rfl
          rw [hu]; simp only [multiRows_bind, multiRows_draw, bind_assoc]
          have hdraw_eq : Games.uniform M = STU.draw M := rfl
          have hs_eq : Games.uniform Salt = STU.draw Salt := rfl
          rw [hdraw_eq]; apply congrArg (STU.draw M).bind; funext m
          rw [hu, hs_eq]; apply congrArg (STU.draw Salt).bind; funext s
          rw [UChallenge.fixed, simulateQ_bind]
          have hread : simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler G : QueryImpl _ ProbComp)
              (UChallenge.read (m, s)) = pure (G (m, s)) := by
            unfold UChallenge.read; exact simulateQ_query _ _
          rw [hread, pure_bind]
          change UChallenge.fixed G (STSecret.play P true ks (privateDraw (Games.uniform K) >>= _) _) = _
          rw [hpriv]
          apply congrArg (Games.uniform K).bind; funext z
          let ct := (P.enc (pk t') m (G (m, s)), s)
          let h' := h.record t' (m, ct) room
          have hct_eq : hct.record t' ct room_ct =
              ⟨fun j => (h'.entries j).map Prod.snd, fun j => by simpa using h'.bounded j⟩ := by
            have hf : (hct.record t' ct room_ct).entries = fun j => (h'.entries j).map Prod.snd := by
              funext j; by_cases ej : j = t' <;> simp [hct, h', ej, Hist.record_other]
            cases h1 : hct.record t' ct room_ct
            rw [h1] at hf; simp only at hf; subst hf; rfl
          have hm_eq : hm.record t' m room_m =
              ⟨fun j => (h'.entries j).map Prod.fst, fun j => by simpa using h'.bounded j⟩ := by
            have hf : (hm.record t' m room_m).entries = fun j => (h'.entries j).map Prod.fst := by
              funext j; by_cases ej : j = t' <;> simp [hm, h', ej, Hist.record_other]
            cases h1 : hm.record t' m room_m
            rw [h1] at hf; simp only at hf; subst hf; rfl
          rw [hct_eq, hm_eq]
          exact ih (ct, z) h' xs
        · have room_ct : ¬ (hct.entries t').length < cap := by simpa [hct] using room
          rw [dif_neg room_ct, dif_neg room, pure_bind, multiRows_pure, pure_bind]
          let out := ((filterAcc xs).filterMap fun x =>
            if decide (x.2.2 ∈ (h.entries x.1).map Prod.snd) then some (x.1, x.2.1) else none).head?.getD (0, dummy)
          change UChallenge.fixed G (pure (decide (out.2 ∈ hm.entries out.1))) =
            pure (decide (anyRecovered dummy pk dec (xs, h)))
          rw [UChallenge.fixed, simulateQ_pure]
          simp only [out, hm, hsel_eq, anyRecovered, pickMulti, selectMulti]
      · rcases t with ⟨j, ct⟩
        change UChallenge.fixed G (STSecret.play P true ks
          ((if ct ∈ hct.entries j then tightRecord T pk (k none) hct (filterAcc xs)
            else tightRecord T pk (k (some (T (pk j, ct, none)))) hct (filterAcc xs)) >>= post) hm) =
          (multiRows pk dec T (if ct ∈ (h.entries j).map Prod.snd then tagMachine P G pk (k none) h xs
            else rowHidden j ct >>= fun v => tagMachine P G pk (k (some v)) h xs) >>=
              fun z => pure (decide (anyRecovered dummy pk dec z)))
        by_cases mem : ct ∈ (h.entries j).map Prod.snd
        · have mem' : ct ∈ hct.entries j := mem
          rw [if_pos mem', if_pos mem]
          exact ih none h xs
        · have mem' : ct ∉ hct.entries j := mem
          rw [if_neg mem', if_neg mem, multiRows_bind, multiRows_hidden, pure_bind]
          exact ih (some (T (pk j, ct, none))) h xs
  have h0 := hrec (A pk) Hist.empty []
  simpa [Hist.empty, filterAcc] using h0

private theorem mean_le_of_sub_abs {A B C : Type} {ia1 ia2 : Fintype A} {ib1 ib2 : Fintype B}
    {ic1 ic2 : Fintype C} {f : A → B → ℝ} {g : C → ℝ} {e : ℝ}
    (h : |@mean A ia1 (fun a => @mean B ib1 (f a)) - @mean C ic1 g| ≤ e) :
    @mean A ia2 (fun a => @mean B ib2 (f a)) ≤ @mean C ic2 g + e := by
  cases Subsingleton.elim ia1 ia2
  cases Subsingleton.elim ib1 ib2
  cases Subsingleton.elim ic1 ic2
  linarith [(abs_le.mp h).2]

/-- **Tight Multi-User, Multi-Challenge Lemma 4 (`[GHS25, Theorem 24]` / Figure 13):**
For the key-tagged `U_⊥[ST[P, G], F]` transform with `u` users (`u ≥ 1`) and `cap`
challenges per user, the `IND_{cap, u}-CCA` advantage is bounded by **1×** the
`u`-user, `cap`-challenge `OW_{cap, u}-PCA` advantage of `tightSolver` (making at
most `qG` `G`-queries and `qF` plaintext-check queries), with ZERO `u` or `cap`
multiplier on `OW_{cap, u}-PCA`, ZERO `u` factor on fallback guessing (`qF / |M|`)
or pre-challenge decapsulations (`cap * qD / (|M| * |Salt|)`), and explicit
public-key collision probability `pkCollision P u`. -/
theorem tight_multiuser_owPCA {u : ℕ} [NeZero u]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qF qD : ℕ) (dummy : M) (A : Attack u PK M Salt C R K)
    (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within dCost (A pub) qD)
    (legal : probFailure (runROM (Games.indCCA (uTagged P) u cap A)) = 0) :
    indAdvantage (runROM (Games.indCCA (uTagged P) u cap A)) legal ≤
      searchAdvantage (runROM (Games.owPCA (STU.st (K := K) P) u cap
        (fun pub => STSecret.withG (tightSolver (K := K) cap dummy A pub)))) +
      (qF : ℝ) / Fintype.card M +
      ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
        ((Fintype.card M : ℝ) * Fintype.card Salt) +
      ((u * cap : ℕ) : ℝ) * (STSecret.oneKeyFailure P total).toReal +
      pkCollision P u := by
  let combine (n : ℕ) (ks : Fin n → PK × SK) (fb : Fin n → M) : Fin n → PK × (SK × PK) × M :=
    fun j => ((ks j).1, ((ks j).2, (ks j).1), fb j)
  have hfactor : ∀ (n : ℕ) (f : (Fin n → PK × (SK × PK) × M) → ℝ),
      UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) n) f =
      UCCAAverage.expect (STEventTrace.keys P.keygen n) (fun ks => mean (fun fb : Fin n → M => f (combine n ks fb))) := by
    intro n
    induction n with
    | zero =>
      intro f
      have h1 : STEventTrace.keys (UKeySeparation.keyDraw P) 0 = pure Fin.elim0 := rfl
      have h2 : STEventTrace.keys P.keygen 0 = pure Fin.elim0 := rfl
      rw [h1, h2]
      have hexp {X : Type} [Fintype X] (x : X) (g : X → ℝ) : UCCAAverage.expect (pure x) g = g x := by
        simp [UCCAAverage.expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]
      rw [hexp, hexp]
      have hconst : (fun fb : Fin 0 → M => f (combine 0 Fin.elim0 fb)) = fun _ => f Fin.elim0 := by
        funext fb; congr 1; funext j; exact Fin.elim0 j
      rw [hconst, mean_const]
    | succ m ih =>
      intro f
      have hexp_bind {X Y : Type} [Fintype X] [Fintype Y] (d : ProbComp X) (k : X → ProbComp Y) (g : Y → ℝ) :
          UCCAAverage.expect (d >>= k) g = UCCAAverage.expect d (fun x => UCCAAverage.expect (k x) g) := by
        simp only [UCCAAverage.expect, probOutput_bind_eq_sum_fintype,
          ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top),
          ENNReal.toReal_mul, Finset.sum_mul, Finset.mul_sum, mul_assoc]
        rw [Finset.sum_comm]
      have hexp_pure {X : Type} [Fintype X] (x : X) (g : X → ℝ) : UCCAAverage.expect (pure x) g = g x := by
        simp [UCCAAverage.expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]
      have hexp_draw (g : M → ℝ) : UCCAAverage.expect (STU.draw M) g = mean g := by
        unfold UCCAAverage.expect STU.draw Games.uniform mean
        simp [probOutput_uniformSelectFinset, ENNReal.toReal_inv, div_eq_inv_mul, Finset.mul_sum]
      simp only [STEventTrace.keys, UKeySeparation.keyDraw, hexp_bind, hexp_pure, hexp_draw]
      apply congrArg (UCCAAverage.expect P.keygen); funext x
      have hswap : mean (fun fb0 : M => UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) m)
          (fun rest => f (Fin.cons (x.1, (x.2, x.1), fb0) rest))) =
          UCCAAverage.expect (STEventTrace.keys P.keygen m) (fun ks =>
            mean (fun fb : Fin (m + 1) → M => f (combine (m + 1) (Fin.cons x ks) fb))) := by
        simp_rw [ih]
        have hmean_exp {X : Type} [Fintype X] (d : ProbComp X) (g : M → X → ℝ) :
            mean (fun a : M => UCCAAverage.expect d (fun y => g a y)) =
            UCCAAverage.expect d (fun y => mean (fun a : M => g a y)) := by
          unfold mean UCCAAverage.expect
          rw [Finset.sum_comm, Finset.sum_div]
          apply Finset.sum_congr rfl; intro y _
          rw [← Finset.mul_sum, mul_div_assoc]
        rw [hmean_exp]
        apply congrArg (UCCAAverage.expect (STEventTrace.keys P.keygen m)); funext ks
        let e : (M × (Fin m → M)) ≃ (Fin (m + 1) → M) :=
          ⟨fun p => Fin.cons p.1 p.2, fun g => (g 0, Fin.tail g),
           fun ⟨a, g⟩ => by ext <;> simp, fun g => by simp⟩
        have hmp := (mean_prod (fun p : M × (Fin m → M) =>
          f (Fin.cons (x.1, (x.2, x.1), p.1) (combine m ks p.2)))).symm
        rw [hmp]
        unfold mean
        rw [← e.sum_comp, Fintype.card_congr e]
        apply congrArg (· / _)
        apply Finset.sum_congr rfl; intro ⟨a, g⟩ _
        dsimp only
        congr 1; funext j; refine Fin.cases ?_ ?_ j <;> simp [e, combine]
      exact hswap
  have hkey_split (g : M × Salt → R) :
      UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u) (fun ks =>
        (probOutput (Option.isSome <$> UMultiTouch.diagnose
          (tagMarkedPlay P (fun m s => g (m, s)) ks (A fun i => (ks i).1)
            (Hist.empty : Hist u cap (C × Salt)))) true).toReal) ≤
      UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun ks =>
        mean (fun T : RowTable PK M (C × Salt) K =>
          (probEvent (multiRows (fun i => (ks i).1)
            (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2) T
            (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
              (Hist.empty : Hist u cap (M × (C × Salt))) []))
            (anyRecovered dummy (fun i => (ks i).1)
              (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2))).toReal)) +
      (qF : ℝ) / Fintype.card M +
      ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
        ((Fintype.card M : ℝ) * Fintype.card Salt) +
      (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u)
        (fun ks => UIncorrect.risk P (fun m s => g (m, s)) ks j) +
      pkCollision P u := by
    rw [hfactor u]
    have htotal_keys : probFailure (STEventTrace.keys P.keygen u) = 0 := by
      have haux : ∀ n : ℕ, probFailure (STEventTrace.keys P.keygen n) = 0 := by
        intro n
        induction n with
        | zero => simp [STEventTrace.keys]
        | succ n ihn =>
          simp only [STEventTrace.keys, probFailure_bind_eq_tsum, total, zero_add]
          apply ENNReal.tsum_eq_zero.mpr; intro x
          rw [ihn, zero_add, ENNReal.tsum_eq_zero.mpr (fun y => by rw [probFailure_pure, mul_zero]), mul_zero]
      exact haux u
    have hexp_const (c : ℝ) : UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun _ => c) = c := by
      unfold UCCAAverage.expect
      rw [← Finset.sum_mul]
      have hsum : (∑ x : Fin u → PK × SK, (probOutput (STEventTrace.keys P.keygen u) x).toReal) = 1 := by
        have htot := tsum_probOutput_add_probFailure (STEventTrace.keys P.keygen u)
        rw [htotal_keys, add_zero, tsum_fintype] at htot
        rw [← ENNReal.toReal_sum (fun _ _ => probOutput_ne_top), htot, ENNReal.toReal_one]
      rw [hsum, one_mul]
    have hexp_coll : UCCAAverage.expect (STEventTrace.keys P.keygen u)
        (fun ks => if Function.Injective (fun j => (ks j).1) then (0 : ℝ) else 1) = pkCollision P u := by
      unfold UCCAAverage.expect pkCollision
      rw [probEvent_eq_sum_fintype_ite,
          ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [probOutput_ne_top])]
      apply Finset.sum_congr rfl; intro ks _
      by_cases hi : Function.Injective (fun j => (ks j).1) <;> simp [hi]
    have hexp_risk :
        UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun ks =>
          (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j) =
        (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u)
          (fun ks => UIncorrect.risk P (fun m s => g (m, s)) ks j) := by
      simp_rw [hfactor u]
      have hlin :
          (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys P.keygen u)
            (fun ks => mean fun fb => UIncorrect.risk P (fun m s => g (m, s)) (combine u ks fb) j) =
          UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun ks =>
            (cap : ℝ) * ∑ j : Fin u, mean fun fb => UIncorrect.risk P (fun m s => g (m, s)) (combine u ks fb) j) := by
        simp only [UCCAAverage.expect, Finset.mul_sum]
        rw [Finset.sum_comm]
        apply Finset.sum_congr rfl; intro ks _
        apply Finset.sum_congr rfl; intro j _; ring
      rw [hlin]
      apply congrArg (UCCAAverage.expect (STEventTrace.keys P.keygen u)); funext ks
      refine congrArg (fun x : ℝ => (cap : ℝ) * x) ?_
      apply Finset.sum_congr rfl; intro j _
      have hindep (fb : Fin u → M) :
          UIncorrect.risk P (fun m s => g (m, s)) (combine u ks fb) j =
          UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j := rfl
      simp_rw [hindep, mean_const]
    have hpt (ks : Fin u → PK × SK) :
        mean (fun fb : Fin u → M =>
          (probOutput (Option.isSome <$> UMultiTouch.diagnose
            (tagMarkedPlay P (fun m s => g (m, s)) (combine u ks fb) (A fun i => (ks i).1)
              (Hist.empty : Hist u cap (C × Salt)))) true).toReal) ≤
        mean (fun T : RowTable PK M (C × Salt) K =>
          (probEvent (multiRows (fun i => (ks i).1)
            (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2) T
            (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
              (Hist.empty : Hist u cap (M × (C × Salt))) []))
            (anyRecovered dummy (fun i => (ks i).1)
              (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2))).toReal) +
        (qF : ℝ) / Fintype.card M +
        ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
          ((Fintype.card M : ℝ) * Fintype.card Salt) +
        (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j +
        (if Function.Injective (fun j => (ks j).1) then (0 : ℝ) else 1) := by
      let dec := fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2
      by_cases hinj : Function.Injective (fun j => (ks j).1)
      · simp only [if_pos hinj, add_zero]
        have hfb_le (fb : Fin u → M) :
            (probOutput (Option.isSome <$> UMultiTouch.diagnose
              (tagMarkedPlay P (fun m s => g (m, s)) (combine u ks fb) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (C × Salt)))) true).toReal ≤
            mean (fun F : TagAddr PK M C Salt → K =>
              (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) []))
                (anyRecovered dummy (fun i => (ks i).1) dec)).toReal) +
            ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
              ((Fintype.card M : ℝ) * Fintype.card Salt) +
            (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j := by
          rw [diag_split]
          have hsupp := tag_no_cross_or_later (cap := cap) P (fun m s => g (m, s)) (combine u ks fb) (fun _ => rfl) hinj
            (A fun i => (ks i).1) (Hist.empty : Hist u cap (C × Salt)) (fun _ => none) (fun _ => none)
            (fun _ _ (h : (none : Option (Fin u)) = some _) => by cases h)
            (fun _ _ _ (h : (none : Option (K × UMultiTouch.SourceOfRead (Fin u))) = some _) => by cases h)
          have hzero (r : UMultiTouch.Reason) (hbad : ∀ a : TagAddr PK M C Salt, ¬ noBadReason (some (r, a))) :
              tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A r = 0 := by
            unfold tagEvent
            have he0 : probEvent (UMultiTouch.diagnose (tagMarkedPlay P (fun m s => g (m, s))
                (combine u ks fb) (A fun i => (ks i).1) (Hist.empty : Hist u cap (C × Salt)))) (UMultiTouch.hasReason r) = 0 := by
              rw [probEvent_eq_zero_iff]
              intro x hx hrx
              rcases x with _ | ⟨r', a⟩
              · cases hrx
              · obtain rfl := hrx; exact hbad a (hsupp _ hx)
            change (probEvent (UMultiTouch.diagnose (tagMarkedPlay P (fun m s => g (m, s))
                (combine u ks fb) (A fun i => (ks i).1) (Hist.empty : Hist u cap (C × Salt)))) (UMultiTouch.hasReason r)).toReal = 0
            rw [he0, ENNReal.toReal_zero]
          have hls := hzero .laterSame (fun _ h => h)
          have hlo := hzero .laterOther (fun _ h => h)
          have heo := hzero .earlierOther (fun _ h => h)
          have hre := tag_rep_early_bound P (fun m s => g (m, s)) (combine u ks fb) (fun _ => rfl) hinj cap qD A hd
          have hpub := public_le_anyFound P g (combine u ks fb) (fun _ => rfl) cap A
          have hsplit_F (F : TagAddr PK M C Salt → K) :
              (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyFound fun i => (ks i).1)).toReal ≤
              (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyRecovered dummy (fun i => (ks i).1) dec)).toReal +
              (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j := by
            have hunion :
                probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                  (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyFound fun i => (ks i).1) ≤
                probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                  (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyRecovered dummy (fun i => (ks i).1) dec) +
                probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                  (Hist.empty : Hist u cap (M × (C × Salt))) [])) (fun z => anyBad dec z.2) := by
              simp only [probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
              apply ENNReal.tsum_le_tsum; intro z
              by_cases hz : anyFound (fun i => (ks i).1) z
              · rcases anyFound_le_recovered_or_bad dummy (fun i => (ks i).1) hinj dec z hz with h1 | h2
                · simp [hz, h1]
                · simp [hz, h2]
              · simp [hz]
            have hr := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probEvent_ne_top, probEvent_ne_top⟩) hunion
            rw [ENNReal.toReal_add probEvent_ne_top probEvent_ne_top] at hr
            have hbad : (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) [])) (fun z => anyBad dec z.2)).toReal ≤
              (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j :=
              anyBad_le_risk P g (combine u ks fb) cap A F
            exact hr.trans (add_le_add_right hbad _)
          have hpub' :
              tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .candidate +
              tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .incorrect ≤
              mean (fun F : TagAddr PK M C Salt → K =>
                (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                  (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyRecovered dummy (fun i => (ks i).1) dec)).toReal) +
              (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j := by
            apply hpub.trans
            have hm := mean_le _ _ hsplit_F
            rwa [mean_add_const] at hm
          change tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .candidate +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .incorrect +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .earlierSame +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .earlierOther +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .laterSame +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .laterOther +
            tagEvent P (fun m s => g (m, s)) (combine u ks fb) cap A .repeated ≤ _
          rw [hls, hlo, heo, add_zero, add_zero, add_zero]
          linarith only [hre, hpub']
        have havg_fb := mean_le _ _ hfb_le
        rw [mean_add_const, mean_add_const] at havg_fb
        have hrows := multi_rows_bound_event (fun i => (ks i).1) hinj dec
          (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1) (Hist.empty : Hist u cap (M × (C × Salt))) [])
          (anyRecovered dummy (fun i => (ks i).1) dec) qF (tagMachine_budget P g (fun i => (ks i).1) (A fun i => (ks i).1) Hist.empty [] qF (hf _))
        have hrows_le :
            mean (fun fb : Fin u → M => mean (fun F : TagAddr PK M C Salt → K =>
              (probEvent (multiRaw (fun i => (ks i).1) dec fb F (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) []))
                (anyRecovered dummy (fun i => (ks i).1) dec)).toReal)) ≤
            mean (fun T : RowTable PK M (C × Salt) K =>
              (probEvent (multiRows (fun i => (ks i).1) dec T (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) []))
                (anyRecovered dummy (fun i => (ks i).1) dec)).toReal) +
            (qF : ℝ) / Fintype.card M :=
          mean_le_of_sub_abs hrows
        exact havg_fb.trans (add_le_add_left (add_le_add_left hrows_le _) _)
      · simp only [if_neg hinj]
        have hle1 : mean (fun fb : Fin u → M =>
            (probOutput (Option.isSome <$> UMultiTouch.diagnose
              (tagMarkedPlay P (fun m s => g (m, s)) (combine u ks fb) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (C × Salt)))) true).toReal) ≤ 1 := by
          refine (mean_le _ (fun _ => (1 : ℝ)) fun fb =>
            (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one).trans_eq (mean_const 1)
        have hnn1 : 0 ≤ mean (fun T : RowTable PK M (C × Salt) K =>
            (probEvent (multiRows (fun i => (ks i).1) dec T (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
              (Hist.empty : Hist u cap (M × (C × Salt))) [])) (anyRecovered dummy (fun i => (ks i).1) dec)).toReal) :=
          mean_nn _ fun _ => ENNReal.toReal_nonneg
        have hnn2 : 0 ≤ (qF : ℝ) / Fintype.card M := by positivity
        have hnn3 : 0 ≤ ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
            ((Fintype.card M : ℝ) * Fintype.card Salt) := by positivity
        have hnn4 : 0 ≤ (cap : ℝ) * ∑ j : Fin u, UIncorrect.risk P (fun m s => g (m, s)) (combine u ks (fun _ => dummy)) j :=
          mul_nonneg (Nat.cast_nonneg _) (Finset.sum_nonneg fun _ _ => by
            unfold UIncorrect.risk; apply mean_nn; intro _; apply mean_nn; intro _; split <;> norm_num)
        linarith only [hle1, hnn1, hnn2, hnn3, hnn4]
    have hexp_le : ∀ (f₁ f₂ : (Fin u → PK × SK) → ℝ), (∀ x, f₁ x ≤ f₂ x) →
        UCCAAverage.expect (STEventTrace.keys P.keygen u) f₁ ≤ UCCAAverage.expect (STEventTrace.keys P.keygen u) f₂ :=
      fun _ _ h => Finset.sum_le_sum fun x _ => mul_le_mul_of_nonneg_left (h x) ENNReal.toReal_nonneg
    have hexp_add (f₁ f₂ : (Fin u → PK × SK) → ℝ) :
        UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun x => f₁ x + f₂ x) =
        UCCAAverage.expect (STEventTrace.keys P.keygen u) f₁ + UCCAAverage.expect (STEventTrace.keys P.keygen u) f₂ := by
      unfold UCCAAverage.expect; simp_rw [mul_add, Finset.sum_add_distrib]
    have hsum_step := hexp_le _ _ hpt
    simp_rw [hexp_add, hexp_const, hexp_coll, hexp_risk] at hsum_step
    exact hsum_step
  have hmain :
      indAdvantage (runROM (Games.indCCA (uTagged P) u cap A)) legal ≤
      mean (fun g : M × Salt → R =>
        UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun ks =>
          mean (fun T : RowTable PK M (C × Salt) K =>
            (probEvent (multiRows (fun i => (ks i).1)
              (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2) T
              (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) []))
              (anyRecovered dummy (fun i => (ks i).1)
                (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2))).toReal))) +
      (qF : ℝ) / Fintype.card M +
      ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
        ((Fintype.card M : ℝ) * Fintype.card Salt) +
      mean (fun g : M × Salt → R =>
        (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u)
          (fun ks => UIncorrect.risk P (fun m s => g (m, s)) ks j)) +
      pkCollision P u := by
    apply (tag_indCCA_to_touch P u cap A legal).trans
    simp_rw [diag_bind_keys]
    have hm := mean_le _ _ hkey_split
    simp only [UCCAAverage.mean_add, mean_const] at hm
    exact hm
  have how_eq :
      mean (fun g : M × Salt → R =>
        UCCAAverage.expect (STEventTrace.keys P.keygen u) (fun ks =>
          mean (fun T : RowTable PK M (C × Salt) K =>
            (probEvent (multiRows (fun i => (ks i).1)
              (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2) T
              (tagMachine P g (fun i => (ks i).1) (A fun i => (ks i).1)
                (Hist.empty : Hist u cap (M × (C × Salt))) []))
              (anyRecovered dummy (fun i => (ks i).1)
                (fun i => STU.checked P (fun m s => g (m, s)) (ks i).1 (ks i).2))).toReal))) =
      searchAdvantage (runROM (Games.owPCA (STU.st (K := K) P) u cap
        (fun pub => STSecret.withG (tightSolver (K := K) cap dummy A pub)))) := by
    rw [STSecret.game_secret]
    have hrom := MixedROM.runROM_as_mean (STSecret.game P true u cap (tightSolver (K := K) cap dummy A)) true
    have hrun_eq : searchAdvantage (runROM (STSecret.game P true u cap (tightSolver (K := K) cap dummy A))) =
        mean (fun g : M × Salt → R => (probOutput (UChallenge.fixed g
          (STSecret.game P true u cap (tightSolver (K := K) cap dummy A))) true).toReal) := by
      exact hrom
    rw [hrun_eq]
    apply congrArg mean; funext g
    rw [tightSolver_fixed_eq P g cap dummy A]
    have hbind_true {X : Type} [Fintype X] (d : ProbComp X) (f : X → ProbComp Bool) :
        (probOutput (d >>= f) true).toReal = UCCAAverage.expect d (fun x => (probOutput (f x) true).toReal) :=
      UCCAAverage.bind_mass d f true
    rw [hbind_true]
    apply congrArg (UCCAAverage.expect (STEventTrace.keys P.keygen u)); funext ks
    rw [hbind_true]
    have hunif_mean (f : RowTable PK M (C × Salt) K → ℝ) :
        UCCAAverage.expect (Games.uniform (RowTable PK M (C × Salt) K)) f = mean f := by
      unfold UCCAAverage.expect Games.uniform mean
      simp [probOutput_uniformSelectFinset, ENNReal.toReal_inv, div_eq_inv_mul, Finset.mul_sum]
    rw [hunif_mean]
    apply congrArg mean; funext T
    have hdec (q : ProbComp (TagOut u cap PK M C Salt)) (E : TagOut u cap PK M C Salt → Prop) :
        probOutput (q >>= fun z => pure (decide (E z))) true = probEvent q E := by
      change probOutput ((fun z => decide (E z)) <$> q) true = probEvent q E
      rw [← probEvent_eq_eq_probOutput, probEvent_map]; simp [Function.comp_def]
    rw [hdec]
  have hfail_le :
      mean (fun g : M × Salt → R =>
        (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u)
          (fun ks => UIncorrect.risk P (fun m s => g (m, s)) ks j)) ≤
      ((u * cap : ℕ) : ℝ) * (STSecret.oneKeyFailure P total).toReal := by
    have h1 (g : M × Salt → R) :
        (cap : ℝ) * ∑ j : Fin u, UCCAAverage.expect (STEventTrace.keys (UKeySeparation.keyDraw P) u)
          (fun ks => UIncorrect.risk P (fun m s => g (m, s)) ks j) =
        ((u * cap : ℕ) : ℝ) * UCCAAverage.expect P.keygen
          (fun k => mean fun m => mean fun s => UCCAError.error P g k m s) := by
      simp_rw [UIncorrect.single_risk P total g]
      simp [Finset.sum_const, nsmul_eq_mul, Nat.cast_mul]; ring
    simp_rw [h1]
    have hscale (c : ℝ) (f : (M × Salt → R) → ℝ) : mean (fun g => c * f g) = c * mean f := by
      unfold mean; rw [← Finset.mul_sum, mul_div_assoc]
    rw [hscale]
    apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
    exact UCCAError.bound P total
  rw [how_eq] at hmain
  linarith only [hmain, hfail_le]

/-- **Tight Multi-User, Multi-Challenge Composition (Lemma 4 + Lemma 2):**
Composing `tight_multiuser_owPCA` with `Lemma2.exists_paper_bound_salted` yields
a **factor-`2`** reduction from `IND_{cap, u}-CCA` of GHS25 Figure 13 (`uTagged P`)
directly to multi-user `IND_{cap, u}-CPA` of the base PKE `STBaseIND.plain P`,
with ZERO `u` or `cap` multiplier on `Adv^{IND_{cap, u}-CPA}`! -/
theorem tight_multiuser_base_IND {u : ℕ} [NeZero u]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qF qD : ℕ) (dummy : M) (A : Attack u PK M Salt C R K)
    (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within dCost (A pub) qD)
    (salts : (u * cap)^2 ≤ Fintype.card Salt)
    (legal : probFailure (runROM (Games.indCCA (uTagged P) u cap A)) = 0) :
    ∃ (B : Lemma2.BaseTest u PK M C) (legalB : probFailure (Lemma2.experiment P cap B) = 0),
      indAdvantage (runROM (Games.indCCA (uTagged P) u cap A)) legal ≤
        2 * indAdvantage (Lemma2.experiment P cap B) legalB +
        (6 * ((max 1 (qG + qF) : ℕ) : ℝ) + (qF : ℝ) + (cap : ℝ)) / Fintype.card M +
        1 / (Fintype.card Salt : ℝ)^2 +
        ((u : ℝ) * (cap.choose 2 : ℝ) + (cap : ℝ) * (qD : ℝ)) /
          ((Fintype.card M : ℝ) * Fintype.card Salt) +
        (((u * cap : ℕ) : ℝ) + (if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u)) *
          (STSecret.oneKeyFailure P total).toReal +
        pkCollision P u := by
  have h1 := tight_multiuser_owPCA (K := K) P total cap qF qD dummy A hf hd legal
  obtain ⟨B, legalB, h2⟩ := Lemma2.exists_paper_bound_salted (K := K) P total u cap qG qF dummy
    (tightSolver (K := K) cap dummy A)
    (tightSolver_hashCost (K := K) cap qG dummy A hg)
    (tightSolver_pcoCost (K := K) cap qF dummy A hf) salts
  refine ⟨B, legalB, ?_⟩
  have ha : (6 * ((max 1 (qG + qF) : ℕ) : ℝ) + (qF : ℝ) + (cap : ℝ)) / Fintype.card M =
      6 * ((max 1 (qG + qF) : ℕ) : ℝ) / Fintype.card M + (qF : ℝ) / Fintype.card M + (cap : ℝ) / Fintype.card M := by
    ring
  have hb : (((u * cap : ℕ) : ℝ) + (if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u)) *
      (STSecret.oneKeyFailure P total).toReal =
      ((u * cap : ℕ) : ℝ) * (STSecret.oneKeyFailure P total).toReal +
      (if qF = 0 then 0 else ((qG + qF + u * cap : ℕ) : ℝ) * u * (STSecret.oneKeyFailure P total).toReal) := by
    split_ifs <;> ring
  rw [ha, hb]
  linarith only [h1, h2]

end TightCCA

end
end Frodo.Security.Lemma4Tight

