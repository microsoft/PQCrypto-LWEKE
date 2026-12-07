import SecurityProofs.Additional.Anonymity

/-! A two-phase, key-revealing anonymity game for the exact fixed-table ROM of
`Anonymity.realAnoCCAGame`. This is supplemental to the paper claims. -/

namespace Frodo.Security.Section73.Anonymity.TwoPhase

open OracleSpec OracleComp Games SHAKEMatrix Hybrid
open scoped Classical ENNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false

open private win_bind_real win_diff_bind_le sum_pmf_toReal from SecurityProofs.Additional.Anonymity

section Execution

variable {ι : Type} {O : OracleSpec ι} {X Y T : Type}

/-- A fixed environment: every answer has a total finite probability law. -/
abbrev Replies (O : OracleSpec ι) := (i : ι) → O.domain i → PMF (O.range i)

private def execute (reply : Replies O) (p : OracleComp O X)
    (ret : X → PMF Y) (abort : PMF Y) : PMF Y :=
  p.construct' (C := fun _ => PMF Y) ret
    (fun i t _ k => (reply i t).bind k) abort

private theorem execute_pure (reply : Replies O) (a : X) (ret : X → PMF Y) (abort : PMF Y) :
    execute reply (pure a) ret abort = ret a := rfl

private theorem execute_failure (reply : Replies O) (ret : X → PMF Y) (abort : PMF Y) :
    execute reply failure ret abort = abort := rfl

private theorem execute_query (reply : Replies O) (i : ι) (t : O.domain i)
    (k : O.range i → OracleComp O X) (ret : X → PMF Y) (abort : PMF Y) :
    execute reply (liftM (query i t) >>= k) ret abort =
      (reply i t).bind (fun a => execute reply (k a) ret abort) := rfl

private theorem execute_compose (reply : Replies O) (p : OracleComp O X)
    (k : X → OracleComp O Y) {Z : Type} (ret : Y → PMF Z) (abort : PMF Z) :
    execute reply (p >>= k) ret abort =
      execute reply p (fun a => execute reply (k a) ret abort) abort := by
  induction p using OracleComp.inductionOn with
  | pure a => rw [pure_bind, execute_pure]
  | failure => rw [failure_bind, execute_failure, execute_failure]
  | query_bind i t next ih =>
    simp only [bind_assoc, execute_query, ih]

private theorem execute_post (reply : Replies O) (p : OracleComp O X) (ret : X → PMF Y)
    (abort : PMF Y) {Z : Type} (obs : Y → PMF Z) :
    (execute reply p ret abort).bind obs =
      execute reply p (fun x => (ret x).bind obs) (abort.bind obs) := by
  induction p using OracleComp.inductionOn with
  | pure a => simp only [execute_pure]
  | failure => simp only [execute_failure]
  | query_bind i t next ih => simp only [execute_query, PMF.bind_bind, ih]

private theorem execute_map (reply : Replies O) (p : OracleComp O X) (ret : X → PMF Y)
    (abort : PMF Y) {Z : Type} (obs : Y → Z) :
    (execute reply p ret abort).map obs =
      execute reply p (fun x => (ret x).map obs) (abort.map obs) :=
  execute_post reply p ret abort (PMF.pure ∘ obs)

/-- Stop at the first marked query; count it even on a run that would fail later. -/
private def hit (reply : Replies O) (marked : (i : ι) → O.domain i → Bool)
    (p : OracleComp O X) : PMF Bool :=
  p.construct' (C := fun _ => PMF Bool) (fun _ => PMF.pure false)
    (fun i t _ k => if marked i t then PMF.pure true else (reply i t).bind k)
    (PMF.pure false)

private theorem hit_query (reply : Replies O) (mark : (i : ι) → O.domain i → Bool) (i : ι)
    (t : O.domain i) (k : O.range i → OracleComp O X) :
    hit reply mark (liftM (query i t) >>= k) =
      if mark i t then PMF.pure true else (reply i t).bind (fun a => hit reply mark (k a)) := rfl

private theorem win_range (p : PMF Bool) : 0 ≤ win p ∧ win p ≤ 1 :=
  ⟨ENNReal.toReal_nonneg, by
    simpa [win] using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤) (p.coe_le_one true)⟩

private theorem win_false : win (PMF.pure false) = 0 := by simp [win]
private theorem win_true : win (PMF.pure true) = 1 := by simp [win]

/-- Until the first marked query the two interpreters have identical responses. -/
private theorem prefix_gap [∀ i, Fintype (O.range i)] (reply changed : Replies O)
    (marked : (i : ι) → O.domain i → Bool) (agree : ∀ i t, marked i t = false → reply i t = changed i t)
    (p : OracleComp O X) (ret : X → PMF Bool) (abort : PMF Bool) :
    |win (execute reply p ret abort) - win (execute changed p ret abort)| ≤ win (hit reply marked p) := by
  induction p using OracleComp.inductionOn with
  | pure a =>
    rw [execute_pure, execute_pure, sub_self, abs_zero]
    exact (win_range _).1
  | failure =>
    rw [execute_failure, execute_failure, sub_self, abs_zero]
    exact (win_range _).1
  | query_bind i t k ih =>
    rw [execute_query, execute_query, hit_query]
    cases h : marked i t with
    | true =>
      rw [if_pos rfl, win_true]
      exact abs_le.mpr ⟨by linarith [(win_range ((reply i t).bind fun a => execute reply (k a) ret abort)).1,
          (win_range ((changed i t).bind fun a => execute changed (k a) ret abort)).2],
        by linarith [(win_range ((reply i t).bind fun a => execute reply (k a) ret abort)).2,
          (win_range ((changed i t).bind fun a => execute changed (k a) ret abort)).1]⟩
    | false =>
      simp only [Bool.false_eq_true, if_false]
      rw [← agree i t h]
      refine (win_diff_bind_le ..).trans ?_
      rw [win_bind_real]
      exact Finset.sum_le_sum fun a _ => mul_le_mul_of_nonneg_left (ih a) ENNReal.toReal_nonneg

private theorem average_hit_le [Fintype T] [∀ i, Fintype (O.range i)] (reply : Replies O)
    (challenge : PMF T) (mark : T → (i : ι) → O.domain i → Bool) (w : ι → ℕ) (ε : ℝ)
    (he : 0 ≤ ε) (step : ∀ i t, win (challenge.map fun z => mark z i t) ≤ (w i : ℝ) * ε)
    (p : OracleComp O X) (q : ℕ) (hq : USimulation.Within w p q) :
    win (challenge.bind fun z => hit reply (mark z) p) ≤ (q : ℝ) * ε := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure a =>
    change win (challenge.bind fun _ => PMF.pure false) ≤ _
    rw [PMF.bind_const, win_false]
    positivity
  | failure =>
    change win (challenge.bind fun _ => PMF.pure false) ≤ _
    rw [PMF.bind_const, win_false]
    positivity
  | query_bind i t next ih =>
    obtain ⟨hw, hnext⟩ := hq
    let continuation := fun z : T => (reply i t).bind (fun a => hit reply (mark z) (next a))
    have one (z : T) : win (hit reply (mark z) (liftM (query i t) >>= next)) ≤
        win (PMF.pure (mark z i t)) + win (continuation z) := by
      rw [hit_query]
      cases h : mark z i t <;> simp only [Bool.false_eq_true, if_false, if_true, win_true, win_false, zero_add]
      · exact le_rfl
      · linarith [(win_range (continuation z)).1]
    have cont : win (challenge.bind continuation) ≤ ((q - w i : ℕ) : ℝ) * ε := by
      unfold continuation
      rw [PMF.bind_comm, win_bind_real]
      calc
        _ ≤ ∑ a, ((reply i t) a).toReal * (((q - w i : ℕ) : ℝ) * ε) :=
          Finset.sum_le_sum fun a _ => mul_le_mul_of_nonneg_left (ih a _ (hnext a)) ENNReal.toReal_nonneg
        _ = _ := by rw [← Finset.sum_mul, sum_pmf_toReal, one_mul]
    have hstep := step i t
    rw [← PMF.bind_pure_comp, win_bind_real] at hstep
    change (∑ z, (challenge z).toReal * win (PMF.pure (mark z i t))) ≤ _ at hstep
    rw [win_bind_real] at cont ⊢
    calc
      _ ≤ ∑ z, (challenge z).toReal * (win (PMF.pure (mark z i t)) + win (continuation z)) :=
        Finset.sum_le_sum fun z _ => mul_le_mul_of_nonneg_left (one z) ENNReal.toReal_nonneg
      _ ≤ (w i : ℝ) * ε + ((q - w i : ℕ) : ℝ) * ε := by
        simp only [mul_add, Finset.sum_add_distrib]
        exact add_le_add hstep cont
      _ = _ := by rw [← add_mul, ← Nat.cast_add, Nat.add_sub_of_le hw]

end Execution

section Game

variable {PK SK C M Salt D R K SS : Type}
  [Fintype PK] [Nonempty PK] [DecidableEq PK]
  [Fintype SK] [Nonempty SK]
  [Fintype C] [Nonempty C] [DecidableEq C]
  [Fintype M] [Nonempty M] [DecidableEq M]
  [Fintype Salt] [Nonempty Salt] [DecidableEq Salt]
  [Fintype D] [Nonempty D] [DecidableEq D]
  [Fintype R] [Nonempty R] [DecidableEq R]
  [Fintype K] [Nonempty K] [DecidableEq K]
  [Fintype SS] [Nonempty SS] [DecidableEq SS]

/-- Both phases have the same public interface and both decapsulation ports.
The first phase receives neither the recipient bit nor the challenge. -/
structure Adversary (PK C M Salt D R K SS : Type) where
  State : Type
  pre : PK → PK → OracleComp (AnoCCASpec PK C M Salt D R K SS) State
  post : State → (C × Salt) → SS → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool

/-- Turn the two phases into a challenge-up-front adversary. The pre-phase
ignores the challenge. Its queries are forwarded, not answered for free. -/
def compile (A : Adversary PK C M Salt D R K SS) : AnoCCAAdv PK C M Salt D R K SS :=
  fun pk₀ pk₁ ct ss => A.pre pk₀ pk₁ >>= fun st => A.post st ct ss

theorem compile_within (A : Adversary PK C M Salt D R K SS)
    (w : (ℕ ⊕ FOIdx) ⊕ Unit → ℕ) (pre post : ℕ)
    (before : ∀ a b, USimulation.Within w (A.pre a b) pre)
    (after : ∀ st ct ss, USimulation.Within w (A.post st ct ss) post) :
    ∀ a b ct ss, USimulation.Within w (compile A a b ct ss) (pre + post) :=
  fun a b ct ss => USimulation.Within.bind (before a b) (fun st => after st ct ss)

private abbrev Tables (PK C M Salt D R K SS : Type) :=
  (PK → D) × (D × M × Salt → R × K) × (C × Salt × K → SS)

private structure Setup (PK SK C M Salt D R K SS : Type) where
  left : PK × SK
  right : PK × SK
  fallback₀ : K
  fallback₁ : K
  tables : Tables PK C M Salt D R K SS

private def replies (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (refuse : Option (C × Salt)) : Replies (AnoCCASpec PK C M Salt D R K SS)
  | .inl (.inl n), _ => flat (Fin (n + 1))
  | .inl (.inr .g1), a => PMF.pure (W.tables.1 a)
  | .inl (.inr .g2), a => PMF.pure (W.tables.2.1 a)
  | .inl (.inr .f), a => PMF.pure (W.tables.2.2 a)
  | .inr (), (j,c) =>
    PMF.pure (if refuse = some c then none else
      let pk := if j = 0 then W.left.1 else W.right.1
      let sk := if j = 0 then W.left.2 else W.right.2
      let s := if j = 0 then W.fallback₀ else W.fallback₁
      let m := P.decrypt sk c.1
      let rk := W.tables.2.1 (W.tables.1 pk, m, c.2)
      let ss := if c.1 = P.encrypt pk m rk.1 then W.tables.2.2 (c.1, c.2, rk.2)
                  else W.tables.2.2 (c.1, c.2, s)
      some ss)

private local instance finiteReply (i : (ℕ ⊕ FOIdx) ⊕ Unit) :
    Fintype ((AnoCCASpec PK C M Salt D R K SS).range i) := by
  rcases i with (n | (⟨⟩ | ⟨⟩ | ⟨⟩)) | ⟨⟩
  · exact inferInstanceAs (Fintype (Fin (n + 1)))
  · exact inferInstanceAs (Fintype D)
  · exact inferInstanceAs (Fintype (R × K))
  · exact inferInstanceAs (Fintype SS)
  · exact inferInstanceAs (Fintype (Option SS))

private theorem execute_real (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (ct : C × Salt) (p : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    execute (replies P W (some ct)) p PMF.pure (PMF.pure false) =
      realAnoExec P W.tables.1 W.tables.2.1 W.tables.2.2
        W.left.1 W.left.2 W.fallback₀ W.right.1 W.right.2 W.fallback₁ ct p := by
  induction p using OracleComp.inductionOn with
  | pure a => rfl
  | failure => rfl
  | query_bind i t next ih =>
    rw [execute_query]
    rcases i with (n | (⟨⟩ | ⟨⟩ | ⟨⟩)) | ⟨⟩
    · exact congrArg ((flat (Fin (n+1))).bind) (funext ih)
    · simp only [replies, PMF.pure_bind]
      exact ih (W.tables.1 t)
    · simp only [replies, PMF.pure_bind]
      exact ih (W.tables.2.1 t)
    · simp only [replies, PMF.pure_bind]
      exact ih (W.tables.2.2 t)
    · obtain ⟨j,c⟩ := t
      let pk := if j = 0 then W.left.1 else W.right.1
      let sk := if j = 0 then W.left.2 else W.right.2
      let s := if j = 0 then W.fallback₀ else W.fallback₁
      let m := P.decrypt sk c.1
      let rk := W.tables.2.1 (W.tables.1 pk, m, c.2)
      let ss := if c.1 = P.encrypt pk m rk.1 then W.tables.2.2 (c.1, c.2, rk.2)
                else W.tables.2.2 (c.1, c.2, s)
      let aux := realAnoExec P W.tables.1 W.tables.2.1 W.tables.2.2 W.left.1 W.left.2
        W.fallback₀ W.right.1 W.right.2 W.fallback₁ ct
      change ((PMF.pure (if some ct = some c then none else some ss)).bind fun a =>
        execute (replies P W (some ct)) (next a) PMF.pure (PMF.pure false)) =
        (if c = ct then aux (next none) else aux (next (some ss)))
      rw [PMF.pure_bind]
      by_cases h : c = ct
      · subst c
        simp only [ite_true]
        exact ih none
      · have h' : (some ct : Option (C × Salt)) ≠ some c := fun e => h (Option.some.inj e).symm
        rw [if_neg h, if_neg h']
        exact ih (some ss)

private def tableCoins : PMF (Tables PK C M Salt D R K SS) :=
  (flat (PK → D)).bind fun g₁ => (flat (D × M × Salt → R × K)).bind fun g₂ =>
    (flat (C × Salt × K → SS)).map fun f => (g₁,g₂,f)

private abbrev Coins (M Salt : Type) := Bool × M × Salt

private def challengeCoins : PMF (Coins M Salt) :=
  Frodo.Security.PKE.coin.bind fun b => (flat M).bind fun m => (flat Salt).map fun s => (b,m,s)

private def withSetup (keygen : PMF (PK × SK)) (f : Setup PK SK C M Salt D R K SS → PMF X) : PMF X :=
  keygen.bind fun l => keygen.bind fun r => (flat K).bind fun s₀ => (flat K).bind fun s₁ =>
    (tableCoins (PK:=PK) (C:=C) (M:=M) (Salt:=Salt) (D:=D) (R:=R) (K:=K) (SS:=SS)).bind fun tables =>
      f ⟨l,r,s₀,s₁,tables⟩

private def encapsulate (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (z : Coins M Salt) : (C × Salt) × SS :=
  let pk := if z.1 then W.right.1 else W.left.1
  let rk := W.tables.2.1 (W.tables.1 pk, z.2.1, z.2.2)
  let ct := (P.encrypt pk z.2.1 rk.1, z.2.2)
  (ct, W.tables.2.2 (ct.1, ct.2, rk.2))

private def phaseAt (P : ExplicitPKE PK SK C M R) (A : Adversary PK C M Salt D R K SS)
    (W : Setup PK SK C M Salt D R K SS) (masked : Bool) (z : Coins M Salt) : PMF Bool :=
  let (ct,ss) := encapsulate P W z
  let finish := PMF.pure (false == z.1)
  execute (replies P W (if masked then some ct else none)) (A.pre W.left.1 W.right.1)
    (fun st => execute (replies P W (some ct)) (A.post st ct ss) (fun g => PMF.pure (g == z.1)) finish)
    finish

/-- Real two-phase salted-FO anonymity. Pre-challenge queries decapsulate
without exclusion; the post-challenge oracle refuses the challenge under
both keys. Abort-to-`false` is the existing total PMF guess convention. -/
def game (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) : PMF Bool :=
  withSetup keygen fun W =>
    (execute (replies P W none) (A.pre W.left.1 W.right.1)
      (fun st => PMF.pure (some st)) (PMF.pure none)).bind fun st =>
      (challengeCoins (M:=M) (Salt:=Salt)).bind fun z =>
        let (ct,ss) := encapsulate P W z
        let finish := PMF.pure (false == z.1)
        match st with
        | none => finish
        | some x => execute (replies P W (some ct)) (A.post x ct ss) (fun g => PMF.pure (g == z.1)) finish

private theorem game_reorder (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) :
    game P keygen A = withSetup keygen fun W => challengeCoins.bind (phaseAt P A W false) := by
  unfold game
  apply congrArg (withSetup keygen)
  funext W
  rw [PMF.bind_comm]
  apply congrArg ((challengeCoins (M:=M) (Salt:=Salt)).bind)
  funext z
  rw [execute_post]
  simp only [PMF.pure_bind]
  rfl

private theorem masked_eq (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) :
    (withSetup keygen fun W => challengeCoins.bind (phaseAt P A W true)) =
      realAnoCCAGame P keygen (compile A) := by
  have inner (W : Setup PK SK C M Salt D R K SS) (z : Coins M Salt) :
      phaseAt P A W true z =
        let (ct,ss) := encapsulate P W z
        (realAnoExec P W.tables.1 W.tables.2.1 W.tables.2.2 W.left.1 W.left.2 W.fallback₀
          W.right.1 W.right.2 W.fallback₁ ct (compile A W.left.1 W.right.1 ct ss)).map (fun g => g == z.1) := by
    rcases q : encapsulate P W z with ⟨ct,ss⟩
    simp only [phaseAt, q, ite_true, ← execute_real, execute_map, PMF.pure_map, compile, execute_compose]
  have outer (l r : PK × SK) (s₀ s₁ : K) :
      (tableCoins (PK:=PK) (C:=C) (M:=M) (Salt:=Salt) (D:=D) (R:=R) (K:=K) (SS:=SS)).bind
        (fun tables => challengeCoins.bind (phaseAt P A ⟨l,r,s₀,s₁,tables⟩ true)) =
      challengeCoins.bind (fun z => tableCoins.bind fun tables =>
        let W : Setup PK SK C M Salt D R K SS := ⟨l,r,s₀,s₁,tables⟩
        let (ct,ss) := encapsulate P W z
        (realAnoExec P tables.1 tables.2.1 tables.2.2 l.1 l.2 s₀ r.1 r.2 s₁ ct
          (compile A l.1 r.1 ct ss)).map (fun g => g == z.1)) := by
    rw [PMF.bind_comm]
    apply congrArg ((challengeCoins (M:=M) (Salt:=Salt)).bind)
    funext z
    apply congrArg ((tableCoins (PK:=PK) (C:=C) (M:=M) (Salt:=Salt) (D:=D) (R:=R) (K:=K) (SS:=SS)).bind)
    funext tables
    exact inner ⟨l,r,s₀,s₁,tables⟩ z
  unfold withSetup realAnoCCAGame
  apply congrArg keygen.bind; funext l; rcases l with ⟨pk₀,sk₀⟩
  apply congrArg keygen.bind; funext r; rcases r with ⟨pk₁,sk₁⟩
  apply congrArg ((flat K).bind); funext s₀
  apply congrArg ((flat K).bind); funext s₁
  rw [outer]
  simp only [challengeCoins, tableCoins, PMF.bind_bind, PMF.bind_map, Function.comp_def, encapsulate]

/-- The challenge-up-front model embeds as the empty first phase. -/
def fromUpfront (B : AnoCCAAdv PK C M Salt D R K SS) : Adversary PK C M Salt D R K SS where
  State := PK × PK
  pre := fun l r => pure (l,r)
  post := fun st => B st.1 st.2

theorem game_fromUpfront (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (B : AnoCCAAdv PK C M Salt D R K SS) :
    game P keygen (fromUpfront B) = realAnoCCAGame P keygen B := by
  have eqCompile : compile (fromUpfront B) = B := by
    funext l r ct ss
    simp only [compile, fromUpfront, pure_bind]
  rw [game_reorder, ← eqCompile, ← masked_eq]
  apply congrArg (withSetup keygen)
  funext W
  apply congrArg ((challengeCoins (M:=M) (Salt:=Salt)).bind)
  funext z
  rcases h : encapsulate P W z with ⟨ct,ss⟩
  simp only [phaseAt, h, fromUpfront, compile, pure_bind, execute_pure]

private theorem bind_gap_const {X : Type} [Fintype X] (d : PMF X) (f g : X → PMF Bool)
    (δ : ℝ) (h : ∀ x, |win (f x) - win (g x)| ≤ δ) :
    |win (d.bind f) - win (d.bind g)| ≤ δ := by
  refine (win_diff_bind_le d f g).trans ?_
  calc
    _ ≤ ∑ x, (d x).toReal * δ :=
      Finset.sum_le_sum fun x _ => mul_le_mul_of_nonneg_left (h x) ENNReal.toReal_nonneg
    _ = δ := by rw [← Finset.sum_mul, sum_pmf_toReal, one_mul]

private def decapMark (relation : (C × Salt) → (C × Salt) → Bool) (ct : C × Salt) :
    (i : (ℕ ⊕ FOIdx) ⊕ Unit) → (AnoCCASpec PK C M Salt D R K SS).domain i → Bool
  | .inl _, _ => false
  | .inr (), a => relation ct a.2

private theorem phase_gap (P : ExplicitPKE PK SK C M R) (A : Adversary PK C M Salt D R K SS)
    (W : Setup PK SK C M Salt D R K SS) (z : Coins M Salt)
    (relation : (C × Salt) → (C × Salt) → Bool)
    (onChallenge : relation (encapsulate P W z).1 (encapsulate P W z).1 = true) :
    |win (phaseAt P A W false z) - win (phaseAt P A W true z)| ≤
      win (hit (replies P W none) (decapMark (PK:=PK) (M:=M) (D:=D) (R:=R) (K:=K) (SS:=SS)
        relation (encapsulate P W z).1) (A.pre W.left.1 W.right.1)) := by
  rcases h : encapsulate P W z with ⟨ct,ss⟩
  simp only [phaseAt, h, Bool.false_eq_true, ite_false, ite_true]
  apply prefix_gap
  intro i t hmark
  rcases i with (n | (⟨⟩ | ⟨⟩ | ⟨⟩)) | ⟨⟩
  · rfl
  · rfl
  · rfl
  · rfl
  · obtain ⟨j,c⟩ := t
    have h' : (some ct : Option (C × Salt)) ≠ some c := by
      intro eq
      have e := Option.some.inj eq
      subst c
      change relation ct ct = false at hmark
      rw [h] at onChallenge
      simp only [onChallenge, Bool.true_eq_false] at hmark
    simp only [replies, reduceCtorEq, ite_false, if_neg h']

private theorem challengeSalt_law (s : Salt) :
    win ((challengeCoins (M:=M) (Salt:=Salt)).map (fun z => decide (z.2.2 = s))) =
      (Fintype.card Salt : ℝ)⁻¹ := by
  unfold challengeCoins
  simp only [PMF.map_bind, PMF.map_comp, Function.comp_def]
  let out := (flat Salt).map (fun x => decide (x = s))
  change win (Frodo.Security.PKE.coin.bind fun _ => (flat M).bind fun _ => out) = _
  simp only [PMF.bind_const (flat M) out, PMF.bind_const Frodo.Security.PKE.coin out]
  unfold win out
  rw [PMF.map_apply, tsum_eq_single s]
  · simp [flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv]
  · intro x h
    simp [h]

private theorem salt_step (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (i : (ℕ ⊕ FOIdx) ⊕ Unit) (t : (AnoCCASpec PK C M Salt D R K SS).domain i) :
    win ((challengeCoins (M:=M) (Salt:=Salt)).map (fun z =>
      decapMark (fun a b : C × Salt => decide (a.2 = b.2)) (encapsulate P W z).1 i t)) ≤
      (anoWD i : ℝ) * (Fintype.card Salt : ℝ)⁻¹ := by
  cases i with
  | inl i =>
    change win (challengeCoins.map (fun _ : Coins M Salt => false)) ≤ 0 * _
    rw [show (fun _ : Coins M Salt => false) = Function.const _ false from rfl,
      PMF.map_const, win_false, zero_mul]
  | inr u =>
    cases u
    change win (challengeCoins.map (fun z : Coins M Salt => decide (z.2.2 = t.2.2))) ≤ 1 * _
    rw [challengeSalt_law, one_mul]

private theorem phase_salt_gap (P : ExplicitPKE PK SK C M R) (A : Adversary PK C M Salt D R K SS)
    (W : Setup PK SK C M Salt D R K SS) (q : ℕ)
    (budget : USimulation.Within anoWD (A.pre W.left.1 W.right.1) q) :
    |win (challengeCoins.bind (phaseAt P A W false)) - win (challengeCoins.bind (phaseAt P A W true))| ≤
      (q : ℝ) / Fintype.card Salt := by
  let marking := fun z : Coins M Salt => decapMark (PK:=PK) (M:=M) (D:=D) (R:=R) (K:=K) (SS:=SS)
    (fun a b : C × Salt => decide (a.2 = b.2)) (encapsulate P W z).1
  let h := fun z => hit (replies P W none) (marking z) (A.pre W.left.1 W.right.1)
  have avg : win (challengeCoins.bind h) ≤ (q : ℝ) / Fintype.card Salt := by
    rw [div_eq_mul_inv]
    exact average_hit_le (replies P W none) challengeCoins marking anoWD _ (by positivity)
      (salt_step P W) _ _ budget
  refine (win_diff_bind_le challengeCoins _ _).trans ?_
  refine le_trans ?_ avg
  rw [win_bind_real]
  exact Finset.sum_le_sum fun z _ => mul_le_mul_of_nonneg_left
    (phase_gap P A W z _ (decide_eq_true rfl)) ENNReal.toReal_nonneg

/-- For the real two-phase game, moving the prefix after encapsulation and
masking the challenge from that prefix costs at most one salt guess per
pre-challenge decapsulation. The same fixed ROM tables are used on both sides. -/
theorem win_gap (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) (q : ℕ)
    (budget : ∀ a b, USimulation.Within anoWD (A.pre a b) q) :
    |win (game P keygen A) - win (realAnoCCAGame P keygen (compile A))| ≤ (q : ℝ) / Fintype.card Salt := by
  rw [game_reorder, ← masked_eq]
  unfold withSetup
  apply bind_gap_const; intro l
  apply bind_gap_const; intro r
  apply bind_gap_const; intro s₀
  apply bind_gap_const; intro s₁
  apply bind_gap_const; intro tables
  exact phase_salt_gap P A ⟨l,r,s₀,s₁,tables⟩ q (budget l.1 r.1)

/-- Normalized anonymity advantage in the stronger, two-phase game. -/
theorem advantage_le (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) (q : ℕ)
    (budget : ∀ a b, USimulation.Within anoWD (A.pre a b) q) :
    2 * |win (game P keygen A) - 1/2| ≤
      2 * |win (realAnoCCAGame P keygen (compile A)) - 1/2| + 2 * (q : ℝ) / Fintype.card Salt := by
  have gap := win_gap P keygen A q budget
  have tri := abs_sub_le (win (game P keygen A)) (win (realAnoCCAGame P keygen (compile A))) (1/2 : ℝ)
  linarith [gap, tri, show 2 * (q : ℝ) / Fintype.card Salt = 2 * ((q : ℝ) / Fintype.card Salt) by ring]

private theorem bind_gap_plus {X : Type} [Fintype X] (d : PMF X) (f g e : X → PMF Bool)
    (δ : ℝ) (h : ∀ x, |win (f x) - win (g x)| ≤ win (e x) + δ) :
    |win (d.bind f) - win (d.bind g)| ≤ win (d.bind e) + δ := by
  refine (win_diff_bind_le d f g).trans ?_
  calc
    _ ≤ ∑ x, (d x).toReal * (win (e x) + δ) :=
      Finset.sum_le_sum fun x _ => mul_le_mul_of_nonneg_left (h x) ENNReal.toReal_nonneg
    _ = _ := by rw [win_bind_real, Finset.sum_congr rfl (fun _ _ => mul_add ..), Finset.sum_add_distrib,
      ← Finset.sum_mul, sum_pmf_toReal, one_mul]

private def recipient (W : Setup PK SK C M Salt D R K SS) (b : Bool) : PK × SK :=
  if b then W.right else W.left

private def wrong (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (z : Coins M Salt) : Bool :=
  decide (P.decrypt (recipient W z.1).2 (encapsulate P W z).1.1 ≠ z.2.1)

private def guessed (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (z : Coins M Salt) (_ c : C × Salt) : Bool :=
  decide (z.2.2 = c.2 ∧ z.2.1 = P.decrypt (recipient W z.1).2 c.1)

private theorem flat_test {X : Type} [Fintype X] [Nonempty X] [DecidableEq X] (x : X) :
    win ((flat X).map fun a => decide (a = x)) = (Fintype.card X : ℝ)⁻¹ := by
  unfold win
  rw [PMF.map_apply, tsum_eq_single x]
  · simp [flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv]
  · intro a h
    simp [h]

private theorem challengePair_law (m : Bool → M) (s : Salt) :
    win (challengeCoins.map (fun z : Coins M Salt => decide (z.2.2 = s ∧ z.2.1 = m z.1))) =
      (Fintype.card M : ℝ)⁻¹ * (Fintype.card Salt : ℝ)⁻¹ := by
  unfold challengeCoins
  simp only [PMF.map_bind, PMF.map_comp, Function.comp_def]
  have point (b : Bool) (a : M) :
      win ((flat Salt).map fun t => decide (t = s ∧ a = m b)) =
      if a = m b then (Fintype.card Salt : ℝ)⁻¹ else 0 := by
    by_cases eq : a = m b
    · simp only [eq, and_true, ite_true]
      exact flat_test s
    · simp only [eq, and_false, decide_false, ite_false]
      rw [show (fun _ : Salt => false) = Function.const _ false from rfl, PMF.map_const, win_false]
  have localLaw (b : Bool) :
      win ((flat M).bind fun a => (flat Salt).map fun t => decide (t = s ∧ a = m b)) =
        (Fintype.card M : ℝ)⁻¹ * (Fintype.card Salt : ℝ)⁻¹ := by
    rw [win_bind_real]
    simp only [point, mul_ite, mul_zero, Finset.sum_ite_eq', Finset.mem_univ, if_pos,
      flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast]
  rw [win_bind_real]
  simp only [localLaw]
  rw [← Finset.sum_mul, sum_pmf_toReal, one_mul]

private theorem guess_step (P : ExplicitPKE PK SK C M R) (W : Setup PK SK C M Salt D R K SS)
    (i : (ℕ ⊕ FOIdx) ⊕ Unit) (t : (AnoCCASpec PK C M Salt D R K SS).domain i) :
    win ((challengeCoins (M:=M) (Salt:=Salt)).map (fun z =>
      decapMark (guessed P W z) (encapsulate P W z).1 i t)) ≤
      (anoWD i : ℝ) * ((Fintype.card M : ℝ)⁻¹ * (Fintype.card Salt : ℝ)⁻¹) := by
  cases i with
  | inl i =>
    change win (challengeCoins.map (fun _ : Coins M Salt => false)) ≤ 0 * _
    rw [show (fun _ : Coins M Salt => false) = Function.const _ false from rfl,
      PMF.map_const, win_false, zero_mul]
  | inr u =>
    cases u
    change win (challengeCoins.map (fun z : Coins M Salt => decide (z.2.2 = t.2.2 ∧
      z.2.1 = P.decrypt (recipient W z.1).2 t.2.1))) ≤ 1 * _
    rw [one_mul]
    exact (challengePair_law (fun b => P.decrypt (recipient W b).2 t.2.1) t.2.2).le

private theorem phase_message_gap (P : ExplicitPKE PK SK C M R) (A : Adversary PK C M Salt D R K SS)
    (W : Setup PK SK C M Salt D R K SS) (q : ℕ)
    (budget : USimulation.Within anoWD (A.pre W.left.1 W.right.1) q) :
    |win (challengeCoins.bind (phaseAt P A W false)) - win (challengeCoins.bind (phaseAt P A W true))| ≤
      win (challengeCoins.map (wrong P W)) + (q : ℝ) / (Fintype.card M * Fintype.card Salt : ℝ) := by
  let marking := fun z : Coins M Salt => decapMark (PK:=PK) (M:=M) (D:=D) (R:=R) (K:=K) (SS:=SS)
    (guessed P W z) (encapsulate P W z).1
  let h := fun z => hit (replies P W none) (marking z) (A.pre W.left.1 W.right.1)
  have avg : win (challengeCoins.bind h) ≤ (q : ℝ) / (Fintype.card M * Fintype.card Salt : ℝ) := by
    rw [div_eq_mul_inv, mul_inv_rev, mul_comm ((Fintype.card Salt : ℝ)⁻¹)]
    exact average_hit_le (replies P W none) challengeCoins marking anoWD _ (by positivity)
      (guess_step P W) _ _ budget
  have point (z : Coins M Salt) :
      |win (phaseAt P A W false z) - win (phaseAt P A W true z)| ≤
        win (PMF.pure (wrong P W z)) + win (h z) := by
    by_cases fail : P.decrypt (recipient W z.1).2 (encapsulate P W z).1.1 ≠ z.2.1
    · have err : wrong P W z = true := decide_eq_true fail
      rw [err, win_true]
      have h0 := win_range (phaseAt P A W false z)
      have h1 := win_range (phaseAt P A W true z)
      exact (abs_le.mpr ⟨by linarith, by linarith⟩ :
        |win (phaseAt P A W false z) - win (phaseAt P A W true z)| ≤ 1).trans
          (le_add_of_nonneg_right (win_range (h z)).1)
    · have good : P.decrypt (recipient W z.1).2 (encapsulate P W z).1.1 = z.2.1 := not_not.mp fail
      have target : guessed P W z (encapsulate P W z).1 (encapsulate P W z).1 = true :=
        decide_eq_true ⟨rfl, good.symm⟩
      have err : wrong P W z = false := decide_eq_false_iff_not.mpr fail
      rw [err, win_false, zero_add]
      exact phase_gap P A W z _ target
  refine (win_diff_bind_le challengeCoins _ _).trans ?_
  refine le_trans ?_ (add_le_add (le_refl (win (challengeCoins.map (wrong P W)))) avg)
  rw [← PMF.bind_pure_comp, win_bind_real, win_bind_real, ← Finset.sum_add_distrib]
  exact Finset.sum_le_sum fun z _ => by
    rw [← mul_add]
    exact mul_le_mul_of_nonneg_left (point z) ENNReal.toReal_nonneg

open private flat_eval from SecurityProofs.Shared.SHAKEMatrix

private def baseWrong (P : ExplicitPKE PK SK C M R) (k : PK × SK) (m : M) (r : R) : Bool :=
  decide (P.decrypt k.2 (P.encrypt k.1 m r) ≠ m)

private theorem flat_fst {X Y : Type} [Fintype X] [Nonempty X] [Fintype Y] [Nonempty Y] :
    (flat (X × Y)).map Prod.fst = flat X := by
  change (PMF.uniformOfFintype (X × Y)).map Prod.fst = PMF.uniformOfFintype X
  rw [PMFLaws.uniform_product]
  unfold PMFLaws.independent
  rw [PMF.map_bind]
  have h (x : X) : ((flat Y).map (Prod.mk x)).map Prod.fst = PMF.pure x := by
    rw [PMF.map_comp]
    exact PMF.map_const _ _
  simp only [h, PMF.bind_pure]

private theorem wrong_fixed (P : ExplicitPKE PK SK C M R) (l r : PK × SK) (s₀ s₁ : K)
    (z : Coins M Salt) :
    ((tableCoins (PK:=PK) (C:=C) (M:=M) (Salt:=Salt) (D:=D) (R:=R) (K:=K) (SS:=SS)).map
      (fun tables => wrong P ⟨l,r,s₀,s₁,tables⟩ z)) =
      (flat R).map (baseWrong P (if z.1 then r else l) z.2.1) := by
  let k := if z.1 then r else l
  let m := z.2.1
  let s := z.2.2
  have ctpk : (if z.1 then r.1 else l.1) = k.1 := by
    dsimp [k]
    split <;> rfl
  have reduced (tables : Tables PK C M Salt D R K SS) :
      wrong P ⟨l,r,s₀,s₁,tables⟩ z = baseWrong P k m (tables.2.1 (tables.1 k.1,m,s)).1 := by
    unfold wrong recipient encapsulate baseWrong
    rw [ctpk]
  simp only [reduced, tableCoins, PMF.map_bind, PMF.map_comp, Function.comp_def]
  let target := (flat R).map (baseWrong P k m)
  have middle (g₁ : PK → D) :
      ((flat (D × M × Salt → R × K)).bind fun g₂ =>
        (flat (C × Salt × K → SS)).map fun _ => baseWrong P k m (g₂ (g₁ k.1,m,s)).1) = target := by
    have drop (g₂ : D × M × Salt → R × K) :
        ((flat (C × Salt × K → SS)).map fun _ => baseWrong P k m (g₂ (g₁ k.1,m,s)).1) =
          PMF.pure (baseWrong P k m (g₂ (g₁ k.1,m,s)).1) := PMF.map_const _ _
    simp only [drop]
    change (flat (D × M × Salt → R × K)).map
      (((baseWrong P k m) ∘ Prod.fst) ∘ fun g₂ => g₂ (g₁ k.1,m,s)) = target
    rw [← PMF.map_comp, flat_eval, ← PMF.map_comp, flat_fst]
  simp only [middle]
  exact PMF.bind_const _ _

/-- Average honest base-PKE decryption failure with fresh uniform message and
coins. This is bounded by the expected worst-message failure premise already
used by `saltedFO_ano_cca`. -/
def honestFailure (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK)) : ℝ :=
  win (keygen.bind fun k => (flat M).bind fun m => (flat R).map (baseWrong P k m))

private theorem wrong_world (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK)) :
    win (withSetup keygen fun W : Setup PK SK C M Salt D R K SS => challengeCoins.map (wrong P W)) =
      honestFailure P keygen := by
  let tableLaw := tableCoins (PK:=PK) (C:=C) (M:=M) (Salt:=Salt) (D:=D) (R:=R) (K:=K) (SS:=SS)
  let chLaw := challengeCoins (M:=M) (Salt:=Salt)
  let error := fun k : PK × SK => (flat M).bind fun m => (flat R).map (baseWrong P k m)
  have reorder (l r : PK × SK) (s₀ s₁ : K) :
      (tableLaw.bind fun tables => chLaw.map (wrong P ⟨l,r,s₀,s₁,tables⟩)) =
        chLaw.bind (fun z => (flat R).map (baseWrong P (if z.1 then r else l) z.2.1)) := by
    change (tableLaw.bind fun tables => (chLaw.bind fun z => PMF.pure (wrong P ⟨l,r,s₀,s₁,tables⟩ z))) = _
    rw [PMF.bind_comm]
    apply congrArg chLaw.bind
    funext z
    exact wrong_fixed P l r s₀ s₁ z
  have discard (l r : PK × SK) :
      (flat K).bind (fun s₀ => (flat K).bind (fun s₁ =>
        tableLaw.bind (fun tables => chLaw.map (wrong P ⟨l,r,s₀,s₁,tables⟩)))) =
        Frodo.Security.PKE.coin.bind (fun b => error (if b then r else l)) := by
    let test := Frodo.Security.PKE.coin.bind (fun b => error (if b then r else l))
    have salt (b : Bool) (m : M) :
        ((flat Salt).bind fun _ => (flat R).map (baseWrong P (if b then r else l) m)) =
          (flat R).map (baseWrong P (if b then r else l) m) := PMF.bind_const _ _
    have inner (s₀ s₁ : K) :
        (tableLaw.bind fun tables => chLaw.map (wrong P ⟨l,r,s₀,s₁,tables⟩)) = test := by
      rw [reorder]
      simp only [chLaw, challengeCoins, PMF.bind_bind, PMF.bind_map, Function.comp_def]
      change (Frodo.Security.PKE.coin.bind fun b => (flat M).bind fun m =>
        (flat Salt).bind fun _ => (flat R).map (baseWrong P (if b then r else l) m)) = test
      simp only [salt]
      rfl
    simp only [inner, PMF.bind_const (flat K) test]
    rfl
  have drawEq : (withSetup keygen fun W : Setup PK SK C M Salt D R K SS => chLaw.map (wrong P W)) =
      keygen.bind fun l => keygen.bind fun r =>
        Frodo.Security.PKE.coin.bind (fun b => error (if b then r else l)) := by
    unfold withSetup
    apply congrArg keygen.bind
    funext l
    apply congrArg keygen.bind
    funext r
    exact discard l r
  rw [drawEq]
  have swap :
      (keygen.bind fun l => keygen.bind fun r => Frodo.Security.PKE.coin.bind (fun b => error (if b then r else l))) =
      Frodo.Security.PKE.coin.bind fun b => keygen.bind fun l => keygen.bind fun r => error (if b then r else l) := by
    conv_lhs => arg 2; ext l; rw [PMF.bind_comm]
    rw [PMF.bind_comm]
  rw [swap]
  have branch (b : Bool) : (keygen.bind fun l => keygen.bind fun r => error (if b then r else l)) = keygen.bind error := by
    cases b
    · simp only [Bool.false_eq_true, ite_false]
      exact congrArg keygen.bind (funext fun l => PMF.bind_const _ _)
    · simp only [ite_true]
      exact PMF.bind_const _ _
  rw [show (fun b => keygen.bind fun l => keygen.bind fun r => error (if b then r else l)) =
    (fun _ : Bool => keygen.bind error) from funext branch, PMF.bind_const]
  rfl

/-- The standard expected worst-message error dominates the independent
honest-message error. No condition on the random-oracle tables is imposed. -/
theorem honestFailure_le (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK)) (δ : ℝ)
    (hDelta : (∑ k : PK × SK, (keygen k).toReal *
      (Finset.univ.sup' Finset.univ_nonempty fun m : M =>
        ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0)) ≤ δ) :
    honestFailure P keygen ≤ δ := by
  unfold honestFailure
  rw [win_bind_real]
  refine (Finset.sum_le_sum fun k _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans hDelta
  rw [win_bind_real]
  have exactMass (m : M) : win ((flat R).map (baseWrong P k m)) =
      ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0 := by
    rw [← PMF.bind_pure_comp, win_bind_real]
    apply Finset.sum_congr rfl
    intro r _
    by_cases h : P.decrypt k.2 (P.encrypt k.1 m r) ≠ m <;>
      simp [baseWrong, h, win_true, win_false]
  let worst := Finset.univ.sup' Finset.univ_nonempty fun m : M =>
    ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0
  calc
    _ ≤ ∑ m : M, ((flat M) m).toReal * worst := by
      apply Finset.sum_le_sum
      intro m _
      apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
      rw [exactMass]
      exact Finset.le_sup' (f := fun m : M =>
        ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0) (Finset.mem_univ m)
    _ = _ := by rw [← Finset.sum_mul, sum_pmf_toReal, one_mul]

/-- The stronger game can also be reduced without relying on a long salt.
If the challenge decrypts correctly, guessing its ciphertext requires a
correct guess of its message and its salt. The exceptional correctness
probability is charged once, not once per query. -/
theorem win_gap_message (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) (q : ℕ)
    (budget : ∀ a b, USimulation.Within anoWD (A.pre a b) q) :
    |win (game P keygen A) - win (realAnoCCAGame P keygen (compile A))| ≤
      honestFailure P keygen + (q : ℝ) / (Fintype.card M * Fintype.card Salt : ℝ) := by
  rw [game_reorder, ← masked_eq, ← wrong_world (D:=D) (C:=C) (Salt:=Salt) (K:=K) (SS:=SS) P keygen]
  unfold withSetup
  apply bind_gap_plus; intro l
  apply bind_gap_plus; intro r
  apply bind_gap_plus; intro s₀
  apply bind_gap_plus; intro s₁
  apply bind_gap_plus; intro tables
  exact phase_message_gap P A ⟨l,r,s₀,s₁,tables⟩ q (budget l.1 r.1)

/-- Budgets count each phase separately. The compiled adversary receives only
    their sum; it does not get an extra oracle or free queries. -/
structure Caps where
  g2 : ℕ
  f : ℕ
  decap : ℕ

structure Fits (A : Adversary PK C M Salt D R K SS) (pre post : Caps) : Prop where
  preG2 : ∀ a b, USimulation.Within anoWG2 (A.pre a b) pre.g2
  preF : ∀ a b, USimulation.Within anoWF (A.pre a b) pre.f
  preD : ∀ a b, USimulation.Within anoWD (A.pre a b) pre.decap
  postG2 : ∀ st ct ss, USimulation.Within anoWG2 (A.post st ct ss) post.g2
  postF : ∀ st ct ss, USimulation.Within anoWF (A.post st ct ss) post.f
  postD : ∀ st ct ss, USimulation.Within anoWD (A.post st ct ss) post.decap

/-- Explicit two-phase CCA anonymity reduction under the original Section 7.3
    premises. Pick the sharper of the salt-only and message-plus-salt bounds.
    This is a separate strengthened result, not a replacement paper claim. -/
theorem saltedFO_ano_cca_two_phase (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : Adversary PK C M Salt D R K SS) (m₀ : M) (pre post : Caps) (fits : Fits A pre post)
    {pkColl epsSpread delta1 : ℝ}
    (pk0 : 0 ≤ pkColl) (spread0 : 0 ≤ epsSpread) (delta0 : 0 ≤ delta1)
    (hpkColl : (∑ k₀ : PK × SK, (keygen k₀).toReal *
      ∑ k₁ : PK × SK, if k₀.1 = k₁.1 then (keygen k₁).toReal else 0) ≤ pkColl)
    (hSpread : ∀ pk m c, (∑ r : R, if P.encrypt pk m r = c then (flat R r).toReal else 0) ≤ epsSpread)
    (hDelta : (∑ k : PK × SK, (keygen k).toReal *
      (Finset.univ.sup' Finset.univ_nonempty fun m : M =>
        ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0)) ≤ delta1) :
    let q₂ := pre.g2 + post.g2
    let qF := pre.f + post.f
    let qD := pre.decap + post.decap
    2 * |win (game P keygen A) - 1 / 2| ≤
      simAnoBaseAdv P keygen (compile A) + 2 * indChalAdv P keygen (compile A) m₀ +
      2 * (pkColl + 1 / Fintype.card D +
        (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
        (q₂ : ℝ) / Fintype.card M + 2 * (q₂ : ℝ) * delta1 + (qD : ℝ) * epsSpread) +
      2 * min ((pre.decap : ℝ) / Fintype.card Salt)
        (delta1 + (pre.decap : ℝ) / (Fintype.card M * Fintype.card Salt : ℝ)) := by
  let B := compile A
  have old := saltedFO_ano_cca P keygen B m₀ (pre.g2+post.g2) (pre.f+post.f) (pre.decap+post.decap)
    (compile_within A anoWG2 _ _ fits.preG2 fits.postG2)
    (compile_within A anoWF _ _ fits.preF fits.postF)
    (compile_within A anoWD _ _ fits.preD fits.postD)
    pk0 spread0 delta0 hpkColl hSpread hDelta
  have bump := le_min (win_gap P keygen A pre.decap fits.preD)
    ((win_gap_message P keygen A pre.decap fits.preD).trans
      (add_le_add (honestFailure_le P keygen delta1 hDelta) le_rfl))
  have tri := abs_sub_le (win (game P keygen A)) (win (realAnoCCAGame P keygen B)) (1/2 : ℝ)
  dsimp only
  linarith [old, bump, tri]

end Game

end
end Frodo.Security.Section73.Anonymity.TwoPhase
