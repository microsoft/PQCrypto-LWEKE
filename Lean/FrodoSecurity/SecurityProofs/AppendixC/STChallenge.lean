import SecurityProofs.Shared.Games
import SecurityProofs.AppendixC.STChance

/-! Random-plaintext one-wayness from multi-user, multi-challenge IND-CPA.
The public-key attacker adaptively requests encryption for chosen users. It
sees ciphertexts, while the reduction privately stores the challenge tape.
This is the challenge-only layer of the salted transform argument. -/
namespace Frodo.Security.STChallenge
open Games OracleSpec OracleComp SimOracle
noncomputable section

variable {ι τ : Type} {H : OracleSpec ι} {E : OracleSpec τ} {PK SK M C : Type}
variable {users cap : Nat}

abbrev Tape (users cap : Nat) (M : Type) := Fin users → Fin cap → M
abbrev Counter (users cap : Nat) := Hist users cap Unit
abbrev OWSpec (users : Nat) (C : Type) : OracleSpec Unit := Fin users →ₒ C
abbrev OWBody (H : OracleSpec ι) (users : Nat) (C M : Type) :=
  OracleComp (PublicOracles H ++ₒ OWSpec users C) (Fin users × M)
abbrev INDComp (H : OracleSpec ι) (users : Nat) (M C : Type) :=
  OracleComp (PublicOracles H ++ₒ cpaSpec users M C)

/-- Run an actual adaptive oracle program. A failed or over-budget call aborts
before issuing any encryption. The slot index is local to the chosen user. -/
def visit {α β : Type} (pub : QueryImpl (PublicOracles H) (OracleComp E))
    (ask : Fin users → Fin cap → OracleComp E C)
    (done : α → Counter users cap → OracleComp E β)
    (p : OracleComp (PublicOracles H ++ₒ OWSpec users C) α) :
    Counter users cap → OracleComp E β :=
  p.construct' (fun z st => done z st)
    (fun i input _ next st => match i, input, next with
      | .inl i, x, next => pub.impl (query i x) >>= fun y => next y st
      | .inr (), j, next => if room : (st.entries j).length < cap then
          ask j ⟨_,room⟩ >>= fun y => next y (st.record j () room)
        else failure)
    (fun _ => failure)

def hit (t : Tape users cap M) (j : Fin users) (m : M) (counts : Fin users → ℕ) : Bool := by
  classical
  exact STChance.hit t j m counts

def found (t : Tape users cap M) (ans : Fin users × M) (st : Counter users cap) :=
  hit t ans.1 ans.2 (fun j => (st.entries j).length)

def transcript (P : Games.PKE H PK SK C M) (pub : Fin users → PK) (msgs : Tape users cap M)
    (atk : OWBody H users C M) (st : Counter users cap) : PublicComp H ((Fin users × M) × Counter users cap) :=
  visit idOracle (fun j q => P.enc (pub j) (msgs j q)) (fun z s => pure (z,s)) atk st

private def forward : QueryImpl (PublicOracles H) (INDComp H users M C) where
  impl | query i x => OracleComp.lift (query (spec := PublicOracles H ++ₒ cpaSpec users M C) (.inl i) x)

/-- Wrap the search attacker in an actual chosen-plaintext adversary. The
unselected message is the fixed dummy, which may be any member of M. -/
def compileAt (t : Tape users cap M) (dummy : M) (atk : OWBody H users C M) (st : Counter users cap) :
    INDComp H users M C Bool :=
  visit forward (fun j q => OracleComp.lift (query (spec := PublicOracles H ++ₒ cpaSpec users M C) (.inr ()) (j, dummy, t j q)))
    (fun z s => pure (found t z s)) atk st

private theorem lift_eq_coe {α : Type} (q : OracleQuery E α) : OracleComp.lift q = (liftM q : OracleComp E α) := rfl

theorem play_public (P : Games.PKE H PK SK C M) (pub : Fin users → PK) (b : Bool)
    (st : Counter users cap) (i) (x : (PublicOracles H).domain i)
    (k : (PublicOracles H).range i → INDComp H users M C α) :
    play (cpaHandler P pub b) (OracleComp.lift (query (spec := PublicOracles H ++ₒ cpaSpec users M C) (.inl i) x) >>= k) st =
      (OracleComp.lift (query i x) >>= fun y => play (cpaHandler P pub b) (k y) st) := by
  simp only [play, lift_eq_coe, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
  change ((StateT.lift (OracleComp.lift (query i x))).run st >>= _) = _
  simp only [StateT.run_lift, bind_assoc, pure_bind]
  rfl

theorem play_challenge (P : Games.PKE H PK SK C M) (pub : Fin users → PK) (b : Bool)
    (st : Counter users cap) (j : Fin users) (m₀ m₁ : M) (room : (st.entries j).length < cap)
    (k : C → INDComp H users M C α) :
    play (cpaHandler P pub b) (OracleComp.lift (query (spec := PublicOracles H ++ₒ cpaSpec users M C) (.inr ()) (j,m₀,m₁)) >>= k) st =
      (P.enc (pub j) (if b then m₁ else m₀) >>= fun y => play (cpaHandler P pub b) (k y) (st.record j () room)) := by
  simp only [play, lift_eq_coe, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
  change ((challenge j (do return (← P.enc (pub j) (if b then m₁ else m₀), ()))) st >>= _) = _
  simp only [challenge, dif_pos room, bind_assoc, pure_bind]

/-- Both honest and dummy branches of Figure 3 preserve the whole history.
When b=false, the entire adaptive transcript is independent of the tape. -/
theorem compile_correct (P : Games.PKE H PK SK C M) (pub : Fin users → PK) (b : Bool)
    (t : Tape users cap M) (dummy : M) (atk : OWBody H users C M) (st : Counter users cap) :
    play (cpaHandler P pub b) (compileAt t dummy atk st) st =
      (do let (ans, used) ← transcript P pub (if b then t else fun _ _ => dummy) atk st
          return (found t ans used, used)) := by
  induction atk using OracleComp.inductionOn generalizing st with
  | pure x =>
    change play _ (pure _) st = (pure (x,st) >>= _)
    simp [play]
  | failure =>
    change play _ failure st = (failure >>= _)
    simp [play]
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      change play _ (OracleComp.lift (query (spec := PublicOracles H ++ₒ cpaSpec users M C) (.inl i) x) >>= fun y => compileAt t dummy (k y) st) st =
        ((OracleComp.lift (query i x) >>= fun y => transcript P pub _ (k y) st) >>= _)
      rw [play_public, bind_assoc]
      congr 1
      funext y
      exact ih y st
    | inr i =>
      cases i
      by_cases room : (st.entries x).length < cap
      · change play _ (if room : _ then _ else _) st = ((if room : _ then _ else _) >>= _)
        rw [dif_pos room, dif_pos room, play_challenge _ _ _ _ _ _ _ room, bind_assoc]
        cases b <;> simp only [Bool.false_eq_true, if_false, if_true, Bool.true_eq]
        all_goals congr 1; funext y; exact ih y _
      · change play _ (if room : _ then _ else _) st = ((if room : _ then _ else _) >>= _)
        rw [dif_neg room, dif_neg room]
        simp [play]

variable [Fintype M] [Nonempty M]

/-- The private table is sampled inside the IND adversary, after public-key
generation. Each slot in every user's row has an independent uniform value. -/
def reduction (dummy : M) (A : (Fin users → PK) → OWBody H users C M) (pub : Fin users → PK) :
    INDComp H users M C Bool := by
  classical
  exact do
    let t ← (liftM (Games.uniform (Tape users cap M)) : PublicComp H _).liftComp (PublicOracles H ++ₒ cpaSpec users M C)
    compileAt t dummy (A pub) Hist.empty

private theorem left_run {I J : Type} {G : OracleSpec I} {F : OracleSpec J} {S : Type}
    (q : QueryImpl F (StateT S (OracleComp G))) (p : OracleComp G α) (s : S) :
    (simulateQ (idOracle ++ₛₒ q : QueryImpl (G ++ₒ F) (StateT S (OracleComp G)))
      (p.liftComp (G ++ₒ F))).run s = (p >>= fun a => pure (a,s)) := by
  induction p using OracleComp.inductionOn generalizing s with
  | pure a => simp
  | failure => simp
  | query_bind i t k ih =>
    simp only [liftComp_bind, liftComp_query]
    change (simulateQ (idOracle ++ₛₒ q : QueryImpl (G ++ₒ F) (StateT S (OracleComp G)))
      (liftM (query (spec := G ++ₒ F) (Sum.inl i) t) >>= _)).run s = _
    rw [simulateQ_query_bind, StateT.run_bind]
    change ((StateT.lift (OracleComp.lift (query (spec := G) i t))).run s >>= _) = _
    simp only [StateT.run_lift, bind_assoc, pure_bind, Function.comp_apply]
    congr 1
    funext y
    exact ih y s

omit [Fintype M] [Nonempty M] in
theorem play_sample (P : Games.PKE H PK SK C M) (pub : Fin users → PK) (b : Bool)
    (st : Counter users cap) (z : PublicComp H α) (k : α → INDComp H users M C β) :
    play (cpaHandler P pub b) (z.liftComp (PublicOracles H ++ₒ cpaSpec users M C) >>= k) st =
      (z >>= fun t => play (cpaHandler P pub b) (k t) st) := by
  unfold play
  rw [simulateQ_bind, StateT.run_bind]
  change ((simulateQ (idOracle ++ₛₒ cpaHandler P pub b (limit := cap) :
      QueryImpl (PublicOracles H ++ₒ cpaSpec users M C) (Handler H (Counter users cap))) (z.liftComp (PublicOracles H ++ₒ cpaSpec users M C))).run st >>= _) = _
  rw [left_run, bind_assoc]
  rfl

def branch (P : Games.PKE H PK SK C M) (A : (Fin users → PK) → OWBody H users C M)
    (dummy : M) (b : Bool) : PublicComp H Bool := by
  classical
  exact do
    let keys ← drawKeys P.keygen users
    let pub := fun j => (keys j).1
    let t ← liftM (Games.uniform (Tape users cap M))
    let (ans, used) ← transcript P pub (if b then t else fun _ _ => dummy) (A pub) Hist.empty
    return found t ans used

/-- Exact identity at the existing Definition 9 game, before any public
random oracle is closed. Failure and all over-budget calls are preserved. -/
theorem indCPA_reduction (P : Games.PKE H PK SK C M) (A : (Fin users → PK) → OWBody H users C M)
    (dummy : M) :
    Games.indCPA P users cap (reduction (cap := cap) dummy A) =
    (do let b ← liftM (Games.uniform Bool)
        let guess ← branch (cap := cap) P A dummy b
        return guess == b) := by
  classical
  simp only [Games.indCPA, reduction, branch, play_sample, compile_correct, bind_assoc, pure_bind]

section close
variable [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]

def closeAt (p : PublicComp H α) (cache : H.QueryCache) : ProbComp (α × H.QueryCache) :=
  (simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl (PublicOracles H) (StateT H.QueryCache ProbComp)) p).run cache

theorem close_bind (p : PublicComp H α) (k : α → PublicComp H β) (cache : H.QueryCache) :
    closeAt (p >>= k) cache = (closeAt p cache >>= fun z => closeAt (k z.1) z.2) := by
  simp [closeAt, Function.comp_def]

theorem close_pure (z : α) (cache : H.QueryCache) : closeAt (pure z) cache = pure (z,cache) := by
  simp [closeAt]

theorem close_coin (p : ProbComp α) (cache : H.QueryCache) :
    closeAt (liftM p : PublicComp H α) cache = (p >>= fun z => pure (z,cache)) := by
  exact left_run (randomOracle : QueryImpl H (StateT H.QueryCache ProbComp)) p cache

theorem rom_eq (p : PublicComp H α) : runROM p =
    (closeAt p ∅ >>= fun z => pure z.1) := by
  simp only [runROM, closeAt, StateT.run'_eq, map_eq_bind_pure_comp, Function.comp_def]

/-- A private coin drawn before a public computation is independent of the
random-oracle cache. This gives genuine VCVio probabilities for both branches. -/
theorem closed_indCPA (P : Games.PKE H PK SK C M) (A : (Fin users → PK) → OWBody H users C M)
    (dummy : M) :
    runROM (Games.indCPA P users cap (reduction (cap := cap) dummy A)) =
      (do let b ← Games.uniform Bool
          let guess ← runROM (branch (cap := cap) P A dummy b)
          return guess == b) := by
  rw [indCPA_reduction]
  simp only [rom_eq, close_bind, close_pure, close_coin, bind_assoc, pure_bind]

def finiteSampler (T : Type) [Fintype T] [Nonempty T] : SelectableType T where
  selectElem := Games.uniform T
  mem_support_selectElem := by classical simp [Games.uniform]
  probOutput_selectElem_eq := by classical simp [Games.uniform]
  probFailure_selectElem := by classical simp [Games.uniform]

theorem dummy_bound (P : Games.PKE H PK SK C M) (A : (Fin users → PK) → OWBody H users C M)
    (dummy : M) : (probOutput (runROM (branch (cap := cap) P A dummy false)) true).toReal ≤
      (cap:ℝ) / Fintype.card M := by
  classical
  simp only [branch, rom_eq, close_bind, close_coin, close_pure, bind_assoc, pure_bind, Bool.false_eq_true, if_false]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro z
  letI := finiteSampler (Tape users cap M)
  let tr := closeAt (transcript P (fun j => (z.1 j).1) (fun _ _ => dummy) (A (fun j => (z.1 j).1))
    (Hist.empty : Counter users cap)) z.2
  exact STChance.independent_transcript (c := cap) tr (fun p => p.1.1.1) (fun p => p.1.1.2)
    (fun p j => (p.1.2.entries j).length)

def bitGame (G : Bool → ProbComp Bool) : ProbComp Bool := do
  let b ← Games.uniform Bool
  let y ← G b
  return y == b

theorem bit_game_bound (G : Bool → ProbComp Bool) (complete : probFailure (bitGame G) = 0) :
    Games.searchAdvantage (G true) ≤ Games.indAdvantage (bitGame G) complete + Games.searchAdvantage (G false) := by
  classical
  have both := complete
  simp [bitGame, bind_pure_comp, Function.comp_def, Games.uniform, probFailure_bind_eq_sum_fintype,
    Fintype.sum_bool, probOutput_uniformSelectFinset, probFailure_map] at both
  have leftOK : probFailure (G false) = 0 := both.2
  have left := sum_probOutput_eq_one (G false) leftOK
  simp only [Fintype.sum_bool] at left
  have tot := congrArg ENNReal.toReal left
  rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top, ENNReal.toReal_one] at tot
  have win : (probOutput (bitGame G) true).toReal =
      ((probOutput (G true) true).toReal + (probOutput (G false) false).toReal) / 2 := by
    simp [bitGame, Games.uniform, probOutput_bind_eq_sum_fintype, Fintype.sum_bool,
      probOutput_uniformSelectFinset, probOutput_pure, probOutput_map_eq_sum_fintype_ite]
    rw [ENNReal.toReal_add (ENNReal.mul_ne_top (by norm_num) probOutput_ne_top)
      (ENNReal.mul_ne_top (by norm_num) probOutput_ne_top)]
    simp only [ENNReal.toReal_mul, ENNReal.toReal_inv, ENNReal.toReal_ofNat]
    ring
  unfold Games.searchAdvantage
  simp only [Games.indAdvantage_eq]
  rw [win]
  linarith [le_abs_self (((probOutput (G true) true).toReal + (probOutput (G false) false).toReal)/2 - 1/2)]

/-- The challenge-only OW game reduces tightly to the paper's normalized
multi-target IND-CPA advantage, with an additive random-guess baseline. The
completeness hypothesis is the one used by Games.indAdvantage for legal IND
adversaries, including their per-user challenge budgets. -/
theorem ow_to_indCPA (P : Games.PKE H PK SK C M) (A : (Fin users → PK) → OWBody H users C M)
    (dummy : M) (complete : probFailure (runROM (Games.indCPA P users cap (reduction (cap := cap) dummy A))) = 0) :
    Games.searchAdvantage (runROM (branch (cap := cap) P A dummy true)) ≤
      Games.indAdvantage (runROM (Games.indCPA P users cap (reduction (cap := cap) dummy A))) complete +
        (cap:ℝ) / Fintype.card M := by
  have eqGame := closed_indCPA (cap := cap) P A dummy
  let G := fun b => runROM (branch (cap := cap) P A dummy b)
  change _ = bitGame G at eqGame
  have ok : probFailure (bitGame G) = 0 := eqGame ▸ complete
  have h := bit_game_bound G ok
  have hin := dummy_bound (cap := cap) P A dummy
  simp only [Games.indAdvantage_eq] at h ⊢
  rw [eqGame]
  exact h.trans (add_le_add le_rfl hin)

end close
end
end Frodo.Security.STChallenge
