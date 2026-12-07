import SecurityProofs.AppendixC.STU
import SecurityProofs.AppendixC.UChallenge
import VCVio.OracleComp.SimSemantics.Constructions

/-! Figure 4 for the Figure 7–8 ST/U composition. The adversary has its ordinary
public G/F interfaces and private coins, plus the per-user challenge and decapsulation
interfaces. A label on the challenger's final-hash call is invisible to the adversary. -/
namespace Frodo.Security.UChallengeGame
open Games OracleSpec OracleComp SimOracle
set_option linter.unusedSectionVars false
noncomputable section

abbrev CT (C Salt : Type) := C × Salt
abbrev Address (M C Salt : Type) := M × CT C Salt
abbrev Source (u : Nat) (M Salt C R K : Type) :=
  PublicOracles (STU.Oracles M Salt C R K) ++ₒ ccaSpec u (CT C Salt) K
abbrev Lab (M C Salt K : Type) := PublicOracles ((Address M C Salt ⊕ Address M C Salt) →ₒ K)

def label (a : D ⊕ D) : UChallenge.Prog D K K :=
  liftM (query (spec := PublicOracles ((D ⊕ D) →ₒ K)) (Sum.inr ()) a)

def forward (G : M → Salt → R) :
    QueryImpl (PublicOracles (STU.Oracles M Salt C R K)) (OracleComp (Lab M C Salt K)) where
  impl | query i x => match i,x with
    | .inl j,t => OracleComp.lift (query (Sum.inl j) t)
    | .inr (.inl ()),(m,s) => pure (G m s)
    | .inr (.inr ()),a => label (.inl a)

variable {PK SK C M Salt R K : Type} [DecidableEq C] [DecidableEq Salt]
  [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [Fintype K] [Nonempty K]

def keygen (P : STU.Base PK SK C M R) : OracleComp (Lab M C Salt K) (PK × (SK × PK) × M) := do
  let (pk,sk) ← liftM P.keygen
  let s ← liftM (STU.draw M)
  return (pk,(sk,pk),s)

def service (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin users → PK × (SK × PK) × M) :
    QueryImpl (ccaSpec users (CT C Salt) K) (StateT (Hist users cap (CT C Salt))
      (OracleComp (Lab M C Salt K))) where
  impl | query j t => match j,t with
    | .inl (), i => challenge i (do
        let m ← liftM (STU.draw M)
        let salt ← liftM (STU.draw Salt)
        let ct := (P.enc (keys i).1 m (G m salt),salt)
        let k ← label (.inr (m,ct))
        return ((ct,k),ct))
    | .inr (), (i,ct) => fun hist =>
        if ct ∈ hist.entries i then pure (none,hist) else do
          let ((sk,pk),s) := (keys i).2
          let m := (STU.checked P G pk sk ct).getD s
          return (some (← label (.inl (m,ct))), hist)

def labelledPlay (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin users → PK × (SK × PK) × M)
    (A : OracleComp (Source users M Salt C R K) α) (hist : Hist users cap (CT C Salt)) :
    OracleComp (Lab M C Salt K) (α × Hist users cap (CT C Salt)) :=
  (simulateQ (forward G ++ₛₒ service (cap:=cap) P G keys : QueryImpl _
    (StateT (Hist users cap (CT C Salt)) (OracleComp (Lab M C Salt K)))) A).run hist

/-- Return the attacker's *guess*, before scoring it against a fixed challenge bit. -/
def labelled (P : STU.Base PK SK C M R) (G : M → Salt → R) (users cap : Nat)
    (A : (Fin users → PK) → OracleComp (Source users M Salt C R K) Bool) :
    UChallenge.Prog (Address M C Salt) K Bool := do
  let keys ← drawKeys (keygen P) users
  let (guess,_) ← labelledPlay P G keys (A fun i => (keys i).1) (Hist.empty : Hist users cap (CT C Salt))
  return guess

variable [SelectableType K]

private def observe (b : Bool) (F : D → K) : QueryImpl (PublicOracles ((D ⊕ D) →ₒ K)) ProbComp :=
  (idOracle ++ₛₒ UChallenge.fixedHandler F) ∘ₛ UChallenge.eraseHandler b

private theorem observe_eq (b : Bool) (F : D → K) (p : UChallenge.Prog D K α) :
    UChallenge.fixed F (UChallenge.erase b p) = simulateQ (observe b F) p :=
  (QueryImpl.simulateQ_compose _ _ p).symm

@[simp] private theorem observe_draw (b : Bool) (F : D → K) (p : ProbComp α) :
    simulateQ (observe b F) (liftM p : UChallenge.Prog D K α) = p := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp
  | query_bind j t k ih =>
    change simulateQ _ (liftM (query (spec := PublicOracles ((D ⊕ D) →ₒ K)) (.inl j) t) >>=
      fun x => (liftM (k x) : UChallenge.Prog D K α)) = _
    rw [simulateQ_query_bind]
    change (simulateQ _ (UChallenge.coin j t) >>= fun x => simulateQ (observe b F)
      (liftM (k x) : UChallenge.Prog D K α)) = _
    rw [UChallenge.coin,simulateQ_query]
    simp only [ih]
    rfl

@[simp] private theorem observe_ordinary (b : Bool) (F : D → K) (a : D) :
    simulateQ (observe b F) (label (.inl a)) = pure (F a) := by
  rw [label,simulateQ_query]
  change simulateQ _ (UChallenge.read a) = _
  rw [UChallenge.read,simulateQ_query]; rfl

theorem unif_forward {J : Type} {H : OracleSpec J} (o : QueryImpl H ProbComp) (p : ProbComp α) :
    simulateQ (idOracle ++ₛₒ o : QueryImpl _ ProbComp) (liftM p : PublicComp H α) = p := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp
  | query_bind j t k ih =>
    change simulateQ _ (liftM (query (spec := PublicOracles H) (.inl j) t) >>=
      fun x => (liftM (k x) : PublicComp H α)) = _
    rw [simulateQ_query_bind]
    change (liftM (query (spec := unifSpec) j t) >>= fun x =>
      simulateQ (idOracle ++ₛₒ o : QueryImpl _ ProbComp) (liftM (k x) : PublicComp H α)) = _
    simp only [ih]

@[simp] private theorem observe_hidden (b : Bool) (F : D → K) (a : D) :
    simulateQ (observe b F) (label (.inr a)) = if b then ($ᵗ K) else pure (F a) := by
  cases b
  · rw [label,simulateQ_query]
    change simulateQ _ (UChallenge.read a) = _
    rw [UChallenge.read,simulateQ_query]; rfl
  · rw [label,simulateQ_query]
    change simulateQ (idOracle ++ₛₒ UChallenge.fixedHandler F : QueryImpl _ ProbComp)
      (liftM ($ᵗ K) : PublicComp (D →ₒ K) K) = _
    exact unif_forward _ _

private theorem uniform_eq : evalDist ($ᵗ K) = evalDist (Games.uniform K) := by
  classical
  apply PMF.ext
  intro x
  cases x with
  | none => change probFailure _ = probFailure _; simp [Games.uniform,SelectableType.probFailure_selectElem,uniformOfFintype]
  | some x => change probOutput _ x = probOutput _ x; simp [Games.uniform]

private theorem discard_uniform (v : α) :
    evalDist (Games.uniform K >>= fun _ => pure v) = evalDist (pure v : ProbComp α) := by
  classical
  rw [evalDist_bind,Games.uniform,evalDist_uniformSelectFinset,dif_pos Finset.univ_nonempty,evalDist_pure]
  simp only [Function.comp_def,evalDist_pure]
  apply OptionT.ext
  rw [OptionT.run_bind]
  simp only [OptionT.run_lift,OptionT.run_pure]
  simp [Option.elimM,bind_assoc,PMF.monad_bind_eq_bind,PMF.bind_const,Function.comp_def]

theorem key_answer (b : Bool) (k : K) (f : K → α) :
    evalDist ((if b then ($ᵗ K) else pure k) >>= fun z => pure (f z)) =
    evalDist (Games.uniform K >>= fun z => pure (f (if b then z else k))) := by
  cases b
  · simp only [Bool.false_eq_true,if_false,pure_bind]
    exact (discard_uniform (K := K) _).symm
  · simp only [if_true,evalDist_bind,uniform_eq]

private def implF (G : M → Salt → R) (F : Address M C Salt → K) :
    QueryImpl (PublicOracles (STU.Oracles M Salt C R K)) ProbComp :=
  idOracle ++ₛₒ STU.handler G (fun m ct => F (m,ct))

theorem enc_eval (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (pk : PK) :
    STU.evaluate G (fun m ct => F (m,ct)) ((STU.u (STU.st P)).encaps pk) =
      (do let m ← STU.draw M
          let salt ← STU.draw Salt
          let ct := (P.enc pk m (G m salt),salt)
          return (ct,F (m,ct))) := by
  simp only [STU.u,STU.st,PKE.enc,STU.eval_bind,STU.eval_pure,STU.eval_coin,STU.eval_f,
    STU.st_enc_evaluates,pure_bind,bind_assoc]

theorem challenge_congr {J₁ J₂ : Type} {H₁ : OracleSpec J₁} {H₂ : OracleSpec J₂}
    (l : QueryImpl (PublicOracles H₁) ProbComp) (r : QueryImpl (PublicOracles H₂) ProbComp)
    (sl : PublicComp H₁ (A × B)) (sr : PublicComp H₂ (A × B)) (i : Fin u) (h : Hist u cap B)
    (eqn : evalDist (simulateQ l sl) = evalDist (simulateQ r sr)) :
    evalDist (simulateQ l (challenge i sl h)) = evalDist (simulateQ r (challenge i sr h)) := by
  by_cases room : (h.entries i).length < cap
  · simp only [challenge,dif_pos room,simulateQ_bind,simulateQ_pure,evalDist_bind,eqn,Function.comp_def]
  · simp [challenge,room]

private def gc {J : Type} {H : OracleSpec J} (p : ProbComp α) : PublicComp H α := liftM p

private theorem challenge_sample (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (b : Bool) (pk : PK) :
    evalDist (simulateQ (observe b F) (do
      let m ← (liftM (STU.draw M) : OracleComp (Lab M C Salt K) M)
      let salt ← (liftM (STU.draw Salt) : OracleComp (Lab M C Salt K) Salt)
      let ct := (P.enc pk m (G m salt),salt)
      let k ← label (.inr (m,ct))
      return ((ct,k),ct))) =
    evalDist (STU.evaluate G (fun m ct => F (m,ct)) (do
      let (ct,k) ← (STU.u (STU.st P)).encaps pk
      let fresh ← gc (Games.uniform K)
      return ((ct,if b then fresh else k),ct))) := by
  simp only [simulateQ_bind,simulateQ_pure,observe_draw,observe_hidden,
    STU.eval_bind,STU.eval_pure,enc_eval,bind_assoc,pure_bind,Function.comp_def]
  have fresh : STU.evaluate G (fun m ct => F (m,ct))
      (gc (Games.uniform K)) = Games.uniform K := unif_forward (STU.handler G (fun m ct => F (m,ct))) _
  simp only [fresh]
  rw [evalDist_bind, evalDist_bind]
  congr 1; funext m
  dsimp only [Function.comp_apply]
  rw [evalDist_bind, evalDist_bind]
  congr 1; funext salt
  dsimp only [Function.comp_apply]
  let ct := (P.enc pk m (G m salt),salt)
  exact key_answer b (F (m,ct)) (fun k => ((ct,k),ct))

private theorem impl_service (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (b : Bool) (keys : Fin users → PK × (SK × PK) × M)
    (j : Unit ⊕ Unit) (t : (ccaSpec users (CT C Salt) K).domain j)
    (hist : Hist users cap (CT C Salt)) :
    evalDist (simulateQ (observe b F) (((service P G keys).impl (query j t)).run hist)) =
    evalDist (simulateQ (implF G F) (((ccaHandler (STU.u (STU.st P)) keys b).impl (query j t)).run hist)) := by
  rcases j with ⟨⟩ | ⟨⟩
  · apply challenge_congr
    exact challenge_sample P G F b (keys t).1
  · obtain ⟨i,ct⟩ := t
    change evalDist (simulateQ _ (if ct ∈ hist.entries i then _ else _)) =
      evalDist (STU.evaluate G (fun m ct => F (m,ct)) (do
        let r ← allowedDecaps (STU.u (STU.st P)) (fun j => (keys j).2) hist i ct
        pure (r,hist)))
    by_cases mem : ct ∈ hist.entries i
    · simp [allowedDecaps,mem]
    · simp only [if_neg mem,allowedDecaps,STU.eval_bind,STU.eval_map,STU.u_st_dec_evaluates,
        STU.eval_pure,map_pure,pure_bind,simulateQ_bind,simulateQ_pure,observe_ordinary]
      have dk := STU.u_st_dec_evaluates P G (fun m ct => F (m,ct)) (keys i).2.1.2 (keys i).2.1.1 (keys i).2.2 ct
      change STU.evaluate _ _ _ = _ at dk
      rw [dk]
      simp [Function.comp_def]

theorem sim_state_congr {J₁ J₂ J₃ : Type} {A : OracleSpec J₁} {B : OracleSpec J₂}
    {C : OracleSpec J₃} {S : Type}
    (hl : QueryImpl A (StateT S (OracleComp B))) (hr : QueryImpl A (StateT S (OracleComp C)))
    (pl : QueryImpl B ProbComp) (pr : QueryImpl C ProbComp)
    (step : ∀ (j : J₁) (t : A.domain j) (s : S),
      evalDist (simulateQ pl ((hl.impl (query j t)).run s)) =
      evalDist (simulateQ pr ((hr.impl (query j t)).run s)))
    (a : OracleComp A α) (s : S) :
    evalDist (simulateQ pl ((simulateQ hl a).run s)) =
      evalDist (simulateQ pr ((simulateQ hr a).run s)) := by
  induction a using OracleComp.inductionOn generalizing s with
  | pure => simp
  | failure => simp [StateT.run_failure']
  | query_bind j t c ih =>
    simp only [simulateQ_query_bind,StateT.run_bind,simulateQ_bind,evalDist_bind,Function.comp_apply]
    simp only [simulateQ_query]
    rw [step]
    congr 1
    funext pair
    exact ih pair.1 pair.2

private theorem play_eq (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (b : Bool) (keys : Fin users → PK × (SK × PK) × M)
    (A : OracleComp (Source users M Salt C R K) α) (h : Hist users cap (CT C Salt)) :
    evalDist (simulateQ (observe b F) (labelledPlay P G keys A h)) =
      evalDist (STU.evaluate G (fun m ct => F (m,ct)) (play (ccaHandler (STU.u (STU.st P)) keys b) A h)) := by
  unfold labelledPlay STU.evaluate Games.play
  apply sim_state_congr
  intro j t s
  cases j with
  | inr j => exact impl_service P G F b keys j t s
  | inl j =>
    change evalDist (simulateQ _ ((StateT.lift ((forward G).impl (query j t))).run s)) =
      evalDist (simulateQ (implF G F) ((StateT.lift (OracleComp.lift (query j t))).run s))
    rcases j with n | (⟨⟩ | ⟨⟩)
    · simp only [StateT.run_lift,simulateQ_map,forward,implF,simulateQ_query]
      rfl
    · rcases t with ⟨m,salt⟩
      simp only [StateT.run_lift,simulateQ_map,forward,simulateQ_pure,implF,simulateQ_query]
      rfl
    · simp only [StateT.run_lift,simulateQ_map,forward,observe_ordinary,implF,simulateQ_query]
      rfl

private theorem generatedKeys_eq (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (b : Bool) (users : Nat) :
    simulateQ (observe b F) (drawKeys (keygen P) users) =
      STU.evaluate G (fun m ct => F (m,ct)) (drawKeys (STU.u (STU.st P)).keygen users) := by
  have one : simulateQ (observe b F) (keygen P) =
      STU.evaluate G (fun m ct => F (m,ct)) (STU.u (STU.st P)).keygen := by
    simp only [keygen,STU.st,STU.u,STU.eval_bind,STU.eval_coin,STU.eval_pure,simulateQ_bind,
      simulateQ_pure,observe_draw,Function.comp_def,bind_assoc,pure_bind]
  induction users with
  | zero => simp [drawKeys]
  | succ u ih =>
    simp only [drawKeys,simulateQ_bind,STU.eval_bind,Function.comp_def,simulateQ_pure,STU.eval_pure,one,ih]

/-- Conditional on G and F, the marked experiment has the Figure 4 output
law in each challenge branch. This includes the probability of abort. -/
theorem fixed_branch (P : STU.Base PK SK C M R) (G : M → Salt → R) (F : Address M C Salt → K)
    (users cap : Nat) (b : Bool) (A : (Fin users → PK) → OracleComp (Source users M Salt C R K) Bool) :
    evalDist (STU.evaluate G (fun m ct => F (m,ct))
      (Games.indCCAFixed (STU.u (STU.st P)) users cap b A)) =
    evalDist ((fun guess => guess == b) <$> UChallenge.fixed F
      (UChallenge.erase b (labelled P G users cap A))) := by
  rw [observe_eq]
  simp only [Games.indCCAFixed,labelled,STU.eval_bind,STU.eval_pure,simulateQ_bind,simulateQ_pure,
    Function.comp_def,map_eq_bind_pure_comp,bind_assoc,pure_bind]
  rw [generatedKeys_eq P G F b users]
  simp only [evalDist_bind,Function.comp_def,evalDist_pure]
  congr 1
  funext keys
  rw [play_eq]

/-- Public G is fixed to the supplied table. Private uniform queries and
ordinary F calls continue to be available to the whole game. -/
def fixG (G : M → Salt → R) (p : PublicComp (STU.Oracles M Salt C R K) α) :
    PublicComp (Address M C Salt →ₒ K) α :=
  simulateQ ⟨fun | query j t => match j,t with
    | .inl n, u => UChallenge.coin n u
    | .inr (.inl ()),(m,salt) => pure (G m salt)
    | .inr (.inr ()),a => UChallenge.read a⟩ p

theorem fixed_fixG (G : M → Salt → R) (F : Address M C Salt → K)
    (p : PublicComp (STU.Oracles M Salt C R K) α) :
    UChallenge.fixed F (fixG G p) = STU.evaluate G (fun m ct => F (m,ct)) p := by
  induction p using OracleComp.inductionOn with
  | pure => simp [fixG,UChallenge.fixed]
  | failure => simp [fixG,UChallenge.fixed,STU.evaluate]
  | query_bind j t k ih =>
    unfold fixG UChallenge.fixed STU.evaluate
    simp only [simulateQ_query_bind,simulateQ_bind,Function.comp_def]
    congr 1
    · rcases j with n | (⟨⟩ | ⟨⟩)
      · change simulateQ _ (UChallenge.coin n t) = _
        rw [UChallenge.coin,simulateQ_query]; rfl
      · obtain ⟨m,s⟩ := t
        change simulateQ _ (pure _) = _
        rw [simulateQ_pure]; rfl
      · change simulateQ _ (UChallenge.read t) = _
        rw [UChallenge.read,simulateQ_query]; rfl
    · funext x; exact ih x

end
end Frodo.Security.UChallengeGame
