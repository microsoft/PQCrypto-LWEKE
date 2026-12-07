import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.AppendixC.UChallengeBound
import SecurityProofs.Shared.ROMExt

/-! The literal Figure 4 challenge computes the real key and draws an independent
uniform key in both branches. The marker records the address of the real final
hash, including when the reply uses the independent key. -/
namespace Frodo.Security.Figure5GameHybrid
open OracleComp OracleSpec SimOracle Games UChallenge
noncomputable section
variable {D K α β : Type} [Fintype K] [Nonempty K]

def faithfulHandler (b : Bool) :
    QueryImpl (PublicOracles ((D ⊕ D) →ₒ K)) (PublicComp (D →ₒ K)) where
  impl | query j t => match j,t with
    | .inl n,u => coin n u
    | .inr (),.inl a => read a
    | .inr (),.inr a => do
      let realKey ← read a
      let fresh ← liftM (Games.uniform K)
      return if b then fresh else realKey

def faithful (b : Bool) (p : Prog D K α) : PublicComp (D →ₒ K) α :=
  simulateQ (faithfulHandler b) p

@[simp] theorem faithful_pure (b : Bool) (x : α) :
    faithful (D:=D) (K:=K) b (pure x) = pure x := simulateQ_pure ..

@[simp] theorem faithful_bind (b : Bool) (p : Prog D K α) (k : α → Prog D K β) :
    faithful b (p >>= k) = faithful b p >>= fun x => faithful b (k x) := simulateQ_bind ..

@[simp] theorem faithful_draw (b : Bool) (p : ProbComp α) :
    faithful b (liftM p : Prog D K α) = liftM p := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind n t k ih =>
    change simulateQ (faithfulHandler b) ((liftM (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (.inl n) t) >>= fun y => (liftM (k y) : Prog D K α))) = _
    rw [simulateQ_bind, simulateQ_query]
    change (coin n t >>= fun y => faithful b (liftM (k y) : Prog D K α)) = _
    simp only [ih]
    rfl

@[simp] theorem faithful_ordinary (b : Bool) (a : D) :
    faithful (K:=K) b (UChallengeGame.label (.inl a)) = read a := by
  rw [faithful,UChallengeGame.label,simulateQ_query]; rfl

@[simp] theorem faithful_hidden (b : Bool) (a : D) :
    faithful (K:=K) b (UChallengeGame.label (.inr a)) =
      (do let realKey ← read a; let fresh ← liftM (Games.uniform K)
          pure (if b then fresh else realKey)) := by
  rw [faithful,UChallengeGame.label,simulateQ_query]; rfl

variable [SelectableType K]

private theorem agree_query (b : Bool) (F : D → K) (q : OracleQuery (PublicOracles ((D ⊕ D) →ₒ K)) β) :
    evalDist (fixed F ((faithfulHandler b).impl q)) =
      evalDist (fixed F ((eraseHandler b).impl q)) := by
  obtain ⟨j,t⟩ := q
  rcases j with n | ⟨⟩
  · rfl
  cases t with
  | inl a => rfl
  | inr a =>
    change evalDist (fixed F (read a >>= fun realKey =>
      (liftM (Games.uniform K) : PublicComp (D →ₒ K) K) >>= fun fresh =>
        pure (if b then fresh else realKey))) = _
    have fr : fixed F (read a) = pure (F a) := by
      rw [fixed,UChallenge.read,simulateQ_query]; rfl
    simp only [fixed,simulateQ_bind,simulateQ_pure,Function.comp_def] at fr ⊢
    rw [fr,pure_bind,UChallengeGame.unif_forward]
    have h := (UChallengeGame.key_answer b (F a) id).symm
    simp only [id_eq,bind_pure] at h
    rw [h]
    cases b
    · exact fr.symm |> congrArg evalDist
    · change evalDist ($ᵗ K) = evalDist (simulateQ _ (liftM ($ᵗ K) : PublicComp (D →ₒ K) K))
      rw [UChallengeGame.unif_forward]

/-- Full distribution equality at every fixed final-hash table, including
adaptive and repeated reads of either kind and any aborts. -/
theorem fixed_faithful (b : Bool) (F : D → K) (p : Prog D K α) :
    evalDist (fixed F (faithful b p)) = evalDist (fixed F (erase b p)) := by
  induction p using OracleComp.inductionOn with
  | pure => simp [fixed,faithful,erase]
  | failure => simp [fixed,faithful,erase]
  | query_bind i t k ih =>
    simp only [fixed, faithful, erase, simulateQ_query_bind, simulateQ_bind, evalDist_bind,simulateQ_query, Function.comp_def]
    rw [show evalDist (simulateQ (idOracle ++ₛₒ fixedHandler F : QueryImpl _ ProbComp)
        ((faithfulHandler b).impl (query i t))) = _ from agree_query b F (query i t)]
    congr 1
    funext y
    exact ih y

open scoped Classical
variable [DecidableEq D]

/-- Discarding the unused real read or the unused independent draw preserves
the complete law in a lazy random oracle, including for raw bitstring inputs. -/
theorem faithful_law (b : Bool) (p : Prog D K α) :
    (evalDist (runROM (faithful b p))).run = (evalDist (world b p)).run := by
  apply ROMExt.runROM_congr
  intro T
  have fixed_eq (q : PublicComp (D →ₒ K) α) :
      JointROM.fixed T q = fixed (T ()) q := by
    apply congrArg (fun impl => simulateQ impl q)
    apply QueryImpl.ext
    funext a z
    obtain ⟨i,x⟩ := z
    rcases i with n | ⟨⟩ <;> rfl
  rw [fixed_eq,fixed_eq]
  exact congrArg OptionT.run (fixed_faithful b (T ()) p)

/-- Normalized distinguishing uses the same stopped overlap as the
one-read challenge hybrid, allowing any chronology and repeated addresses. -/
theorem gap (p : Prog D K Bool) :
    |(probOutput (runROM (faithful false p)) true).toReal -
      (probOutput (runROM (faithful true p)) true).toReal| ≤ (probOutput (touch p) true).toReal := by
  have step (b : Bool) : probOutput (runROM (faithful b p)) true = probOutput (world b p) true :=
    congrArg (fun d => d (some true)) (faithful_law b p)
  rw [step,step]
  exact challenge_gap p

end
end Frodo.Security.Figure5GameHybrid
