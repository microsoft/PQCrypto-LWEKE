import SecurityProofs.Shared.DeferredSampling

/-! The classical U challenge-key replacement. A challenger labels each final-hash
operation as an ordinary read or as the key produced by a challenge. The program may
adapt both sorts of operation to all preceding answers and use independent private
coins. The experiment stops at the first overlap when measuring its probability. -/
namespace Frodo.Security.UChallenge
open OracleComp OracleSpec SimOracle Games DeferredSampling
open scoped Classical ENNReal
noncomputable section

abbrev Prog (D K α : Type) := PublicComp ((D ⊕ D) →ₒ K) α
abbrev Cache (D K : Type) := (D →ₒ K).QueryCache

variable {D K α β : Type} [SelectableType K]

def read (a : D) : PublicComp (D →ₒ K) K :=
  liftM (query (spec := PublicOracles (D →ₒ K)) (Sum.inr ()) a)

def coin (n : ℕ) (t : Unit) : PublicComp (D →ₒ K) (Fin (n+1)) :=
  liftM (query (spec := PublicOracles (D →ₒ K)) (Sum.inl n) t)

def eraseHandler (ideal : Bool) : QueryImpl (PublicOracles ((D ⊕ D) →ₒ K)) (PublicComp (D →ₒ K)) where
  impl | query j t => match j, t with
    | .inl n, u => coin n u
    | .inr (), Sum.inl a => read a
    | .inr (), Sum.inr a => if ideal then liftM ($ᵗ K) else read a

def erase (ideal : Bool) (p : Prog D K α) : PublicComp (D →ₒ K) α :=
  simulateQ (eraseHandler ideal) p

@[simp] theorem erase_pure (ideal : Bool) (x : α) :
    erase (D:=D) (K:=K) ideal (pure x) = pure x := simulateQ_pure ..
@[simp] theorem erase_bind (ideal : Bool) (p : Prog D K α) (f : α → Prog D K β) :
    erase ideal (p >>= f) = erase ideal p >>= fun x => erase ideal (f x) := simulateQ_bind ..
@[simp] theorem erase_failure (ideal : Bool) :
    erase (D:=D) (K:=K) ideal (failure : Prog D K α) = failure := simulateQ_failure ..

def fixedHandler (F : D → K) : QueryImpl (D →ₒ K) ProbComp where
  impl | query () a => pure (F a)

def fixed (F : D → K) (p : PublicComp (D →ₒ K) α) : ProbComp α :=
  simulateQ (idOracle ++ₛₒ fixedHandler F :
    QueryImpl _ ProbComp) p

def evalReal (F : D → K) (p : Prog D K α) : ProbComp α := fixed F (erase false p)
def evalIdeal (F : D → K) (p : Prog D K α) : ProbComp α := fixed F (erase true p)

variable [DecidableEq D]
def close (c : Cache D K) (p : PublicComp (D →ₒ K) α) : ProbComp α :=
  (simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl _ (StateT (Cache D K) ProbComp)) p).run' c

def world (ideal : Bool) (p : Prog D K α) : ProbComp α := Games.runROM (erase ideal p)

theorem world_eq (ideal : Bool) (p : Prog D K α) : world ideal p = close ∅ (erase ideal p) := rfl

private theorem forward_dist (dist : ProbComp α) :
    simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl (PublicOracles (D →ₒ K)) (StateT (Cache D K) ProbComp))
      (liftM dist) = (liftM dist : StateT (Cache D K) ProbComp α) := by
  induction dist using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp
  | query_bind n t k ih =>
    change simulateQ _ ((liftM (query (spec:=PublicOracles (D →ₒ K)) (Sum.inl n) t)) >>=
      fun x => (liftM (k x) : PublicComp (D →ₒ K) α)) = _
    rw [simulateQ_query_bind]
    change ((liftM (liftM (query (spec:=unifSpec) n t) : ProbComp _) : StateT _ ProbComp _) >>=
      fun y => simulateQ _ (liftM (k y))) = _
    simp only [ih, monadLift_bind]

theorem close_draw (c : Cache D K) (dist : ProbComp α) (next : α → PublicComp (D →ₒ K) β) :
    close c ((liftM dist : PublicComp (D →ₒ K) α) >>= next) =
      dist >>= fun y => close c (next y) := by
  simp only [close, simulateQ_bind, simulate_coe_append_left, idOracle.simulateQ_eq,
    StateT.run'_eq, StateT.run_bind, forward_dist, StateT.run_monadLift, bind_map_left, map_bind, Function.comp_apply]
  simp [bind_assoc]

theorem close_hit (c : Cache D K) (a : D) (v : K) (h : c () a = some v)
    (f : K → PublicComp (D →ₒ K) α) : close c (read a >>= f) = close c (f v) := by
  simp only [close, simulateQ_bind, StateT.run'_eq, StateT.run_bind, Function.comp_apply]
  have hq : simulateQ (idOracle ++ₛₒ randomOracle :
      QueryImpl (PublicOracles (D →ₒ K)) (StateT (Cache D K) ProbComp)) (read a) =
      randomOracle.impl (query (spec := D →ₒ K) () a) :=
    simulateQ_query ..
  rw [hq, Games.lazy_repeat c () a v h, OracleComp.pure_bind_eq]

theorem close_miss (c : Cache D K) (a : D) (h : c () a = none)
    (f : K → PublicComp (D →ₒ K) α) : close c (read a >>= f) =
      ($ᵗ K) >>= fun v => close (c.cacheQuery () a v) (f v) := by
  simp only [close, simulateQ_bind, StateT.run'_eq, StateT.run_bind, Function.comp_apply]
  have hq : simulateQ (idOracle ++ₛₒ randomOracle :
      QueryImpl (PublicOracles (D →ₒ K)) (StateT (Cache D K) ProbComp)) (read a) =
      randomOracle.impl (query (spec := D →ₒ K) () a) :=
    simulateQ_query ..
  rw [hq, Games.lazy_fresh c () a h]
  simp [map_eq_bind_pure_comp, OracleComp.bind_assoc_eq, OracleComp.pure_bind_eq]

end
end Frodo.Security.UChallenge
