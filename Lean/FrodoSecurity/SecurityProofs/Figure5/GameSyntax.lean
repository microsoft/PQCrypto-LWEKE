import SecurityProofs.AppendixC.UChallengeGame

/-! A marker on Figure 5's challenge final-hash call. Removing the marker
executes the original F query and the independent Figure 4 key draw in the
specified order. The source adversary retains all bitstring queries. -/
namespace Frodo.Security.Figure5Game
open Games OracleComp OracleSpec SimOracle
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS Salt S α β : Type}

abbrev Marked (D R K SS : Type) := PublicOracles (hashSpec D R K SS) ++ₒ (List Bool →ₒ SS)
abbrev Program (D R K SS α : Type) := OracleComp (Marked D R K SS) α
abbrev Source (u : ℕ) (D R K SS C Salt : Type) := PublicOracles (hashSpec D R K SS) ++ₒ ccaSpec u (C×Salt) SS
abbrev Attack (u : ℕ) (PK D R K SS C Salt : Type) := (Fin u → PK) → OracleComp (Source u D R K SS C Salt) Bool

def originalQuery (i : HashIndex) (a : List Bool) :
    PublicComp (hashSpec D R K SS) ((hashSpec D R K SS).range i) :=
  match i with
  | .G₁ => OracleComp.lift (query (Sum.inr HashIndex.G₁) a)
  | .G₂ => OracleComp.lift (query (Sum.inr HashIndex.G₂) a)
  | .F => OracleComp.lift (query (Sum.inr HashIndex.F) a)

def left : QueryImpl (PublicOracles (hashSpec D R K SS)) (OracleComp (Marked D R K SS)) where
  impl | query i a => OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) a)

def liftOriginal (p : PublicComp (hashSpec D R K SS) α) : Program D R K SS α := simulateQ left p

def hidden (a : List Bool) : Program D R K SS SS := OracleComp.lift (query (spec:=Marked D R K SS) (.inr ()) a)

variable [Fintype SS] [Nonempty SS]

def hideImpl (b : Bool) : QueryImpl (List Bool →ₒ SS) (PublicComp (hashSpec D R K SS)) where
  impl | query () a => do
    let v ← originalQuery .F a
    let z ← liftM (uniform SS)
    return if b then z else v

def restore (b : Bool) (p : Program D R K SS α) : PublicComp (hashSpec D R K SS) α :=
  simulateQ (idOracle ++ₛₒ hideImpl (D:=D) (R:=R) (K:=K) (SS:=SS) b : QueryImpl (Marked D R K SS) (PublicComp (hashSpec D R K SS))) p

theorem restore_bind (b : Bool) (p : Program D R K SS α) (f : α → Program D R K SS β) :
    restore b (p >>= f) = (restore b p >>= fun x => restore b (f x)) := simulateQ_bind ..
theorem restore_pure (b : Bool) (v : α) : restore b (pure v : Program D R K SS α) = pure v := simulateQ_pure ..
theorem restore_failure (b : Bool) : restore b (failure : Program D R K SS α) = failure := simulateQ_failure ..
theorem restore_hidden (b : Bool) (a : List Bool) :
    restore b (hidden a : Program D R K SS SS) =
      (do let v ← originalQuery .F a
          let z ← liftM (uniform SS)
          pure (if b then z else v)) := simulateQ_query _ _

theorem restore_lift (b : Bool) (p : PublicComp (hashSpec D R K SS) α) :
    restore b (liftOriginal p) = p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i a k ih =>
    change restore b ((liftM (query (spec:=Marked D R K SS) (.inl i) a) : Program D R K SS _) >>= fun x => liftOriginal (k x)) = _
    rw [restore_bind]
    have q : restore b (OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) a)) = OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i a) := simulateQ_query _ _
    exact congrArg₂ (fun (a : PublicComp (hashSpec D R K SS) _) (f : _ → PublicComp (hashSpec D R K SS) α) => a >>= f) q (funext ih)

end
end Frodo.Security.Figure5Game
