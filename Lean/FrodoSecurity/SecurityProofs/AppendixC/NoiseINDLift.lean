import SecurityProofs.Shared.NoiseTapeLaw

/-! Run a stateful oracle interpreter while forwarding tagged seed expansions.
Each source query either returns a final result or continues with a reply and
an updated state. Freezing the expansions commutes with this interpreter. -/
namespace Frodo.Security.NoiseINDLift
open OracleComp OracleSpec NoiseTape
open Frodo.KEM (Profile)
noncomputable section
variable {p : Profile} {I J : Type} {O : OracleSpec I} {Q : OracleSpec J} {α β σ : Type}

abbrev Ext (p : Profile) (O : OracleSpec I) := O ++ₒ Expand p

def freeze (T : Tables p) (a : OracleComp (Ext p O) α) : OracleComp O α :=
  simulateQ ⟨fun | query i x => match i,x with
    | .inl j,t => OracleComp.lift (query (spec:=O) j t)
    | .inr d,s => pure (T d s)⟩ a

def live (a : OracleComp O α) : OracleComp (Ext p O) α :=
  simulateQ ⟨fun | query i x => OracleComp.lift (query (spec:=Ext p O) (.inl i) x)⟩ a

def row (d : AdaptiveNoise.Domain) (s : Seed p) : OracleComp (Ext p O) (AdaptiveNoise.slots p.n d → ℤ) :=
  OracleComp.lift (query (spec:=Ext p O) (.inr d) s)

@[simp] theorem freeze_row (T : Tables p) (d) (s : Seed p) :
    freeze (O:=O) T (row d s) = pure (T d s) := rfl

@[simp] theorem freeze_bind (T : Tables p) (a : OracleComp (Ext p O) α)
    (f : α → OracleComp (Ext p O) β) :
    freeze T (a >>= f) = (freeze T a >>= fun x => freeze T (f x)) := simulateQ_bind ..

@[simp] theorem freeze_live (T : Tables p) (a : OracleComp O α) : freeze T (live a) = a := by
  induction a using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    change freeze T (OracleComp.lift (query (spec:=Ext p O) (.inl i) x) >>= fun y => live (k y)) = _
    rw [freeze_bind]
    congr 1
    exact funext ih

/-- A query step may stop early, or yield a reply and local state for the continuation. -/
abbrev Step (O : OracleSpec I) (Q : OracleSpec J) (σ β : Type) :=
  (i : I) → O.domain i → σ → OracleComp Q (β ⊕ (O.range i × σ))

def run (done : α → σ → OracleComp (Ext p Q) β) (abort : σ → OracleComp (Ext p Q) β)
    (step : Step O (Ext p Q) σ β) (a : OracleComp (Ext p O) α) : σ → OracleComp (Ext p Q) β :=
  a.construct' done (fun i x _ k st => match i,x,k with
    | .inl j,t,k => step j t st >>= fun z => match z with
      | .inl b => pure b
      | .inr (v,st') => k v st'
    | .inr d,s,k => row d s >>= fun v => k v st) abort

theorem freeze_run (T : Tables p) (done : α → σ → OracleComp (Ext p Q) β)
    (abort : σ → OracleComp (Ext p Q) β) (step : Step O (Ext p Q) σ β)
    (std : OracleComp O α → σ → OracleComp Q β)
    (ret : ∀ x st, freeze T (done x st) = std (pure x) st)
    (fail : ∀ st, freeze T (abort st) = std failure st)
    (next : ∀ i (x : O.domain i) (k : O.range i → OracleComp O α) st,
      (freeze T (step i x st) >>= fun z => match z with
        | .inl b => pure b
        | .inr (v,st') => std (k v) st') =
        std (OracleComp.lift (query i x) >>= k) st)
    (a : OracleComp (Ext p O) α) (st : σ) :
    freeze T (run done abort step a st) = std (freeze T a) st := by
  induction a using OracleComp.inductionOn generalizing st with
  | pure a => exact ret a st
  | failure => exact fail st
  | query_bind i x k ih =>
    rcases i with i|d
    · change freeze T (step i x st >>= fun z => match z with
        | .inl b => pure b
        | .inr (v, s) => run done abort step (k v) s) = _
      rw [freeze_bind]
      trans (freeze T (step i x st) >>= fun z => match z with
        | .inl b => pure b
        | .inr (v, s) => std (freeze T (k v)) s)
      · congr 1
        funext z
        rcases z with b | ⟨v, s⟩
        · rfl
        · exact ih v s
      · rw [next]
        congr 1
    · change freeze T (row d x >>= _) = _
      rw [freeze_bind,freeze_row,pure_bind]
      exact ih _ st

end
end Frodo.Security.NoiseINDLift
