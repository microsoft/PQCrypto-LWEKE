import SecurityProofs.AppendixC.UEmbedSolver

/-! A private row oracle alongside the actual Figure 6 interface. The lazy
interpreter stores a row on its first read and reuses its key thereafter. -/
namespace Frodo.Security.UEmbedPrivate
open Games OracleComp OracleSpec UAfterChallengeST UEmbedSolver
open scoped Classical
noncomputable section
variable {M S C R K α β : Type}
abbrev Slot (M C S : Type) := (C × S) × Option M
abbrev Cache (M C S K : Type) := Slot M C S → Option K
abbrev Extra (M S C R K : Type) := Short M S C R ++ₒ (Slot M C S →ₒ K)

def liftShort (p : OracleComp (Short M S C R) α) : OracleComp (Extra M S C R K) α :=
  simulateQ ⟨fun | query i a => OracleComp.lift (query (spec:=Extra M S C R K) (.inl i) a)⟩ p

def read (a : Slot M C S) : OracleComp (Extra M S C R K) K :=
  OracleComp.lift (query (spec:=Extra M S C R K) (.inr ()) a)

def eager (T : Rows M C S K) (p : OracleComp (Extra M S C R K) α) : OracleComp (Short M S C R) α :=
  simulateQ ⟨fun | query i a => match i,a with
    | .inl j,x => OracleComp.lift (query (spec:=Short M S C R) j x)
    | .inr (),x => pure (T x)⟩ p

theorem eager_bind (T : Rows M C S K) (p : OracleComp (Extra M S C R K) α)
    (f : α → OracleComp (Extra M S C R K) β) :
    eager T (p >>= f) = (eager T p >>= fun y => eager T (f y)) := simulateQ_bind ..

theorem eager_lift (T : Rows M C S K) (p : OracleComp (Short M S C R) α) :
    eager T (liftShort p) = p := by
  induction p using OracleComp.inductionOn with
  | pure x =>
    rw [show liftShort (K:=K) (pure x) = pure x from simulateQ_pure _ x,
        show eager T (pure x) = pure x from simulateQ_pure _ x]
  | failure =>
    rw [show liftShort (K:=K) (failure : OracleComp (Short M S C R) α) = failure from simulateQ_failure _,
        show eager T (failure : OracleComp (Extra M S C R K) α) = failure from simulateQ_failure _]
  | query_bind i x k ih =>
    change eager T (OracleComp.lift (query (spec:=Extra M S C R K) (.inl i) x) >>= fun v =>
      liftShort (k v)) = _
    rw [eager_bind]
    congr 1
    exact funext ih

variable [DecidableEq M] [DecidableEq C] [DecidableEq S] [Fintype K] [Nonempty K]

def lazy (p : OracleComp (Extra M S C R K) α) : Cache M C S K → OracleComp (Short M S C R) α :=
  p.construct' (fun x _ => pure x) (fun i x _ next cache => match i,x,next with
    | .inl j,a,k => OracleComp.lift (query (spec:=Short M S C R) j a) >>= fun z => k z cache
    | .inr (),a,k => match cache a with
      | some z => k z cache
      | none => privateDraw (Games.uniform K) >>= fun z => k z (Function.update cache a (some z)))
    (fun _ => failure)

end
end Frodo.Security.UEmbedPrivate
