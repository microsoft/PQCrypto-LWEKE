import SecurityProofs.AppendixC.UEmbedPrivateBudget
import SecurityProofs.AppendixC.UEmbedPrivateRecord
import SecurityProofs.AppendixC.UEmbedBudget

/-! The executable oracle strategy samples private table entries only on
demand. Eager interpretation of its body gives the full-table lottery
solver used in the probability proof. -/
namespace Frodo.Security.UEmbedPrivate
open Games OracleComp OracleSpec UAfterChallengeST UKeySeparation UChallengeGame USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α L Y : Type}

def check (a : Address M C S) : OracleComp (Short M S C R) Bool :=
  OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),a))

def known (a : Address M C S) : OracleComp (Extra M S C R K) K := do
  let yes ← liftShort (check a)
  read (a.2, if yes then none else some a.1)

theorem eager_read (T : UEmbedSolver.Rows M C S K) (a : Slot M C S) :
    eager (R:=R) T (read a) = pure (T a) := rfl

theorem eager_known (T : UEmbedSolver.Rows M C S K) (a : Address M C S) :
    eager (R:=R) T (known a) = UEmbedSolver.known T a := by
  simp only [known, eager_bind, eager_lift, eager_read]
  rfl

variable [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

abbrev record (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (C × S) → List M → OracleComp (Extra M S C R K) (List M) :=
  UEmbedSolver.recordWith P j ks (fun {_} p => liftShort p) known (fun ct => read (ct,none))
    (fun a xs k => known a >>= fun z => k z (a.1::xs)) (fun _ xs => xs) A

theorem eager_record (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Source u M S C R K) α)
    (h : Hist u cap (C × S)) (xs : List M) :
    eager T (record P j ks A h xs) = UEmbedSolver.record P j ks T A h xs := by
  apply eager_recordWith P j ks T _ _ (eager_known T) _ _ (fun c => eager_read T (c,none))
  intro a l k k' ih
  change eager T (known a >>= fun z => k z (a.1::l)) = _
  simp only [eager_bind, eager_known, ih]

def body {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) : OracleComp (Extra M S C R K) (Fin 1 × M) := do
  let xs ← record P j ks (A (Function.update (fun t => (ks t).1) j (pub 0)))
    (Hist.empty : Hist u cap (C × S)) []
  let n ← liftShort (privateDraw (Games.uniform (Fin q)))
  return (0,xs.getD n dummy)

theorem eager_body {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (T : UEmbedSolver.Rows M C S K) :
    eager T (body (q:=q) P j ks cap dummy A pub) =
    (do let xs ← UEmbedSolver.record P j ks T (A (Function.update (fun t => (ks t).1) j (pub 0)))
          (Hist.empty : Hist u cap (C × S)) []
        let n ← privateDraw (Games.uniform (Fin q))
        return ((0:Fin 1),xs.getD n dummy)) := by
  simp only [body, eager_bind, eager_record, eager_lift]
  rfl

variable [Fintype K] [Nonempty K]

def solverAt {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (j : Fin u)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) : OracleComp (Short M S C R) (Fin 1 × M) := do
  let ks ← privateDraw (STEventTrace.keys (keyDraw P) u)
  lazy (body (q:=q) P j ks cap dummy A pub) (fun _ => none)

def solver {q u : ℕ} [NeZero q] [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) : OracleComp (Short M S C R) (Fin 1 × M) := do
  let j ← privateDraw (Games.uniform (Fin u))
  solverAt (q:=q) P j cap dummy A pub

end
end Frodo.Security.UEmbedPrivate
