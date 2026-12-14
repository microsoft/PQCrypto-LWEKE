import SecurityProofs.GHS.PointBound

/-! Scores of the two public experiments in Theorem 7, conditional on the
key list. Each starts with an empty query cache and empty challenge history. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp UChallenge
open scoped Classical
noncomputable section

section
variable {PK SK C M S R : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

def score (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (a : OracleComp (Source u PK M S C R) (Fin u × M)) : ℝ :=
  (probOutput (close ∅ (play P false ks a (Hist.empty (limit:=cap)))) true).toReal

def hit (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (dummy : M) (b : Bool) (a : OracleComp (Source u PK M S C R) (Fin u × M)) : ℝ :=
  (probOutput (close ∅ (online P (fun j => (ks j).1) dummy b
    (compileAt P (fun j => (ks j).1) a) (Hist.empty (limit:=cap)) ∅ ∅)) true).toReal

end

/-! Averaging over a private draw preserves both the fresh search
probability and each branch of the address-overlap experiment. -/
open OracleSpec UCCAAverage Theorem8.Duplicate
variable {PK SK M C S R X : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

theorem score_draw [Fintype X] (P : STU.Base PK SK C M R) (cap : ℕ)
    (ks : Fin u → PK × SK) (d : ProbComp X)
    (f : X → OracleComp (Source u PK M S C R) (Fin u × M)) :
    score P cap ks (draw d f) = expect d (fun x => score P cap ks (f x)) := by
  induction d using OracleComp.inductionOn with
  | pure x => exact (pure_expect x (fun y => score P cap ks (f y))).symm
  | failure =>
    change (probOutput (close (∅ : Cache ((PK × M) × S) R) failure) true).toReal = _
    simp [expect, close, StateT.run'_eq]
  | query_bind n t k ih =>
    let coin : ProbComp _ := liftM (query (spec:=unifSpec) n t)
    change (probOutput (close ∅ ((liftM coin : PublicComp (Points PK M S R) _) >>= _)) true).toReal =
      expect (coin >>= k) _
    rw [close_draw, bind_mass, bind_expect]
    exact congrArg (expect coin) (funext ih)

theorem hit_draw [Fintype X] (P : STU.Base PK SK C M R) (cap : ℕ)
    (ks : Fin u → PK × SK) (dummy : M) (b : Bool) (d : ProbComp X)
    (f : X → OracleComp (Source u PK M S C R) (Fin u × M)) :
    hit P cap ks dummy b (draw d f) = expect d (fun x => hit P cap ks dummy b (f x)) := by
  induction d using OracleComp.inductionOn with
  | pure x => exact (pure_expect x (fun y => hit P cap ks dummy b (f y))).symm
  | failure =>
    change (probOutput (close (∅ : Cache ((PK × M) × S) R) (pure false)) true).toReal = _
    simp [expect, close, StateT.run'_eq]
  | query_bind n t k ih =>
    let coin : ProbComp _ := liftM (query (spec:=unifSpec) n t)
    change (probOutput (close ∅ ((liftM coin : PublicComp (Points PK M S R) _) >>= _)) true).toReal =
      expect (coin >>= k) _
    rw [close_draw, bind_mass, bind_expect]
    exact congrArg (expect coin) (funext ih)

end
end Frodo.Security.GHS.Theorem7
