import SecurityProofs.GHS.PointBound

/-! Factor a private draw out of both base IND-CPA tests. The recovery test
samples its message tape first. Each test then runs the same single private
experiment and passes its result to the rest of the test. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec STChallenge STBaseIND
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

variable {PK SK M S C R X : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

def test (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) : Lemma2.BaseTest u PK M C :=
  if b then internalize (winTest cap (compile P A) dummy)
  else internalize (eventReduction cap dummy (compile P A))

/-- Both testers return false on an aborted private computation. -/
def privateDraw (d : ProbComp X) (k : X → INDComp Trivial u M C Bool) :
    INDComp Trivial u M C Bool :=
  d.construct' k (fun n t _ next =>
    OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
      (.inl (.inl n)) t) >>= next) (pure false)

def setup (u cap : ℕ) (dummy : M) (b : Bool) : ProbComp (Tape u cap M) :=
  if b then Games.uniform (Tape u cap M) else pure (fun _ _ => dummy)

def postTest (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) (pk : Fin u → PK) (t : Tape u cap M) :
    INDComp Trivial u M C Bool :=
  if b then
    internalize (SaltPostprocess.reduce cap
      (liftM (Games.uniform S) : PublicComp (Points PK M S R) S)
      (fun p => STSearchTotal.finish (STChallenge.compileAt t dummy (compile P A p) Hist.empty)
        (Hist.empty (limit:=cap)))) pk
  else internalize (eventReduction cap dummy (compile P A)) pk

private theorem tape_first (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (pk : Fin u → PK) (d : ProbComp (Tape u cap M)) :
    internalize (SaltPostprocess.reduce cap
      (liftM (Games.uniform S) : PublicComp (Points PK M S R) S)
      (fun p => STSearchTotal.finish
        ((liftM d : PublicComp (Points PK M S R) _).liftComp
          (PublicOracles (Points PK M S R) ++ₒ cpaSpec u M (C × S)) >>= fun t =>
            STChallenge.compileAt t dummy (compile P A p) Hist.empty)
        (Hist.empty (limit:=cap)))) pk =
      privateDraw d (postTest cap dummy P A true pk) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n x k ih =>
    change (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
      (.inl (.inl n)) x) >>= _) =
      (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= _)
    congr 1
    funext y
    exact ih y

theorem post_draw (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (d : ProbComp X) (A : X → Attack u PK M S C R) (b : Bool) (pk : Fin u → PK)
    (t : Tape u cap M) :
    postTest cap dummy P (fun p => draw d (fun x => A x p)) b pk t =
      privateDraw d (fun x => postTest cap dummy P (A x) b pk t) := by
  cases b <;> induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n x k ih =>
    change (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
      (.inl (.inl n)) x) >>= _) =
      (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= _)
    congr 1
    funext y
    exact ih y

theorem test_draw (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (d : ProbComp X) (A : X → Attack u PK M S C R) (b : Bool) (pk : Fin u → PK) :
    test cap dummy P (fun p => draw d (fun x => A x p)) b pk =
      privateDraw (setup u cap dummy b)
        (fun t => privateDraw d (fun x => postTest cap dummy P (A x) b pk t)) := by
  simp only [← post_draw]
  cases b
  · rfl
  · exact tape_first cap dummy P _ pk (Games.uniform (Tape u cap M))

end
end Frodo.Security.GHS.Theorem7
