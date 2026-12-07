import SecurityProofs.Figure5.CrossRejectCause
import SecurityProofs.Figure5.G2CollisionSelected

/-! Chronology of the first overlap in the selected Figure 5 experiment.
An honest F query can hit either a previous ordinary F read or an earlier
honest address. The complementary event is an ordinary read of a challenge
address after the challenge. -/
namespace Frodo.Security.Figure5EarlierFinal
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5CrossReject
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS X Y : Type} [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

def early : Rule | .laterOrdinary,_ => false | _,_ => true
def later : Rule | .laterOrdinary,_ => true | _,_ => false

def score (p : Program D R K SS X) (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) : ℝ :=
  (win (observe early p gc fc hid)).toReal

def FCovers (fc : FCache SS) (fs : Finset Bits) := ∀ a : Bits, (fc () a).isSome → a ∈ fs

def fCost : ℕ ⊕ HashIndex → ℕ | .inr .F => 1 | _ => 0

theorem draw (p : ProbComp X) (f : X → Program D R K SS Y) (gc : GCache D R K)
    (fc : FCache SS) (hid : Finset Bits) : score (liftOriginal (liftM p) >>= f) gc fc hid =
    (win (p >>= fun x => observe early (f x) gc fc hid)).toReal := by
  apply congrArg ENNReal.toReal
  induction p using OracleComp.inductionOn with
  | pure => simp [liftOriginal]
  | failure => simp [liftOriginal,observe,OracleComp.construct']
  | query_bind n x k ih =>
    change win (observe early ((OracleComp.lift (query (spec:=Marked D R K SS) (.inl (.inl n)) x) >>=
      fun y => liftOriginal (liftM (k y))) >>= f) gc fc hid) = _
    rw [bind_assoc,bind_assoc]
    exact draw_eq _ _ _ ih

variable {PK SK C M S Z : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

def laterEvent (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (u cap : ℕ) (A : Attack u PK D R K SS C S) : ProbComp Bool :=
  observe later (markedWith P w (Figure5GameSelected.selectedDec P w) u cap A) ∅ ∅ ∅

end
end Frodo.Security.Figure5EarlierFinal
