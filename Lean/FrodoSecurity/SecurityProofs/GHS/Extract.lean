import SecurityProofs.GHS.Theorem8Game
import SecurityProofs.GHS.PointGame
import SecurityProofs.AppendixC.UCandidateLog

/-! A single OW-PCA participant can monitor all users at once. The public
key in each hash address identifies the row to check when the public keys
are distinct. The functions here are total even on colliding key lists. -/
namespace Frodo.Security.GHS.Extract
open Games UChallengeGame UCandidateLog UKeySeparation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M C S R : Type} {u cap : ℕ}

def pub (ks : Fin u → PK × SK) (i : Fin u) : PK := (ks i).1

def extend (ks : Fin u → PK × SK) (fb : Fin u → M) : Keys u PK SK M :=
  fun i => ((ks i).1, ((ks i).2,(ks i).1), fb i)

def visible (h : Hist u cap (Address M (PK × C) S)) : Hist u cap ((PK × C) × S) :=
  ⟨fun i => (h.entries i).map Prod.snd, fun i => by simpa using h.bounded i⟩

def messages (h : Hist u cap (Address M (PK × C) S)) : Hist u cap M :=
  ⟨fun i => (h.entries i).map Prod.fst, fun i => by simpa using h.bounded i⟩

variable [NeZero u] [DecidableEq PK]

def owner (p : Fin u → PK) (ct : (PK × C) × S) : Fin u :=
  if e : ∃ i, p i = ct.1.1 then e.choose else 0

theorem owner_eq (p : Fin u → PK) (inj : Function.Injective p)
    (j : Fin u) (c : C) (s : S) : owner p ((p j,c),s) = j := by
  have e : ∃ i, p i = p j := ⟨j,rfl⟩
  exact (dite_eq_left e).trans (inj e.choose_spec)

variable [DecidableEq C]

def decoder (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (ct : (PK × C) × S) : Option M :=
  let j := owner (pub ks) ct
  STU.checked (tagged P) (fun m s => g (m,s)) (ks j).1 (ks j).2 ct

def accepted [DecidableEq M] (d : (PK × C) × S → Option M)
    (a : Address M (PK × C) S) : Bool := decide (d a.2 = some a.1)

variable [DecidableEq S] [DecidableEq M]

def pick (p : Fin u → PK) (dummy : M) (h : Fin u → List ((PK × C) × S))
    (xs : List (Address M (PK × C) S)) : Fin u × M :=
  match xs.find? (fun a => decide (a.2 ∈ h (owner p a.2))) with
  | some a => (owner p a.2,a.1)
  | none => (0,dummy)

def won (p : Fin u → PK) (dummy : M) (d : (PK × C) × S → Option M)
    (z : Output u cap M (PK × C) S) : Prop :=
  let result := pick p dummy (visible z.2).entries (z.1.filter (accepted d))
  result.2 ∈ (messages z.2).entries result.1

end
end Frodo.Security.GHS.Extract
