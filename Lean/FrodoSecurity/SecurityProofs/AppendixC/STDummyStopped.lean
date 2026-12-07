import SecurityProofs.AppendixC.STEventProgram

namespace Frodo.Security.STDummyTrace
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]
abbrev Index (u cap : Nat) := Fin u × Fin cap

def address (s : Index u cap → S) (m : Index u cap → M) (i : Index u cap) := (m i,s i)

/-- Stopped acceptance for a fixed public table and fixed challenge tapes. -/
def stopped (F : M × S → R) (enc : Fin u → R → C) (s : Index u cap → S) (m : Index u cap → M)
    (A : Body u M S R C α) : Counter u cap → Finset (M × S) → Finset (M × S) → ℝ :=
  A.construct' (fun _ _ _ _ => 0) (fun i x _ next ctr pub hid =>
    match i,x,next with
    | .inl (.inl n),_,k => mean (fun y : Fin (n+1) => k y ctr pub hid)
    | .inl (.inr ()),a,k => if a ∈ hid then 1 else k (F a) ctr (insert a pub) hid
    | .inr (),j,k => if room : (ctr.entries j).length < cap then
        let a := address s m (j,⟨_,room⟩)
        if a ∈ pub ∨ a ∈ hid then 1 else
          mean (fun r => k (enc j r,a.2) (ctr.record j () room) pub (insert a hid))
      else 0) (fun _ _ _ => 0)


end
end Frodo.Security.STDummyTrace
