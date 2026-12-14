import SecurityProofs.GHSFrodo.Tape

/-! The same right-branch test can use the words at fixed seed addresses
or a completely fresh tape. Only the distribution of the tape changes. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section
variable {d n u c : ℕ} {W M Z : Type}

def fixedTape (sample : W → Residue d) (encode : M → Mat d 8 8)
    (choose : Select d n u c M Z) (guess : Read d n u c Z) (v : Tape W n u c) : PMF Bool :=
  (Hybrid.inds u (fun _ => drawA d n)).bind fun a =>
    (choose (fun j => (keyPair sample (a j.1) (v (.inl j.1)).1).1)).bind fun t =>
      guess t.2.2 fun j => encrypt sample encode
        (keyPair sample (a j.1) (v (.inl j.1)).1).1 (t.2.1 j) (v (.inr j)).2

end
end Frodo.Security.GHSFrodo
