import SecurityProofs.GHSFrodo.Model

/-! In the last hybrid every row is uniform. Translating the last eight
coordinates by the encoded message preserves the joint law, including
across different challenge positions of the same public key. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE Hybrid
open private PKE.shift PKE.shifted_rows from SecurityProofs.PKE.Theorem3
noncomputable section
variable {d n c u : ℕ}

private def move (M : Mat d 8 8) (rs : Raw d n) : Raw d n :=
  fun k => PKE.shift (M k) (rs k)

private theorem move_user (X : Design d n) (M : Fin c → Mat d 8 8) :
    (inds c (fun _ => uniformRows X)).map (fun xs j => move (M j) (xs j)) =
      inds c (fun _ => uniformRows X) := by
  rw [inds_map c (fun _ => uniformRows X) (fun j => move (M j))]
  apply congrArg (inds c)
  funext j
  exact PKE.shifted_rows X (M j)

private theorem move_body (M : Mat d 8 8) (rs : Raw d n) :
    body (move M rs) (fun _ _ => 0) = body rs M := by
  simp [body, move, PKE.shift]

/-- Equality of distributions holds pointwise in all the public designs
and the entire vector of messages. Thus a test can retain arbitrary
state from message selection, including quantum state. -/
theorem uniform_tape (X : Fin u → Design d n) (Msgs : Fin u × Fin c → Mat d 8 8)
    (guess : (Fin u × Fin c → Body d n) → PMF Bool) :
    ((inds u (fun i => inds c (fun _ => uniformRows (X i)))).bind fun rs =>
      guess (fun j => body (rs j.1 j.2) (Msgs j))) =
    ((inds u (fun i => inds c (fun _ => uniformRows (X i)))).bind fun rs =>
      guess (fun j => body (rs j.1 j.2) (fun _ _ => 0))) := by
  let D := fun i => inds c (fun _ => uniformRows (X i))
  let f := fun i (xs : Fin c → Raw d n) j => move (Msgs (i,j)) (xs j)
  have eq : (inds u D).map (fun xs i => f i (xs i)) = inds u D := by
    rw [inds_map u D f]
    apply congrArg (inds u)
    funext i
    exact move_user (X i) (fun j => Msgs (i,j))
  conv_rhs => rw [← eq, PMF.bind_map]
  simp only [Function.comp_def, f, move_body, Prod.mk.eta, D]

end
end Frodo.Security.GHSFrodo
