import VCVio.OracleComp.DistSemantics.EvalDist

/-! Small specializations of the legacy VCVio bind laws. These reason about
output masses without identifying entire outcome laws or assuming totality
except where explicitly stated. -/
namespace Frodo.Security.ProbCompLaws
open OracleComp

variable {X Y : Type}

theorem output_bind_congr (d : ProbComp X) {f g : X → ProbComp Y} (y : Y)
    (h : ∀ x, probOutput (f x) y = probOutput (g x) y) :
    probOutput (d >>= f) y = probOutput (d >>= g) y := by
  simp only [probOutput_bind_eq_tsum, h]

theorem output_bind_discard (d : ProbComp X) (hd : probFailure d = 0) (p : ProbComp Y) (y : Y) :
    probOutput (d >>= fun _ => p) y = probOutput p y := by
  rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl), hd]
  simp

theorem total_bind (d : ProbComp X) (f : X → ProbComp Y)
    (hd : probFailure d = 0) (hf : ∀ x, probFailure (f x) = 0) :
    probFailure (d >>= f) = 0 := by
  simp [probFailure_bind_eq_tsum, hd, hf]

end Frodo.Security.ProbCompLaws
