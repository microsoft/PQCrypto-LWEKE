import SecurityProofs.Quantum.MeasuredSparse

/-! A partial run of the measured adaptive tree. The indices retain the
starting subtree, the reached subtree, their unnormalized states, and the
exact number of shared-oracle lookups on the chosen measurement history. -/
namespace Frodo.Security.QuantumDecapInstrument.Sparse
open Frodo QuantumExtract QuantumPuncture Figure5Profile Sequence Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 500000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

inductive Prefix (pr : Ietf.Primitives) (sim : Bool) : Tree p X Z → Ket X (G2Answer p) Z →
    Tree p X Z → Ket X (G2Answer p) Z → ℕ → Prop where
  | here (t) (v) : Prefix pr sim t v t v 0
  | gate (U) (t) (v) {e w n} (tail : Prefix pr sim t (compute U v) e w n) :
      Prefix pr sim (.gate U t) v e w n
  | read (P) (t) (v) {e w n} (tail : Prefix pr sim t (MeasNoRecord.applyPort P v) e w n) :
      Prefix pr sim (.read P t) v e w (n+1)
  | observe (l : Z → Z) (t) (v) (o : Z) {e w n} (tail : Prefix pr sim (t o) (visible l v o) e w n) :
      Prefix pr sim (.observe l t) v e w n
  | decap (r) (t) (v) (x : Option X) (k : Field p) {e w n}
      (tail : Prefix pr sim (t k) (branch (if sim then .sim else .real) pr r v x k) e w n) :
      Prefix pr sim (.decap r t) v e w (n+1)

theorem path_limited {pr : Ietf.Primitives} {sim : Bool} {t e : Tree p X Z} {v w : Ket X (G2Answer p) Z} {n : ℕ}
    (path : Prefix pr sim t v e w n) (q : ℕ) (start : limited q v) : limited (q+n) w := by
  induction path generalizing q with
  | here => simpa using start
  | gate U _ v _ ih => exact ih q (gate U v q start)
  | read P _ v _ ih =>
    simpa only [Nat.add_right_comm q 1 _,Nat.add_assoc] using ih (q+1) (read P v q start)
  | observe l t v o _ ih => exact ih q (observe l v o q start)
  | decap r t v x k _ ih =>
    have h : limited (q+1) (branch (if sim then .sim else .real) pr r v x k) := by
      cases sim
      · exact real pr r v x k q start
      · exact simulate pr r v x k q start
    simpa only [Nat.add_right_comm q 1 _,Nat.add_assoc] using ih (q+1) h

theorem prefix_charge {pr : Ietf.Primitives} {sim : Bool} {t e : Tree p X Z} {v w : Ket X (G2Answer p) Z} {n : ℕ}
    (path : Prefix pr sim t v e w n) (cap : ℕ) (start : MeasNoRecord.queries t cap) : n ≤ cap := by
  induction path generalizing cap with
  | here => exact Nat.zero_le _
  | gate U t v _ ih => exact ih cap start
  | read P t v _ ih =>
    obtain ⟨pos,tail⟩ := start
    have := ih (cap-1) tail
    omega
  | observe l t v o _ ih => exact ih cap (start o)
  | decap r t v x k _ ih =>
    obtain ⟨pos,tail⟩ := start
    have := ih (cap-1) (tail k)
    omega

/-- Every possible reached challenge state in the original shared, initially
uniform oracle has support on databases with at most the prefix read cap. -/
theorem reached {pr : Ietf.Primitives} {sim : Bool} {t e : Tree p X Z} (ψ : State Z)
    {w : Ket X (G2Answer p) Z} {n : ℕ} (path : Prefix pr sim t (uniformTable ψ) e w n)
    (cap : ℕ) (start : MeasNoRecord.queries t cap) : limited cap w :=
  mono w (by simpa only [Nat.zero_add] using path_limited path 0 (uniform ψ)) (prefix_charge path cap start)

end
end Frodo.Security.QuantumDecapInstrument.Sparse
