import SecurityProofs.Quantum.MultiPolynomial
import SecurityProofs.Quantum.MeasuredParallel

/-! Tagged, parallel oracle layers are executable instructions of the
multi-user adversary. They may occur between any two classical responses.
Serializing the active lanes costs three typed oracle calls per lane. -/
namespace Frodo.Security.QuantumMultiParallel
open Frodo Games OracleSpec OracleComp USimulation Figure5Profile Figure5QuantumCPA
open Figure5MeasuredCCA QuantumMultiSource QuantumPuncture QuantumMeasuredParallel
open QuantumDecapInstrument.Sequence QuantumMultiBudget
open private QuantumMeasuredParallel.g1 QuantumMeasuredParallel.g2 QuantumMeasuredParallel.finalHash QuantumMeasuredParallel.join_query from SecurityProofs.Quantum.MeasuredParallel
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] {n u cap : ℕ}

abbrev Prog (p : Profile) (W : Type) [Fintype W] (n u : ℕ) := OracleComp (Source p (Workspace p W n) u) Bool
def perform (i : Op) (x : (spec p (Workspace p W n)).domain i) (k : Prog p W n u) : Prog p W n u :=
  Figure5UserHybrid.ask (O:=Source p (Workspace p W n) u) (.inl (.inr i)) x >>= fun _ => k

def lane (j : Fin n) (k : Prog p W n u) : Prog p W n u :=
  perform .g1 (QuantumMeasuredParallel.g1 j) (perform .g2 (QuantumMeasuredParallel.g2 j) (perform .finalHash (QuantumMeasuredParallel.finalHash j) k))

def serial (js : List (Fin n)) (k : Prog p W n u) : Prog p W n u :=
  js.foldr lane k

def block (s : Layer p W n) (k : Prog p W n u) := perform .gate s.prepare (serial s.active.toList k)

def execute (pr : Ietf.Primitives) (keys : Fin u → Pub p × LocalKey p) (b : Fin u → Bool)
    (hist : Hist u cap (Cipher p)) (g : G₁ p) (h : G₂ p) (f : F p) (k : Prog p W n u) :=
  run g h f (Figure5UserHybrid.run (scheme pr) keys b k hist) initialScore

theorem lane_exact (pr : Ietf.Primitives) (keys : Fin u → Pub p × LocalKey p) (b : Fin u → Bool)
    (hist : Hist u cap (Cipher p)) (g : G₁ p) (h : G₂ p) (f : F p)
    (j : Fin n) (k : Prog p W n u) (v : State (Workspace p W n)) :
    execute pr keys b hist g h f (lane j k) v =
    execute pr keys b hist g h f k (QuantumParallel.query {j} (oracle p g h f) v) := by
  rw [←QuantumMeasuredParallel.lane_state]
  rfl

private theorem serial_exact (pr : Ietf.Primitives) (keys : Fin u → Pub p × LocalKey p) (b : Fin u → Bool)
    (hist : Hist u cap (Cipher p)) (g : G₁ p) (h : G₂ p) (f : F p)
    (js : List (Fin n)) (ok : js.Nodup) (k : Prog p W n u) (v : State (Workspace p W n)) :
    execute pr keys b hist g h f (serial js k) v =
    execute pr keys b hist g h f k (QuantumParallel.query js.toFinset (oracle p g h f) v) := by
  induction js generalizing v with
  | nil =>
    have eq : QuantumParallel.query (∅ : Finset (Fin n)) (oracle p g h f) v=v := by
      ext ⟨x,y,w⟩; change v (x,QuantumParallel.answers (∅ : Finset (Fin n)) (oracle p g h f) x y,w)=_
      apply congrArg (fun r => v (x,r,w)); funext i; simp [QuantumParallel.answers]
    simp [serial,eq]
  | cons j js ih =>
    rw [show serial (j::js) k = lane j (serial js k) from rfl,lane_exact,ih ok.of_cons,List.toFinset_cons,QuantumMeasuredParallel.join_query]
    · simpa using (List.nodup_cons.mp ok).1

theorem block_exact (pr : Ietf.Primitives) (keys : Fin u → Pub p × LocalKey p) (b : Fin u → Bool)
    (hist : Hist u cap (Cipher p)) (g : G₁ p) (h : G₂ p) (f : F p)
    (s : Layer p W n) (k : Prog p W n u) (v : State (Workspace p W n)) :
    execute pr keys b hist g h f (block s k) v = execute pr keys b hist g h f k
      (QuantumParallel.query s.active (oracle p g h f) (s.prepare v)) := by
  change execute pr keys b hist g h f (serial s.active.toList k) (s.prepare v)=_
  simpa only [Finset.toList_toFinset] using serial_exact pr keys b hist g h f s.active.toList s.active.nodup_toList k (s.prepare v)

theorem block_budget (s : Layer p W n) (k : Prog p W n u) (q : ℕ) (ok : Within slotWeight k q) :
    Within slotWeight (block s k) (q+3*s.active.card) := by
  have step (js : List (Fin n)) : Within slotWeight (serial js k) (q+3*js.length) := by
    induction js with
    | nil => simpa [serial] using ok
    | cons j js ih =>
      change 1 ≤ q+3*(js.length+1) ∧ _
      refine ⟨by omega,fun _ => ⟨by change 1≤q+3*(js.length+1)-1;omega,fun _ => ⟨by change 1≤q+3*(js.length+1)-1-1;omega,fun _ => ?_⟩⟩⟩
      exact ih.mono (by change q+3*js.length ≤ q+3*(js.length+1)-1-1-1; omega)
  exact ⟨by change 0≤_;omega,fun _ => by simpa [slotWeight] using! step s.active.toList⟩

end
end Frodo.Security.QuantumMultiParallel
