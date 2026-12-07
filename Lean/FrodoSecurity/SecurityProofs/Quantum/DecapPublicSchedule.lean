import SecurityProofs.Quantum.DecapCircuit
import SecurityProofs.Quantum.ExtractDeferralBound

/-! Public G₁, G₂ and F calls in the sequential recorded experiment.
G₁ and F are frozen, consistently across public calls and every private
decapsulation. G₂ remains the shared quantum-table register. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Figure5Expansion Figure5ExpansionAtom Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 1200000
variable {X : Type} [LinearOrder X] [Fintype X] {I J : Wires} {p : Profile}

inductive Channel where | g1 | g2 | f | decap
deriving DecidableEq

structure PublicTables (p : Profile) where
  G₁ : List Bool → Field p
  F : List Bool → Field p

/-- Query a frozen function coherently. The address can be in superposition. -/
def fixedQuery {D Y Z : Type} [Fintype Z] (P : Port D Y Z) (f : D → Y) : Unitary Z :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ ({
    toFun := fun z => P.write (f (P.address z)) z
    invFun := fun z => (P.write (f (P.address z))).symm z
    left_inv := by intro z; simp [P.fixed]
    right_inv := by
      intro z
      have e (y : Y) : P.address ((P.write y).symm z) = P.address z := by
        simpa using (P.fixed y ((P.write y).symm z)).symm
      simp [e] } : Equiv.Perm Z)

inductive Schedule (p : Profile) (X : Type) [Fintype X] : Wires → Wires → Type 1 where
  | done (I : Wires) : Schedule p X I I
  | gate {I J : Wires} (U : Unitary I) (tail : Schedule p X I J) : Schedule p X I J
  | g1 {I J : Wires} (port : Port (List Bool) (Field p) I) (tail : Schedule p X I J) : Schedule p X I J
  | g2 {I J : Wires} (port : Port X (G2Answer p) I) (tail : Schedule p X I J) : Schedule p X I J
  | f {I J : Wires} (port : Port (List Bool) (Field p) I) (tail : Schedule p X I J) : Schedule p X I J
  | decap {I J : Wires} (r : I → Request p X) (tail : Schedule p X (nextWires p X I) J) : Schedule p X I J

def lower (tabs : PublicTables p) : {I J : Wires} → Schedule p X I J → Circuit p X I J
  | _,_,.done I => .done I
  | _,_,.gate U t => .applyGate U (lower tabs t)
  | _,_,.g1 port t => .applyGate (fixedQuery port tabs.G₁) (lower tabs t)
  | _,_,.g2 port t => .read port (lower tabs t)
  | _,_,.f port t => .applyGate (fixedQuery port tabs.F) (lower tabs t)
  | _,_,.decap r t => .decap (fun z => {r z with hashF := tabs.F}) (lower tabs t)

/-- The sequence is chronological, keeping internal decapsulations separate
from every named public query. Ordinary unitary computation is omitted. -/
def calls : {I J : Wires} → Schedule p X I J → List Channel
  | _,_,.done _ => []
  | _,_,.gate _ t => calls t
  | _,_,.g1 _ t => .g1 :: calls t
  | _,_,.g2 _ t => .g2 :: calls t
  | _,_,.f _ t => .f :: calls t
  | _,_,.decap _ t => .decap :: calls t

/-- Each explicit G₂ read and each decapsulation may use one addressed
answer-controlled G₂ operation in the recorded-instrument model. -/
def responseSlots : {I J : Wires} → Circuit p X I J → ℕ
  | _,_,.done _ => 0
  | _,_,.applyGate _ t => responseSlots t
  | _,_,.read _ t | _,_,.decap _ t => responseSlots t+1

theorem responseSlots_lower (tabs : PublicTables p) (s : Schedule p X I J) :
    responseSlots (lower tabs s) = (calls s).count .g2 + (calls s).count .decap := by
  induction s with
  | done => rfl
  | gate U t ih => exact ih
  | g1 port t ih | f port t ih => simpa [lower,calls,responseSlots,List.count_cons] using ih
  | g2 port t ih | decap port t ih =>
    simp only [lower,responseSlots,calls,List.count_cons,ih]
    split <;> split <;> (simp_all <;> omega)

theorem amended_responseSlots (b : QROM.Budget) (tabs : PublicTables p) (s : Schedule p X I J)
    (hg : (calls s).count .g1 + (calls s).count .g2 ≤ b.q) (hf : (calls s).count .f ≤ b.qF)
    (hd : (calls s).count .decap ≤ b.qD) :
    responseSlots (lower tabs s) ≤ b.totalQueries+b.qD ∧
      (calls s).count .g1 + (calls s).count .g2 + (calls s).count .f ≤ b.totalQueries := by
  rw [responseSlots_lower]
  unfold QROM.Budget.totalQueries
  omega

private theorem exposure_nonneg (pr : Ietf.Primitives) (ε : ℝ) (c : Circuit p X I J) (v : Ket X (G2Answer p) I) :
    0 ≤ exposure pr ε c v := by
  induction c with
  | done => rfl
  | applyGate U t ih => exact ih _
  | read port t ih => exact ih _
  | decap r t ih => exact add_nonneg (Real.sqrt_nonneg _) (ih _)

open private Deferred.mean_gap from SecurityProofs.Quantum.ExtractDeferralBound
open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA

/-- Sample the expansion table only once for the complete two experiments.
The operation list, public tables, initial state and event may be correlated
with it. Bad tables are charged once outside the accumulated square roots. -/
theorem mean_observed (p : Profile) (base : Ietf.Primitives) (s : Table p → Schedule p X I J)
    (tabs : Table p → PublicTables p) (v : Table p → Ket X (G2Answer p) I) (unit : ∀ T, ‖v T‖=1)
    (event : Table p → Finset (J × DB X (G2Answer p))) :
    let circuit := fun T => lower (tabs T) (s T)
    let acc := fun sim T => QROM.acceptMass (event T) (run sim (primitives p base T) (circuit T) (v T))
    |mean (tableLaw p) (acc false) - mean (tableLaw p) (acc true)| ≤
      mean (tableLaw p) (fun T => exposure (primitives p base T) (seedMass p) (circuit T) (v T)) + exceptionalBound p := by
  intro c acc
  apply (Deferred.mean_gap _ _ _).trans
  let cost := fun T => exposure (primitives p base T) (seedMass p) (c T) (v T)
  have each (T) : |acc false T-acc true T| ≤ cost T+(if Bad p base T then 1 else 0) := by
    by_cases h : Bad p base T
    · rw [if_pos h]
      have unit' (b : Bool) := (run_norm b (primitives p base T) (c T) (v T)).trans (unit T)
      have ub (b : Bool) : acc b T ≤ 1 := QROM.acceptMass_le_one _ _ (unit' b)
      have lb (b : Bool) : 0 ≤ acc b T := QROM.acceptMass_nonneg ..
      have nn : 0 ≤ cost T := exposure_nonneg ..
      exact abs_le.mpr ⟨by linarith [ub true,lb false],by linarith [ub false,lb true]⟩
    · rw [if_neg h,add_zero]
      exact observed p base T h (c T) (v T) (unit T) (event T)
  have avg := mean_mono (tableLaw p) (fun T _ => each T)
  rw [mean_add,Figure5Expansion.indicator_mean] at avg
  exact avg.trans (add_le_add_right (bad_bound p base) _)

end
end Frodo.Security.QuantumDecapInstrument.Sequence
