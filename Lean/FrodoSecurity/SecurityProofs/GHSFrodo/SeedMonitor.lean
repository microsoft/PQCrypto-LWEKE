import SecurityProofs.GHSFrodo.QueryPlan
import SecurityProofs.GHSFrodo.Schedule
import SecurityProofs.GHSFrodo.SeedOracle

/-! Public schedules and the resource hypothesis. A single certificate
for one pass of the unamplified monitor covers every readout. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind GHS5
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 8000
set_option maxHeartbeats 250000
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false
set_option pp.maxSteps 450

attribute [local instance 2000] Classical.typeDecidableEq
variable {Z J PK M S R C K X V : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (PK × M × S)]

def onePass
    (enc : (X → V) → Public.Encrypt PK M R C)
    (E : ∀ T, Online.Adversary Z J S K (enc T)) (b : ℕ) : Prop :=
  ∀ pk m ct s w, Reprogram.Witness (fun T => (E T).serial.simulation pk s w ct) m b

theorem onePass.mixed
    (enc : (X → V) → Public.Encrypt PK M R C)
    (E : ∀ T, Online.Adversary Z J S K (enc T)) (b : ℕ)
    (access : onePass enc E b) (mode : Public.Mode) :
    ∀ st ct, Reprogram.Mixed
      (fun T => Hybrid.win (((E T).reduction (E T).serial mode).guess st ct))
      (Reprogram.budget 0 b mode) := by
  intro st ct
  exact Reprogram.guess_from_plan (fun T => (E T).serial.simulation)
    (PMF.uniformOfFintype (Serial.Coins J PK M C S K))
    b mode st ct (access st.1 st.2 ct)

end
end Frodo.Security.GHSFrodo
