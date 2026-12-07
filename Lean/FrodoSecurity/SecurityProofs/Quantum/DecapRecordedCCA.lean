import SecurityProofs.Quantum.DecapUniform
import SecurityProofs.Quantum.DecapSequenceGrowthBound
import SecurityProofs.Quantum.DecapXorReply

/-! Explicit multi-request comparison for the two recorded single-key
experiments. The same ideal expansion table and G₂ function serve all
requests. The failure rate is averaged before the square root. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo QuantumExtract QuantumPuncture Figure5Profile
open Figure5Expansion Figure5ExpansionAtom Figure5MixtureSecurity ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 1500000
set_option linter.unusedSectionVars false
variable {X : Type} [LinearOrder X] [Fintype X] {I J : Wires} {p : Profile}

theorem requestCount_lower (tabs : PublicTables p) (s : Schedule p X I J) :
    Growth.requestCount (lower tabs s) = (calls s).count .decap := by
  induction s with
  | done => rfl
  | gate U t ih => exact ih
  | g1 port t ih | g2 port t ih | f port t ih | decap port t ih =>
    simp [lower,Growth.requestCount,calls,List.count_cons,ih]

def recordedLoss (p : Profile) (q d : ℕ) (δ : ℝ) : ℝ :=
  (d:ℝ) * Real.sqrt (2*(2*seedMass p + 2*(2*(q:ℝ)+1)^2*δ)) + exceptionalBound p

theorem recordedLoss_mono (p : Profile) (q d : ℕ) {δ δ' : ℝ} (h : δ ≤ δ') :
    recordedLoss p q d δ ≤ recordedLoss p q d δ' := by
  unfold recordedLoss
  gcongr

/-- Each schedule may be chosen after freezing a shared expansion table.
All genuine requests use the same honest key and the shared F. Both games
retain their extraction records and answer registers. -/
theorem recorded_cca_bound (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (b : QROM.Budget) (s : Table p → Schedule p X I J) (tabs : Table p → PublicTables p)
    (key : ∀ T, Growth.honest p base T a sk (lower (tabs T) (s T)))
    (hg : ∀ T, (calls (s T)).count .g1 + (calls (s T)).count .g2 ≤ b.q)
    (hf : ∀ T, (calls (s T)).count .f ≤ b.qF) (hd : ∀ T, (calls (s T)).count .decap ≤ b.qD)
    (ψ : Table p → State I) (unit : ∀ T, ‖ψ T‖=1)
    (event : Table p → Finset (J × DB X (G2Answer p))) :
    let c := fun T => lower (tabs T) (s T)
    let acc := fun sim T => QROM.acceptMass (event T)
      (run sim (primitives p base T) (c T) (uniformTable (ψ T)))
    |mean (tableLaw p) (acc false) - mean (tableLaw p) (acc true)| ≤
      recordedLoss p (b.totalQueries+b.qD) b.qD (tableFailureMass p).toReal := by
  intro c acc
  let q := b.totalQueries+b.qD
  let v := fun T => uniformTable (X:=X) (Y:=G2Answer p) (ψ T)
  have hv (T) : ‖v T‖=1 := (uniform_norm _).trans (unit T)
  have each (T) := Growth.exposure_bound p base T a sk (c T) (key T) q b.qD
    (amended_responseSlots b (tabs T) (s T) (hg T) (hf T) (hd T)).1
    ((requestCount_lower (tabs T) (s T)).trans_le (hd T)) (v T) (hv T) (uniform_clean _ _)
  exact (mean_observed p base s tabs v hv event).trans
    (add_le_add_left ((mean_mono (tableLaw p) (fun T _ => each T)).trans (mean_sqrt_rate p sk q b.qD)) _)


/-- Specialize the failure term to the verified Appendix B exponent of
the selected Frodo profile. -/
theorem recorded_cca_table4 (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (b : QROM.Budget) (s : Table p → Schedule p X I J) (tabs : Table p → PublicTables p)
    (key : ∀ T, Growth.honest p base T a sk (lower (tabs T) (s T)))
    (hg : ∀ T, (calls (s T)).count .g1 + (calls (s T)).count .g2 ≤ b.q)
    (hf : ∀ T, (calls (s T)).count .f ≤ b.qF) (hd : ∀ T, (calls (s T)).count .decap ≤ b.qD)
    (ψ : Table p → State I) (unit : ∀ T, ‖ψ T‖=1)
    (event : Table p → Finset (J × DB X (G2Answer p))) :
    let c := fun T => lower (tabs T) (s T)
    let acc := fun sim T => QROM.acceptMass (event T)
      (run sim (primitives p base T) (c T) (uniformTable (ψ T)))
    |mean (tableLaw p) (acc false) - mean (tableLaw p) (acc true)| ≤
      recordedLoss p (b.totalQueries+b.qD) b.qD ((2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10)) :=
  (recorded_cca_bound p base a sk b s tabs key hg hf hd ψ unit event).trans
    (recordedLoss_mono p _ _ (tableFailureMass_lt p).le)

end
end Frodo.Security.QuantumDecapInstrument.Sequence
