import SecurityProofs.Figure5.ExpansionPrimitives
import SecurityProofs.AppendixC.NoiseFullProduct
import SecurityProofs.Correctness.HonestBytes

/-! A frozen ideal SHAKE expansion prefix at every tagged seed address.
The two honest byte reads, including their IETF sampling and decoding, have
the certified Table 4 noise law. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf AdaptiveNoise FailureLaw HonestBytes SampleBudget Spreadness
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
open private NoiseFull.sample NoiseFull.sample_swap from SecurityProofs.AppendixC.NoiseFullProduct
open private HonestBytes.tuple from SecurityProofs.Correctness.HonestBytes
variable {X : Type}

private abbrev Address (p : Profile) := Domain × Bytes p.seedSEBytes
private abbrev FlatTable (p : Profile) := (a : Address p) → Row p a.1

private def byteLaw (p : Profile) (a : Address p) : PMF (Row p a.1) :=
  SeededEncryption.coins (2 * Fintype.card (slots p.n a.1))

private def flatLaw (p : Profile) : PMF (FlatTable p) :=
  NoiseFull.sample (byteLaw p) (fun _ => Vector.replicate _ 0) (Finset.univ : Finset (Address p)).toList

/-- A byte table drawn once and reused by every keygen, encapsulation,
decapsulation and observer. The underlying SHAKE addresses are injective
encodings of these tagged coordinates by `AdaptiveNoise.address_injective`. -/
def tableLaw (p : Profile) : PMF (Table p) := (flatLaw p).map (fun t d s => t (d,s))

private theorem swap_row (p : Profile) (a : Address p) (k : FlatTable p → Row p a.1 → PMF X) :
    (flatLaw p).bind (fun t => k t (t a)) =
      (byteLaw p a).bind fun z => (flatLaw p).bind fun t => k (Function.update t a z) z := by
  unfold flatLaw
  apply NoiseFull.sample_swap
  simp

theorem row_law (p : Profile) (d : Domain) (s : Bytes p.seedSEBytes)
    (f : Row p d → X) :
    (tableLaw p).map (fun T => f (T d s)) = (SeededEncryption.coins _).map f := by
  rw [tableLaw,PMF.map_comp]
  exact (swap_row p (d,s) (fun _ z => PMF.pure (f z))).trans (by simp [byteLaw]; rfl)

private theorem flat_two (p : Profile) (a b : Address p) (ne : a ≠ b)
    (f : Row p a.1 → Row p b.1 → X) :
    (flatLaw p).map (fun t => f (t a) (t b)) = mix f (byteLaw p a) (byteLaw p b) := by
  apply (swap_row p a (fun t z => PMF.pure (f z (t b)))).trans
  simp only [Function.update_of_ne ne.symm,mix]
  apply congrArg (byteLaw p a).bind
  funext x
  exact (swap_row p b (fun _ y => PMF.pure (f x y))).trans (by simp; rfl)

/-- Independent uniform buffers at any two distinct physical addresses,
including calls to the same hash domain at distinct seeds. -/
theorem distinct_rows (p : Profile) (d e : Domain) (s t : Bytes p.seedSEBytes)
    (ne : (d,s) ≠ (e,t)) (f : Row p d → Row p e → X) :
    (tableLaw p).map (fun T => f (T d s) (T e t)) =
      mix f (SeededEncryption.coins _) (SeededEncryption.coins _) := by
  rw [tableLaw,PMF.map_comp]
  exact flat_two p (d,s) (e,t) ne f

/-- The key and two distinct encryption rows can be exposed jointly, without
conditioning away the generated key or assuming independence of reuses. -/
theorem three_rows (p : Profile) (d e v : Domain) (s t z : Bytes p.seedSEBytes)
    (h₁₂ : (d,s) ≠ (e,t)) (h₁₃ : (d,s) ≠ (v,z)) (h₂₃ : (e,t) ≠ (v,z))
    (f : Row p d → Row p e → Row p v → X) :
    (tableLaw p).map (fun T => f (T d s) (T e t) (T v z)) =
      (SeededEncryption.coins _).bind fun x => (SeededEncryption.coins _).bind fun y =>
        (SeededEncryption.coins _).map (f x y) := by
  rw [tableLaw,PMF.map_comp]
  apply (swap_row p (d,s) (fun T a => PMF.pure (f a (T (e,t)) (T (v,z))))).trans
  simp only [Function.update_of_ne h₁₂.symm,Function.update_of_ne h₁₃.symm]
  apply congrArg (byteLaw p (d,s)).bind
  funext x
  exact flat_two _ _ _ h₂₃ (f x)

/-- Read and sample the actual little-endian pairs in the two SHAKE
buffers. Key and encryption seeds may be identical. -/
theorem signed_rows (p : Profile) (sk se : Bytes p.seedSEBytes)
    (f : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → X) :
    (tableLaw p).map (fun T => f (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se))) =
      byteTree p (queries p sk se f) ∅ := by
  rw [distinct_rows p .key .enc sk se (by simp) (fun a b => f (readSlots p .key a) (readSlots p .enc b)),
    two_buffers]
  unfold HonestBytes.tuple
  rw [← ideal_buffer_law p .key,← ideal_buffer_law p .enc]
  simp only [mix,PMF.bind_map,PMF.map_comp,Function.comp_def]

private local instance ringEltCommRing (l : Level) : CommRing (RingElt l) :=
  Fin.instCommRing (2 ^ width l)

theorem combined_law (p : Profile) (sk se : Bytes p.seedSEBytes) :
    (tableLaw p).map (fun T => combined p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se))) =
      law (errorLaw (SamplerLaw.level p)) (dimension (SamplerLaw.level p)) :=
  (signed_rows p sk se (combined p)).trans (HonestBytes.combined_law p sk se)

/-- The measure of Appendix B's zero-message decoding failure event.
It does not depend on any seed value or on the public-matrix generator. -/
def tableFailureMass (p : Profile) : ℝ≥0∞ :=
  let l := SamplerLaw.level p
  (law (errorLaw l) (dimension l)).toOuterMeasure {a | ∃ i j,
    Decoding.dc (matrixWidth p) (symbolBits p) ((a i j).val : ℤ) ≠ 0}

theorem bad_mass (p : Profile) (sk se : Bytes p.seedSEBytes) :
    ((tableLaw p).map (fun T => decide (∃ i j,
      Decoding.dc (matrixWidth p) (symbolBits p)
        (((combined p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se))) i j).val : ℤ) ≠ 0))) true =
      tableFailureMass p := by
  let bad := fun a : Square (RingElt (SamplerLaw.level p)) =>
    decide (∃ i j, Decoding.dc (matrixWidth p) (symbolBits p) ((a i j).val : ℤ) ≠ 0)
  change ((tableLaw p).map (bad ∘ (fun T => combined p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se))))) true = _
  rw [← PMF.map_comp,combined_law,← PMF.toOuterMeasure_apply_singleton,PMF.toOuterMeasure_map_apply]
  apply congrArg _
  ext a
  simp [bad]

theorem tableFailureMass_lt (p : Profile) :
    (tableFailureMass p).toReal < (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) := by
  simpa [tableFailureMass,matrixWidth,symbolBits,Decoding.ec] using
    FailureBounds.every_profile_strict p (fun _ _ => (0:ℤ))

theorem bad_law (p : Profile) (sk se : Bytes p.seedSEBytes) :
    (((tableLaw p).map (fun T => decide (∃ i j,
      Decoding.dc (matrixWidth p) (symbolBits p)
        (((combined p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se))) i j).val : ℤ) ≠ 0))) true).toReal <
      (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) := by
  rw [bad_mass]; exact tableFailureMass_lt p

end
end Frodo.Security.Figure5Expansion
