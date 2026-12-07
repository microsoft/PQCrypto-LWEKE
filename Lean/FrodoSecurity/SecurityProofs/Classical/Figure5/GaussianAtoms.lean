import SecurityProofs.Classical.Figure5.GaussianTaylor

/-! Certified 64-bit dyadic lower masses at each integer of the Table 3
support. The proof checks the table against the exact rational integral of
the degree-63 polynomial. Both signs are covered. -/
namespace Frodo.Security.Figure5GaussianAtoms

open Frodo.KEM (Profile)
open Figure5GaussianTaylor
open scoped ENNReal

/-- The entries start at zero and are indexed by absolute value. -/
def words : Frodo.KEM.Level → List ℕ
  | .l640 => [2614378997740632734, 2454507179490931038, 2031192650259052944, 1481588371956657789, 952557707250373771, 539807683671508806, 269629070806763877, 118705065153373728, 46061793564372525, 15753421502209544, 4748583297423998, 1261537975461545, 295375894385608]
  | .l976 => [3174621801559583163, 2892582477135405549, 2188087865011571773, 1374112413057769369, 716386081293472984, 310044524529994015, 111386812050728027, 33216460293042473, 8221604458425355, 1688940415661014, 287935324947143]
  | .l1344 => [5146920845190607257, 4030688198575821841, 1935351597372954502, 569323711262715222, 102486751322125362, 11273200408985354, 756461601529503]

def word (p : Profile) (z : ℤ) : ℕ := ((words p.level)[z.natAbs]?).getD 0

def lower (p : Profile) (z : ℤ) : ℚ := (word p z : ℚ)/2^64

abbrev zAt (p : Profile) (i : SamplerLaw.Index p) :=
  SamplerLaw.signed (SamplerLaw.level p) i

set_option maxRecDepth 10000 in
set_option maxHeartbeats 0 in
private theorem checked (p : Profile) : ∀ i : SamplerLaw.Index p,
    lower p (zAt p i) ≤ bin p 31 Figure5GaussianRect.normUpper (zAt p i) := by
  suffices H : ∀ l : Frodo.KEM.Level, let q : Profile := ⟨l,.standard,.aes⟩
      ∀ i : SamplerLaw.Index q, lower q (zAt q i) ≤ bin q 31 Figure5GaussianRect.normUpper (zAt q i)
      from H p.level
  intro l; cases l <;> decide +kernel

theorem lower_le (p : Profile) (i : SamplerLaw.Index p) :
    (lower p (zAt p i):ℝ) ≤ (NoiseOWGaussian.law (NoiseOWGaussian.scale p) (zAt p i)).toReal :=
  (by exact_mod_cast checked p i : (lower p (zAt p i):ℝ) ≤
    (bin p 31 Figure5GaussianRect.normUpper (zAt p i):ℝ)).trans
    (bin_le p 31 _ Figure5GaussianRect.norm_le _)

theorem lower_pos (p : Profile) : ∀ i : SamplerLaw.Index p, 0 < lower p (zAt p i) := by
  rcases p with ⟨l,v,g⟩
  cases l <;> cases v <;> cases g <;> decide +kernel

end Frodo.Security.Figure5GaussianAtoms
