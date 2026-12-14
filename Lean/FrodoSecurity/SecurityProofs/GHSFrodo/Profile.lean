import SecurityProofs.GHSFrodo.Spread
import SecurityProofs.Correctness.SamplerLaw

/-! # Frodo sampler parameters for the fresh tape and the seed collision bound

A word is a uniform integer below 2^16. The sampler and reduction modulo
2^d agree with the IETF implementation. The exponent counts both error
blocks of a fresh ciphertext. For a fixed seed table this exponent applies
to the collision estimate averaged over tables, not to the seed entropy.
-/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic Spreadness
open Frodo.KEM (Profile)
open scoped ENNReal
noncomputable section

private def atWidth (p : Profile) (d : ℕ) (x : Fin 65536) : Residue d :=
  (BitVec.ofInt d (Ietf.Sample p (BitVec.ofFin x))).toFin

def profileSample (p : Profile) : Fin 65536 → Residue p.d := atWidth p p.d

def profileCap (p : Profile) : ℝ := ((2 : ℝ)^cellBits (SamplerLaw.level p))⁻¹

def profileBits (p : Profile) : ℕ := cellBits (SamplerLaw.level p) * (8 * (p.n + 8))

theorem profileSample_cap (p : Profile) (x : Residue p.d) :
    (((PMF.uniformOfFintype (Fin 65536)).map (profileSample p)) x).toReal ≤ profileCap p := by
  have width_cap (d : ℕ) (hd : width (SamplerLaw.level p) = d) (z : Residue d) :
      (((PMF.uniformOfFintype (Fin 65536)).map (atWidth p d)) z).toReal ≤
        profileCap p := by
    subst d
    have h := SamplerLaw.sample_error_law p
    rw [SamplerLaw.uniformWord, PMF.map_comp, Function.comp_def] at h
    unfold atWidth
    rw [h]
    have finite : ((2 : ℝ≥0∞)^cellBits (SamplerLaw.level p))⁻¹ ≠ ⊤ :=
      ENNReal.inv_ne_top.mpr (by positivity)
    simpa only [ENNReal.toReal_inv, ENNReal.toReal_pow, ENNReal.toReal_ofNat, profileCap] using
      ENNReal.toReal_mono finite (errorLaw_cap (SamplerLaw.level p) z)
  unfold profileSample
  exact width_cap p.d (SamplerLaw.width_eq p) x

set_option maxRecDepth 4096 in
theorem profileBits_eq (p : Profile) :
    profileBits p = match SamplerLaw.level p with
      | .l640 => 10368
      | .l976 => 15744
      | .l1344 => 10816 := by
  rcases p with ⟨l, v, g⟩
  cases l <;> simp only [profileBits, cellBits, SamplerLaw.level, Profile.n]

theorem profileCap_pow (p : Profile) :
    profileCap p ^ (8 * (p.n + 8)) = ((2 : ℝ)^profileBits p)⁻¹ := by
  rw [profileCap, profileBits, inv_pow, ← pow_mul]

theorem profile_spreadOn {M : Type} (p : Profile) (u : ℕ)
    (encode : M → Mat p.d 8 8) (decode : Mat p.d 8 8 → M) :
    GHS5.SpreadOn (scheme p.n (profileSample p) encode decode) (setup (profileSample p) p.n u)
      (((2 : ℝ)^profileBits p)⁻¹) := by
  rw [← profileCap_pow]
  exact spreadOn p.n u (profileSample p) encode decode (profileCap p) (profileSample_cap p)

end
end Frodo.Security.GHSFrodo
