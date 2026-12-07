import SecurityProofs.Correctness.SamplerLaw

/-! What the finite-coin spreadness bound says about the actual byte-level PKE.
Both the key and the primitive implementations are fixed throughout. -/
namespace Frodo.Security.SeededEncryption
open Frodo Ietf
open scoped ENNReal Classical
noncomputable section

def bytesEquiv (n : ℕ) : (Fin n → Fin 256) ≃ Ietf.Bytes n where
  toFun v := Vector.ofFn (fun i => UInt8.ofFin (v i))
  invFun v i := (v[i.val]'i.isLt).toFin
  left_inv v := funext fun i => by simp
  right_inv v := by
    apply Vector.ext
    intro i hi
    simp

def coins (n : ℕ) : PMF (Ietf.Bytes n) :=
  (PMF.uniformOfFintype (Fin n → Fin 256)).map (bytesEquiv n)

theorem coins_atom (n : ℕ) (r : Ietf.Bytes n) : coins n r = ((2:ℝ≥0∞)^(8*n))⁻¹ := by
  unfold coins
  rw [PMF.map_apply, tsum_eq_single ((bytesEquiv n).symm r)]
  · simp only [Equiv.apply_symm_apply, if_true, PMF.uniformOfFintype_apply,
      Fintype.card_fun, Fintype.card_fin, Nat.cast_pow, Nat.cast_ofNat]
    rw [pow_mul]
    norm_num
  · intro j h
    exact if_neg fun e => h ((bytesEquiv n).injective (by simpa using e.symm))

def body {p : KEM.Profile} (h : Ietf.Primitives) (pk : Ietf.Public p)
    (m : Ietf.Bytes p.secBytes) (r : Ietf.Bytes p.seedSEBytes) :=
  let (b, c) := Ietf.encryptMatrices h pk m r
  (Ietf.Pack p b, Ietf.Pack p c)

def bodyLaw {p : KEM.Profile} (h : Ietf.Primitives) (pk : Ietf.Public p)
    (m : Ietf.Bytes p.secBytes) := (coins p.seedSEBytes).map (body h pk m)

/-- Definition 5 applied to the actual packed PKE output at the given public
key and message, including the actual seed length of the selected variant. -/
theorem largest_atom {p : KEM.Profile} (h : Ietf.Primitives) (pk : Ietf.Public p)
    (m : Ietf.Bytes p.secBytes) :
    ∃ c, ((2:ℝ≥0∞)^(8*p.seedSEBytes))⁻¹ ≤ bodyLaw h pk m c := by
  classical
  letI : Fintype (Ietf.Bytes p.seedSEBytes) := Fintype.ofEquiv _ (bytesEquiv _)
  let r := bytesEquiv p.seedSEBytes (fun _ => 0)
  refine ⟨body h pk m r, ?_⟩
  rw [← coins_atom _ r]
  exact Spreadness.atom_le_image (coins _) (body h pk m) r

/-- In particular, deterministic AES/SHAKE from the byte specification does
not satisfy the published independent-coefficient exponents, for all 12 profiles. -/
theorem fixed_primitives_exceed_spread (p : KEM.Profile) (pk : Ietf.Public p)
    (m : Ietf.Bytes p.secBytes) :
    ∃ c, ((2:ℝ≥0∞)^(Spreadness.gamma (SamplerLaw.level p)))⁻¹ <
      bodyLaw Ietf.fipsPrimitives pk m c := by
  have h : 8 * p.seedSEBytes < Spreadness.gamma (SamplerLaw.level p) := by
    rcases p with ⟨l,v,g⟩
    cases l <;> cases v <;> cases g <;> decide
  have lt : (2:ℝ≥0∞)^(8*p.seedSEBytes) < 2^(Spreadness.gamma (SamplerLaw.level p)) := by
    exact_mod_cast Nat.pow_lt_pow_right (by decide : 1 < 2) h
  obtain ⟨c,hc⟩ := largest_atom Ietf.fipsPrimitives pk m
  exact ⟨c, (ENNReal.inv_lt_inv.mpr lt).trans_le hc⟩

end
end Frodo.Security.SeededEncryption
