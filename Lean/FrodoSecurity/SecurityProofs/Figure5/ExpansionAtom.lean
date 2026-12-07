import SecurityProofs.Correctness.HonestBytes
import SecurityProofs.Figure5.CipherAtomProfile

/-! A fresh ideal expansion row gives a first ciphertext block with the
Table 3 point-mass bound, for every fixed public matrix. -/
namespace Frodo.Security.Figure5ExpansionAtom
open Frodo Ietf AdaptiveNoise SampleBudget Spreadness HonestBytes
open scoped Classical ENNReal BigOperators
noncomputable section
set_option maxHeartbeats 1200000
set_option maxRecDepth 4000
open private tuple tuple_map enc_law blocks blocks_atom packE pair from SecurityProofs.Correctness.HonestBytes

abbrev Mat (p : KEM.Profile) := Algebraic.Mat p.d 8 p.n
abbrev A (p : KEM.Profile) := Algebraic.Mat p.d p.n p.n
abbrev R (p : KEM.Profile) := Algebraic.Residue p.d

local instance (p : KEM.Profile) : CommRing (R p) := Fin.instCommRing (2 ^ p.d)
def product (p : KEM.Profile) (s : Mat p) (a : A p) : Mat p := s * a

-- The probability laws below act on matrix entries, not the opaque Mat wrapper.
set_option allowUnsafeReducibility true in
attribute [local reducible] Algebraic.Mat

def first (p : KEM.Profile) (a : A p) (e : slots p.n .enc → R p) : Mat p :=
  fun i j => product p (fun h k => e (encS' h k)) a i j + e (encE' i j)

def firstBytes (p : KEM.Profile) (a : A p) (buf : Ietf.Bytes (2*Fintype.card (slots p.n .enc))) : Mat p :=
  first p a (fun i => (readSlots p .enc buf i : R p))

private theorem ring_cap (p : KEM.Profile) (x : R p) :
    ((signedLaw p).map (Int.castRingHom (R p))) x ≤ ((2:ℝ≥0∞)^cellBits (SamplerLaw.level p))⁻¹ := by
  obtain ⟨l,v,g⟩ := p
  cases l
  · simpa only [← FailureIntegral.noise_cast] using! (errorLaw_cap .l640 x)
  · simpa only [← FailureIntegral.noise_cast] using! (errorLaw_cap .l976 x)
  · simpa only [← FailureIntegral.noise_cast] using! (errorLaw_cap .l1344 x)

private theorem residual (p : KEM.Profile) (s b : Mat p) :
    ((blocks ((signedLaw p).map (Int.castRingHom (R p))) p.n).map (fun e => s+e)) b ≤
    ((2:ℝ≥0∞)^gamma (SamplerLaw.level p))⁻¹ := by
  let ν := (signedLaw p).map (Int.castRingHom (R p))
  have atom : ((blocks ν p.n).map (fun e : Mat p => s+e)) b = blocks ν p.n (b-s) := by
    rw [PMF.map_apply,tsum_eq_single (b-s)]
    · have e : b = s+(b-s) := by funext i j; change b i j = s i j + (b i j - s i j); abel
      exact if_pos e
    · intro x hx
      apply if_neg
      intro e
      apply hx
      funext i j
      have eq : b i j = s i j + x i j := congrFun (congrFun e i) j
      change x i j = b i j - s i j
      rw [eq]; abel
  rw [atom,blocks_atom]
  let β := ((2:ℝ≥0∞)^cellBits (SamplerLaw.level p))⁻¹
  have h : ∏ i : Fin 8, ∏ j : Fin p.n, ν ((b-s) i j) ≤ ∏ _i : Fin 8, ∏ _j : Fin p.n, β :=
    Finset.prod_le_prod' (fun i _ => Finset.prod_le_prod' (fun j _ => ring_cap p _))
  refine h.trans_eq ?_
  have ex : cellBits (SamplerLaw.level p) * p.n * 8 = gamma (SamplerLaw.level p) := by
    obtain ⟨l,v,g⟩ := p; cases l <;> norm_num [cellBits,SamplerLaw.level,KEM.Profile.n,gamma]
  simp only [Finset.prod_const,Finset.card_univ,Fintype.card_fin,β,← pow_mul,← ENNReal.inv_pow]
  rw [ex]

theorem fresh_block (p : KEM.Profile) (a : A p) (b : Mat p) :
    ((SeededEncryption.coins _).map (firstBytes p a)) b ≤ ((2:ℝ≥0∞)^gamma (SamplerLaw.level p))⁻¹ := by
  let ν := (signedLaw p).map (Int.castRingHom (R p))
  have law : (SeededEncryption.coins _).map (firstBytes p a) =
      (tuple ν p.n .enc).map (first p a) := by
    unfold firstBytes
    rw [show tuple ν p.n .enc = (tuple (signedLaw p) p.n .enc).map (fun e i => (e i : R p)) from (tuple_map (signedLaw p) (Int.castRingHom (R p)) p.n .enc).symm]
    rw [show tuple (signedLaw p) p.n .enc = _ from (ideal_buffer_law p .enc).symm]
    simp only [PMF.map_comp]; rfl
  rw [law,enc_law]
  simp only [pair,PMF.map_bind,PMF.map_comp,Function.comp_def]
  change ((blocks ν p.n).bind fun s => ((blocks ν p.n).bind fun e =>
    (blocks ν 8).map (fun e₂ => first p a (packE (s,e,e₂))))) b ≤ _
  have independent (s e : Mat p) : (blocks ν 8).map (fun e₂ => first p a (packE (s,e,e₂))) = PMF.pure (product p s a+e) := by
    change (blocks ν 8).map (Function.const _ (product p s a+e)) = _
    rw [PMF.map_const]
  simp_rw [independent]
  change ((blocks ν p.n).bind (fun (s : Mat p) => (blocks ν p.n).map (fun (e : Mat p) => product p s a+e))) b ≤ _
  rw [PMF.bind_apply]
  calc
    _ ≤ ∑' s, blocks ν p.n s * (((2:ℝ≥0∞)^gamma (SamplerLaw.level p))⁻¹) :=
      ENNReal.tsum_le_tsum fun s => mul_le_mul_left' (residual p (product p s a) b) _
    _ = _ := by rw [ENNReal.tsum_mul_right,(blocks ν p.n).tsum_coe,one_mul]

end
end Frodo.Security.Figure5ExpansionAtom
