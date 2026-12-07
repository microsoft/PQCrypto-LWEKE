import SecurityProofs.Classical.Figure5.FreshBridge
import SecurityProofs.Classical.Figure5.GaussianDivergence

/-! Single-challenge Rényi divergence substitution applied strictly to the
challenger's two fresh noise rows (1 key row + 1 encryption row = 32n + 64
coefficients), keeping any auxiliary simulator noise table fixed at the exact
finite Table 3 distribution `signedLaw p`. -/
namespace Frodo.Security.Figure5ChallengeRenyi
open Frodo Ietf Games OracleComp Figure5Profile AdaptiveNoise USimulation SampleBudget
open Figure5CoeffRecovery (ListProg recover transfer rawSuccess)
open Figure5FreshPKE (atRows freshBranch indBranch tester)
open Figure5FreshIND (branchLaw)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

private def splitTape (k e : ℕ) : (Fin (k + e) → ℤ) ≃ (Fin k → ℤ) × (Fin e → ℤ) where
  toFun t := (fun i => t (Fin.castAdd e i), fun j => t (Fin.natAdd k j))
  invFun p i := if h : i.val < k then p.1 ⟨i.val, h⟩ else p.2 ⟨i.val - k, by omega⟩
  left_inv t := by
    funext ⟨i, hi⟩
    by_cases h : i < k
    · simp [h, Fin.castAdd]
    · simp only [dif_neg h, Fin.natAdd]
      congr 1; apply Fin.ext; dsimp; omega
  right_inv p := by
    rcases p with ⟨a, b⟩
    apply Prod.ext
    · funext ⟨i, hi⟩; simp [Fin.castAdd, hi]
    · funext ⟨j, hj⟩
      have h : ¬ (k + j < k) := by omega
      simp only [Fin.natAdd, dif_neg h]
      congr 1; apply Fin.ext; dsimp; omega

private theorem tapeMass_split (k e : ℕ) (μ : ℤ → ℝ) (t : Fin (k + e) → ℤ) :
    Renyi.tapeMass (k + e) μ t =
      Renyi.tapeMass k μ (splitTape k e t).1 * Renyi.tapeMass e μ (splitTape k e t).2 := by
  unfold Renyi.tapeMass splitTape
  simpa using Fin.prod_univ_add (fun i => μ (t i))

private theorem blockLaw_bind_toReal {X : Type} (p : Profile) (μ : PMF ℤ)
    (K : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → PMF X) (v : X) :
    let k := Fintype.card (slots p.n .key)
    let e := Fintype.card (slots p.n .enc)
    (((NoiseFull.blockLaw (slots p.n) μ .key).bind fun x =>
      (NoiseFull.blockLaw (slots p.n) μ .enc).bind fun y => K x y) v).toReal =
    ∑' t : Fin (k + e) → ℤ,
      Renyi.tapeMass (k + e) (mass μ) t *
        (K (asSlots (slots p.n) .key (splitTape k e t).1)
           (asSlots (slots p.n) .enc (splitTape k e t).2) v).toReal := by
  intro k e
  let f : (Fin k → ℤ) → (Fin e → ℤ) → ℝ := fun a b =>
    (K (asSlots (slots p.n) .key a) (asSlots (slots p.n) .enc b) v).toReal
  have inner (a : Fin k → ℤ) :
      (((NoiseFull.blockLaw (slots p.n) μ .enc).bind fun y =>
        K (asSlots (slots p.n) .key a) y) v).toReal =
      ∑' b : Fin e → ℤ, Renyi.tapeMass e (mass μ) b * f a b := by
    simp only [NoiseFull.blockLaw, PMF.bind_map, Function.comp_def, PMF.bind_apply]
    rw [ENNReal.tsum_toReal_eq (fun b =>
      ENNReal.mul_ne_top ((Hybrid.inds e (fun _ => μ)).apply_ne_top b)
        ((K _ _).apply_ne_top v))]
    simp only [ENNReal.toReal_mul, Hybrid.inds_apply, ENNReal.toReal_prod, Renyi.tapeMass, mass, f]
  have outer :
      (((NoiseFull.blockLaw (slots p.n) μ .key).bind fun x =>
        (NoiseFull.blockLaw (slots p.n) μ .enc).bind fun y => K x y) v).toReal =
      ∑' a : Fin k → ℤ, Renyi.tapeMass k (mass μ) a *
        ∑' b : Fin e → ℤ, Renyi.tapeMass e (mass μ) b * f a b := by
    conv_lhs => rw [NoiseFull.blockLaw, PMF.bind_map, PMF.bind_apply]
    simp only [Function.comp_def]
    rw [ENNReal.tsum_toReal_eq (fun a =>
      ENNReal.mul_ne_top ((Hybrid.inds k (fun _ => μ)).apply_ne_top a)
        (((NoiseFull.blockLaw (slots p.n) μ .enc).bind _).apply_ne_top v))]
    apply tsum_congr; intro a
    rw [ENNReal.toReal_mul, inner a]
    simp only [Hybrid.inds_apply, ENNReal.toReal_prod, Renyi.tapeMass, mass]
  rw [outer]
  have sum_pair :
      Summable (fun ab : (Fin k → ℤ) × (Fin e → ℤ) =>
        (Renyi.tapeMass k (mass μ) ab.1 * Renyi.tapeMass e (mass μ) ab.2) * f ab.1 ab.2) := by
    have hsum := Renyi.summable_tape_win (k + e) (mass μ) (fun _ => ENNReal.toReal_nonneg)
      (mass_sum μ) (fun t => f (splitTape k e t).1 (splitTape k e t).2)
      (fun _ => ENNReal.toReal_nonneg)
      (fun t => by simpa using ENNReal.toReal_mono (by simp) ((K _ _).coe_le_one v))
    have hcomp := (splitTape k e).symm.summable_iff.mpr hsum
    refine hcomp.congr fun ab => ?_
    simp only [Function.comp_def, tapeMass_split, Equiv.apply_symm_apply]
  have hprod := (splitTape k e).tsum_eq (fun ab : (Fin k → ℤ) × (Fin e → ℤ) =>
    (Renyi.tapeMass k (mass μ) ab.1 * Renyi.tapeMass e (mass μ) ab.2) * f ab.1 ab.2)
  have htsum : (∑' a : Fin k → ℤ, Renyi.tapeMass k (mass μ) a *
      ∑' b : Fin e → ℤ, Renyi.tapeMass e (mass μ) b * f a b) =
      ∑' ab : (Fin k → ℤ) × (Fin e → ℤ),
        (Renyi.tapeMass k (mass μ) ab.1 * Renyi.tapeMass e (mass μ) ab.2) * f ab.1 ab.2 := by
    rw [sum_pair.tsum_prod' (fun a => sum_pair.comp_injective (Prod.mk_right_injective a))]
    apply tsum_congr; intro a
    rw [← tsum_mul_left]
    apply tsum_congr; intro b; ring
  rw [htsum, ← hprod]
  apply tsum_congr; intro t
  rw [tapeMass_split]

/-- Rényi substitution on a single independent `(key, enc)` noise pair
(`32n + 64` iid draws) for any `[0, 1]`-valued conditional success kernel.
Used in both classical Theorem 1 and quantum Theorem 2→3 reductions. -/
theorem challenge_renyi (p : Profile)
    (win : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → ℝ)
    (hw : ∀ x y, 0 ≤ win x y) (hw1 : ∀ x y, win x y ≤ 1) :
    let P := signedLaw p
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let k := Fintype.card (slots p.n .key)
    let e := Fintype.card (slots p.n .enc)
    (∑' t : Fin (k + e) → ℤ,
      Renyi.tapeMass (k + e) (mass P) t *
        win (asSlots (slots p.n) .key (splitTape k e t).1)
            (asSlots (slots p.n) .enc (splitTape k e t).2)) ≤
    transfer p 1 1
      (∑' t : Fin (k + e) → ℤ,
        Renyi.tapeMass (k + e) (mass Q) t *
          win (asSlots (slots p.n) .key (splitTape k e t).1)
              (asSlots (slots p.n) .enc (splitTape k e t).2)) := by
  intro P Q k e
  have hcard : k + e = 1 * (16 * p.n) + 1 * (16 * p.n + 64) := by
    dsimp only [k, e]
    rw [(slot_counts p.n).1, (slot_counts p.n).2, one_mul, one_mul]
  unfold transfer
  rw [← hcard]
  exact Renyi.lemma3 (k + e) (mass P) (mass Q) (NoiseOWGaussian.order p)
    (NoiseOWGaussian.order_gt_one p)
    (fun _ => ENNReal.toReal_nonneg) (fun _ => ENNReal.toReal_nonneg)
    (mass_sum P) (mass_sum Q)
    (fun x hx => False.elim ((NoiseOWGaussian.mass_pos _ (NoiseOWGaussian.scale_pos p) x).ne' hx))
    (NoiseOWGaussian.moment_summable p _ _ (NoiseOWGaussian.order_gt_one p))
    (fun t => win (asSlots (slots p.n) .key (splitTape k e t).1)
                  (asSlots (slots p.n) .enc (splitTape k e t).2))
    (fun t => hw _ _) (fun t => hw1 _ _)

/-- Rényi substitution on a PMF-valued single-challenge experiment with
independent `(key, enc)` noise draws (`s = 32n + 64`). -/
theorem block_bind_renyi {X : Type} (p : Profile)
    (K : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → PMF X) (v : X) :
    let P := signedLaw p
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    (((NoiseFull.blockLaw (slots p.n) P .key).bind fun x =>
      (NoiseFull.blockLaw (slots p.n) P .enc).bind fun y => K x y) v).toReal ≤
    transfer p 1 1
      ((((NoiseFull.blockLaw (slots p.n) Q .key).bind fun x =>
        (NoiseFull.blockLaw (slots p.n) Q .enc).bind fun y => K x y) v).toReal) := by
  intro P Q
  rw [blockLaw_bind_toReal p P K v, blockLaw_bind_toReal p Q K v]
  exact challenge_renyi p (fun x y => (K x y v).toReal)
    (fun _ _ => ENNReal.toReal_nonneg)
    (fun x y => by simpa using ENNReal.toReal_mono (by simp) ((K x y).coe_le_one v))

/-- Fresh challenge branch where the challenger's `(key, enc)` noise uses
`μ_chal` while the list simulator's independent table uses `μ_table`. -/
def mixedBranch (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : ListProg p) (b : Bool) : PMF (Option Bool) :=
  (NoiseFull.blockLaw (slots p.n) μ_chal .key).bind fun x =>
  (NoiseFull.blockLaw (slots p.n) μ_chal .enc).bind fun y =>
  (NoiseFull.profileLaw p μ_table).bind fun T =>
    (evalDist (atRows p base g B b x y T)).run

theorem mixedBranch_diag (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : ListProg p) (b : Bool) :
    mixedBranch p base μ μ g B b = freshBranch p base μ g B b := rfl

open private Figure5FreshPKE.atRows_eval Figure5FreshPKE.rotate
  Figure5FreshPKE.fixed_dummy Figure5FreshPKE.bind_bounded
  from SecurityProofs.Figure5.FreshPKEGame

theorem mixed_eq_ind (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : ListProg p) (b : Bool) :
    mixedBranch p base μ_chal μ_table g B b =
      (indBranch p base μ_chal (tester p μ_table g B) b).map some := by
  simp only [mixedBranch, Figure5FreshPKE.atRows_eval, indBranch, Figure5FreshPKE.keygen,
    Figure5FreshPKE.encrypt, tester, PMF.bind_bind, PMF.bind_map,
    PMF.map_bind, PMF.map_comp, Function.comp_def, ← NoiseFull.profile_game]
  let K := NoiseFull.blockLaw (slots p.n) μ_chal .key
  let E := NoiseFull.blockLaw (slots p.n) μ_chal .enc
  let T := NoiseFull.profileLaw p μ_table
  let Z := PMF.uniformOfFintype (Bytes 16)
  let M := PMF.uniformOfFintype (Field p)
  rw [PMF.bind_comm Z K]
  apply congrArg K.bind; funext x
  rw [Figure5FreshPKE.rotate E T Z]
  apply congrArg Z.bind; funext z
  exact Figure5FreshPKE.rotate E T M _

theorem mixed_dummy (p : Profile) (base : Primitives) (μ_chal μ_table : PMF ℤ)
    (g : ℕ) (B : ListProg p) :
    ((mixedBranch p base μ_chal μ_table g B false) (some true)).toReal ≤
      (g : ℝ) / (2 : ℝ)^(8 * p.secBytes) := by
  unfold mixedBranch
  apply Figure5FreshPKE.bind_bounded _ _ _ _ (by positivity); intro x
  apply Figure5FreshPKE.bind_bounded _ _ _ _ (by positivity); intro y
  apply Figure5FreshPKE.bind_bounded _ _ _ _ (by positivity)
  exact Figure5FreshPKE.fixed_dummy p base g B x y

/-- Decouple the challenger's `(key, enc)` noise rows from the shared Table 3
table FIRST (placing `(k + e) / 2^{8·seedSEBytes}` linearly outside Rényi),
then apply Rényi ONLY to those `32n + 64` challenger coordinates (`transfer p 1 1`)
while keeping the tester's table at exact finite Table 3 `signedLaw p`. -/
theorem raw_to_mixed_branch (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    let P := signedLaw p
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    rawSuccess p base g B ≤
      transfer p 1 1 (((mixedBranch p base Q P g B true) (some true)).toReal) +
        ((k : ℝ) + e) / (2 : ℝ)^(8 * p.seedSEBytes) := by
  intro P Q
  have hraw : rawSuccess p base g B =
      ((NoiseMixture.mixture (NoiseFull.profileLaw p P)
        (fun T => NoiseTape.fixed T (recover p base g B))) (some true)).toReal := by
    unfold rawSuccess NoiseMixture.mixture
    rw [← Figure5Expansion.signed_table_law p, PMF.bind_map]
    rfl
  have hrec := Figure5FreshIND.shared_recover_le_true p base g B P
  have hgap := (abs_le.mp (Figure5FreshBridge.branch_gap p base P g B true k e hk he)).2
  have hren := block_bind_renyi p
    (fun x y => (NoiseFull.profileLaw p P).bind fun T =>
      (evalDist (atRows p base g B true x y T)).run) (some true)
  change ((freshBranch p base P g B true) (some true)).toReal ≤
    transfer p 1 1 (((mixedBranch p base Q P g B true) (some true)).toReal) at hren
  rw [hraw]
  linarith only [hrec, hgap, hren]

end
end Frodo.Security.Figure5ChallengeRenyi
