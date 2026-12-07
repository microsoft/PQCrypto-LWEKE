import SecurityProofs.Classical.Figure5.FreshMatrixAES

/-! At the target AES seed, the ideal permutation supplies uniform counter
outputs conditioned on injectivity. Decoding preserves domination by the
unconditional matrix law with the exact distinct-output probability. -/
namespace Frodo.Security.Figure5AESCondition
open Frodo Algebraic AESMatrix DeferredSampling
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
open private AESMatrix.cardinal AESMatrix.goodEquiv AESMatrix.push_mean from SecurityProofs.Shared.AESMatrix
set_option maxRecDepth 6000
set_option maxHeartbeats 900000

/-- Probability that a uniform iid array of counter outputs is injective. -/
def rho (p : Profile) : ℝ := 1 - AESMatrix.loss (2^128) (AESMatrix.calls p)

private theorem rho_cards (p : Profile) :
    rho p = (Fintype.card (Slots p ↪ Block) : ℝ) / (Fintype.card (Slots p → Block) : ℝ) := by
  have slots : Fintype.card (Slots p) = calls p := by simp [Slots,calls]
  have fc : Fintype.card (Slots p → Block) = (2^128)^(calls p) := by
    rw [Fintype.card_fun,AESMatrix.cardinal,slots]
  have ec : Fintype.card (Slots p ↪ Block) = (2^128).descFactorial (calls p) := by
    rw [Fintype.card_embedding_eq,AESMatrix.cardinal,slots]
  simp only [rho,loss,sub_sub_cancel,ec,fc,Nat.cast_pow]

theorem rho_pos (p : Profile) : 0 < rho p := by
  letI : Nonempty (Slots p ↪ Block) := ⟨⟨address p,address_injective p⟩⟩
  rw [rho_cards]
  positivity

theorem rho_le_one (p : Profile) : rho p ≤ 1 := by
  rw [rho_cards,div_le_one (by positivity)]
  exact_mod_cast Fintype.card_le_of_injective (fun e : Slots p ↪ Block => (e : Slots p → Block))
    (fun _ _ h => DFunLike.coe_injective h)

theorem one_sub_rho_le (p : Profile) : 1 - rho p ≤ Figure5FreshMatrixAES.birthday p := by
  simpa only [rho,sub_sub_cancel,Figure5FreshMatrixAES.birthday] using gen_birthday p

private theorem restricted_mean {I B : Type} [Fintype I] [Fintype B] [DecidableEq I] [DecidableEq B]
    [Nonempty B] (u : I ↪ B) (U : (I → B) → ℝ) :
    ((Fintype.card (I ↪ B):ℝ) / Fintype.card (I → B)) *
        mean (fun σ : Equiv.Perm B => U (fun i => σ (u i))) =
      mean (fun t : I → B => if Function.Injective t then U t else 0) := by
  let G := {t : I → B // Function.Injective t}
  let H := {t : I → B // ¬Function.Injective t}
  let E := Equiv.sumCompl (fun t : I → B => Function.Injective t)
  letI : Nonempty (I ↪ B) := ⟨u⟩
  let g := fun v : G => U v.1
  have eq : mean (fun e : I ↪ B => U e) = mean g := DeferredSampling.mean_reindex AESMatrix.goodEquiv g
  have gc : Fintype.card (I ↪ B) = Fintype.card G := Fintype.card_congr AESMatrix.goodEquiv
  have gp : (0:ℝ) < Fintype.card G := by rw [←gc]; positivity
  have split : (∑ t, if Function.Injective t then U t else 0) = ∑ v, g v := by
    rw [← E.sum_comp (fun t => if Function.Injective t then U t else 0),Fintype.sum_sum_type]
    change (∑ x : G, if Function.Injective x.1 then U x.1 else 0) +
      (∑ x : H, if Function.Injective x.1 then U x.1 else 0) = _
    simp only [if_pos (Subtype.property (_ : G)),if_neg (Subtype.property (_ : H)),Finset.sum_const_zero,add_zero,g]
  rw [permutation_mean u,eq,gc]
  unfold mean
  rw [split]
  calc
    _ = ((∑ v, g v) / (Fintype.card (I → B):ℝ)) * ((Fintype.card G:ℝ) / Fintype.card G) := by ring
    _ = _ := by rw [div_self gp.ne',mul_one]

/-- Equality before discarding bits in the matrix decoder. It holds even
for signed real tests. Normalizing the restricted iid expectation by rho
gives the complete permutation transcript law. -/
theorem conditioned (p : Profile) (U : (Slots p → Block) → ℝ) :
    rho p * mean (fun σ : Equiv.Perm Block => U (fun i => σ (address p i))) =
      mean (fun t : Slots p → Block => if Function.Injective t then U t else 0) := by
  rw [rho_cards]
  simpa only [Function.Embedding.coeFn_mk] using restricted_mean (I:=Slots p) (B:=Block) ⟨address p,address_injective p⟩ U

def rowLaw (p : Profile) (s : Block) : PMF (Mat p.d p.n p.n) :=
  Figure5FreshMatrixAES.idealPermutation.map (fun σ : Equiv.Perm Block => AESMatrix.expanded p s σ)

theorem rowLaw_eq (p : Profile) (method : p.generator = .aes) (s t : Block) :
    rowLaw p s = rowLaw p t := by
  simp only [rowLaw,gen_blocks p method]

private theorem atom {A B : Type} [Fintype A] [Nonempty A] [Fintype B] [DecidableEq B] (f : A → B) (b : B) :
    (((PMF.uniformOfFintype A).map f) b).toReal = mean (fun a => if f a = b then 1 else 0) := by
  have h := AESMatrix.push_mean f (fun x => if x=b then 1 else 0)
  simpa only [mul_ite,mul_one,mul_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true] using h

theorem conditioned_atom (p : Profile) (method : p.generator = .aes) (s : Block) (a : Mat p.d p.n p.n) :
    rho p * (rowLaw p s a).toReal =
      mean (fun t : Slots p → Block => if Function.Injective t ∧ decode p t = a then (1:ℝ) else 0) := by
  let U := fun t : Slots p → Block => if decode p t = a then (1:ℝ) else 0
  rw [rowLaw,Figure5FreshMatrixAES.idealPermutation,atom]
  simp only [gen_blocks p method]
  apply (conditioned p U).trans
  apply congrArg mean
  funext t
  by_cases inj : Function.Injective t <;> simp only [U,inj,true_and,false_and,if_true,if_false]

theorem density (p : Profile) (method : p.generator = .aes) (s : Block) (a : Mat p.d p.n p.n) :
    rho p * (rowLaw p s a).toReal ≤ (PKE.drawA p.d p.n a).toReal := by
  let U := fun t : Slots p → Block => if decode p t = a then (1:ℝ) else 0
  have h := conditioned p U
  rw [rowLaw,Figure5FreshMatrixAES.idealPermutation,atom,←iid_matrix p,atom]
  simp only [gen_blocks p method]
  change rho p * mean (fun σ : Equiv.Perm Block => U (fun i => σ (address p i))) ≤ mean U
  rw [h]
  apply mean_le
  intro t
  by_cases h : Function.Injective t
  · simp only [h,if_true,le_refl]
  · rw [if_neg h]
    dsimp only [U]
    split <;> norm_num

def rhoE (p : Profile) : ℝ≥0∞ := ENNReal.ofReal (rho p)

theorem rhoE_le_one (p : Profile) : rhoE p ≤ 1 := by
  simpa only [rhoE,←ENNReal.ofReal_one] using ENNReal.ofReal_le_ofReal (rho_le_one p)

@[simp] theorem rhoE_toReal (p : Profile) : (rhoE p).toReal = rho p :=
  ENNReal.toReal_ofReal (rho_pos p).le

theorem density_ennreal (p : Profile) (method : p.generator = .aes) (s : Block) (a : Mat p.d p.n p.n) :
    rhoE p * rowLaw p s a ≤ PKE.drawA p.d p.n a := by
  apply (ENNReal.toReal_le_toReal
    (ENNReal.mul_ne_top ENNReal.ofReal_ne_top ((rowLaw p s).apply_ne_top _))
    ((PKE.drawA p.d p.n).apply_ne_top _)).mp
  rw [ENNReal.toReal_mul,ENNReal.toReal_ofReal (rho_pos p).le]
  exact density p method s a

theorem conditioned_atom_ennreal (p : Profile) (method : p.generator = .aes) (s : Block) (a : Mat p.d p.n p.n) :
    rhoE p * rowLaw p s a =
      ((SHAKEMatrix.flat (Slots p → Block)).map (fun t => if Function.Injective t then some (decode p t) else none)) (some a) := by
  apply (ENNReal.toReal_eq_toReal_iff'
    (ENNReal.mul_ne_top ENNReal.ofReal_ne_top ((rowLaw p s).apply_ne_top a))
    (PMF.apply_ne_top _ _)).mp
  rw [ENNReal.toReal_mul,ENNReal.toReal_ofReal (rho_pos p).le,conditioned_atom p method s a,atom]
  apply congrArg mean
  funext t
  by_cases inj : Function.Injective t <;> simp [inj]

end
end Frodo.Security.Figure5AESCondition
