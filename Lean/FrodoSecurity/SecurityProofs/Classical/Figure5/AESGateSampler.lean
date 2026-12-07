import SecurityProofs.Classical.Figure5.FreshMatrixRows
import SecurityProofs.Shared.AESMatrix
import SecurityProofs.Figure5.FreshPKEGame
import SecurityProofs.Classical.Figure5.AESCondition
import SecurityProofs.Classical.Figure5.GateLaw

/-! Condition the AES matrix on having no repeated counter outputs. The
sampler lifts each residue with an independent uniform high part, packs
the resulting little-endian words into the original 16-byte blocks, and
tests those blocks for duplicates. -/
namespace Frodo.Security.Figure5AESGateSampler
open Frodo Algebraic AESMatrix OracleComp
open Frodo.KEM (Profile)
open scoped ENNReal
noncomputable section
open private AESMatrix.join AESMatrix.decode_join from SecurityProofs.Shared.AESMatrix
open private SHAKEMatrix.split from SecurityProofs.Shared.SHAKEMatrix
open private LWEBridge.flat_prod from SecurityProofs.PKE.LWEBridge

abbrev Matrix (p : Profile) := Mat p.d p.n p.n
abbrev High (p : Profile) := Fin p.n → Fin p.n → Fin (2^(16-p.d))
abbrev Outputs (p : Profile) := Slots p → Block

/-- Pack the high and low parts of every coefficient into a 16-bit word,
then place each eight-word group in the corresponding AES counter block. -/
def lift (p : Profile) (low : Matrix p) (high : High p) : Outputs p :=
  (AESMatrix.join p).symm fun i =>
    SHAKEMatrix.pack (fun j => (SHAKEMatrix.split p).symm (high i j,low i j))

private def word (p : Profile) (raw : Outputs p) (i j : Fin p.n) : SHAKEMatrix.W :=
  (SHAKEMatrix.packEquiv p.n).symm (AESMatrix.join p raw i) j

private def splitBlocks (p : Profile) : Matrix p × High p ≃ Outputs p where
  toFun pair := lift p pair.1 pair.2
  invFun raw := (fun i j => ((SHAKEMatrix.split p) (word p raw i j)).2,
                 fun i j => ((SHAKEMatrix.split p) (word p raw i j)).1)
  left_inv := by
    rintro ⟨a,h⟩
    have w (i j : Fin p.n) : word p (lift p a h) i j = (SHAKEMatrix.split p).symm (h i j,a i j) := by
      unfold word lift
      rw [Equiv.apply_symm_apply]
      exact congrFun ((SHAKEMatrix.packEquiv p.n).symm_apply_apply (fun j => (SHAKEMatrix.split p).symm (h i j,a i j))) j
    ext1 <;> funext i j <;> dsimp only <;> rw [w,Equiv.apply_symm_apply]
  right_inv raw := by
    apply (AESMatrix.join p).injective
    unfold lift
    rw [Equiv.apply_symm_apply]
    funext i
    change SHAKEMatrix.pack (fun j => (SHAKEMatrix.split p).symm ((SHAKEMatrix.split p) (word p raw i j))) =
      AESMatrix.join p raw i
    simp only [Equiv.symm_apply_apply]
    exact (SHAKEMatrix.packEquiv p.n).apply_symm_apply _

theorem decode_lift (p : Profile) (a : Matrix p) (h : High p) : decode p (lift p a h) = a := by
  rw [AESMatrix.decode_join]
  funext i j
  simp only [lift,Equiv.apply_symm_apply,SHAKEMatrix.row,SHAKEMatrix.read_pack]
  change ((SHAKEMatrix.split p) ((SHAKEMatrix.split p).symm (h i j,a i j))).2 = a i j
  rw [Equiv.apply_symm_apply]

/-- One uniform bit per coefficient for d=15, and the sole element of
Fin 1 for d=16. The two nested draws are the independent rows and columns. -/
def highLaw (p : Profile) : PMF (High p) :=
  Hybrid.inds p.n fun _ => Hybrid.inds p.n fun _ => PMF.uniformOfFintype (Fin (2^(16-p.d)))

theorem high_flat (p : Profile) : highLaw p = PMF.uniformOfFintype (High p) := by
  simp [highLaw,Hybrid.inds_uniform]

def distinct (p : Profile) (raw : Outputs p) : Bool :=
  decide ((Finset.univ.image raw).card = Fintype.card (Slots p))

theorem distinct_iff (p : Profile) (raw : Outputs p) : distinct p raw = true ↔ Function.Injective raw := by
  simp only [distinct,decide_eq_true_eq,←Finset.card_univ,Finset.card_image_iff]
  constructor
  · intro inj a b he
    exact inj (Finset.mem_univ a) (Finset.mem_univ b) he
  · intro inj a _ b _ he
    exact inj he

def pass (p : Profile) (a : Matrix p) : PMF Bool :=
  (highLaw p).map fun h => distinct p (lift p a h)

open private STSecret.keyDraw from SecurityProofs.AppendixC.STSecretBound
open private Figure5FreshPKE.eval_uniform from SecurityProofs.Figure5.FreshPKEGame

private def realizes {X : Type} (draw : ProbComp X) (law : PMF X) : Prop :=
  ∀ {Y : Type} (next : X → ProbComp Y),
    (evalDist (draw >>= next)).run = law.bind (fun x => (evalDist (next x)).run)

private theorem draw_coordinates {X : Type} (draw : ProbComp X) (law : PMF X) (ok : realizes draw law) (n : ℕ) :
    realizes (STSecret.keyDraw draw n) (Hybrid.inds n (fun _ => law)) := by
  induction n with
  | zero =>
    intro Y next
    simp only [STSecret.keyDraw,Hybrid.inds,pure_bind,PMF.pure_bind]
  | succ n ih =>
    intro Y next
    simp only [STSecret.keyDraw,Hybrid.inds,bind_assoc,pure_bind,PMF.bind_bind,PMF.bind_map,Function.comp_def]
    rw [ok]
    apply congrArg law.bind
    funext x
    exact ih _

/-- A VCVio oracle program for the finite gate. It draws each high part
from an alphabet of size two or one and needs no probability-ratio oracle. -/
private def drawProgram (p : Profile) (a : Matrix p) : ProbComp Bool := do
  let high ← STSecret.keyDraw (STSecret.keyDraw (Games.uniform (Fin (2^(16-p.d)))) p.n) p.n
  return distinct p (lift p a high)

private theorem drawProgram_law (p : Profile) (a : Matrix p) : (evalDist (drawProgram p a)).run = (pass p a).map some := by
  have single : realizes (Games.uniform (Fin (2^(16-p.d)))) (PMF.uniformOfFintype _) :=
    fun next => Figure5FreshPKE.eval_uniform next
  let d := Games.uniform (Fin (2^(16-p.d)))
  let μ := PMF.uniformOfFintype (Fin (2^(16-p.d)))
  have row : realizes (STSecret.keyDraw d p.n) (Hybrid.inds p.n (fun _ => μ)) :=
    draw_coordinates d μ single p.n
  have jointLaw : realizes (STSecret.keyDraw (STSecret.keyDraw d p.n) p.n) (highLaw p) :=
    draw_coordinates _ _ row p.n
  unfold drawProgram
  rw [jointLaw]
  simp only [evalDist_pure,pass,PMF.map_comp]
  rfl

/-- At 16-bit precision the public matrix determines every counter output.
At 15-bit precision draw the single missing bit of each word. -/
def program (p : Profile) (a : Matrix p) : ProbComp Bool :=
  if p.d=16 then pure (distinct p (lift p a 0)) else drawProgram p a

theorem program_law (p : Profile) (a : Matrix p) : (evalDist (program p a)).run = (pass p a).map some := by
  unfold program
  split
  · rename_i h
    have zero (v : High p) : v = 0 := by
      funext i j
      apply Fin.ext
      have bound := (v i j).isLt
      have size : 2^(16-p.d) = 1 := by simp [h]
      exact Nat.lt_one_iff.mp (lt_of_lt_of_eq bound size)
    have same : (fun v : High p => distinct p (lift p a v)) = Function.const _ (distinct p (lift p a 0)) := by
      funext v; rw [zero v]; rfl
    rw [pass,same,PMF.map_const,PMF.pure_map,evalDist_pure]
    rfl
  · exact drawProgram_law p a

/-- Unconditionally, drawing an independent matrix and lifting high bits
gives exactly the iid 16-byte counter blocks. No rejection sampling over
whole matrices or enumeration of their fibers is involved. -/
theorem lift_uniform (p : Profile) :
    ((PKE.drawA p.d p.n).bind fun a => (highLaw p).map (lift p a)) = PMF.uniformOfFintype (Outputs p) := by
  change _ = SHAKEMatrix.flat (Outputs p)
  rw [←SHAKEMatrix.flat_equiv (splitBlocks p)]
  change _ = (NormalGame.flat (Matrix p × High p)).map (splitBlocks p)
  rw [LWEBridge.flat_prod]
  simp only [PMFLaws.independent,PMF.map_bind,PMF.map_comp,high_flat]
  rfl

/-- A bound matrix and its acceptance bit have the same joint law as
decoding iid blocks and running the collision check on those original blocks. -/
theorem joint (p : Profile) :
    ((PKE.drawA p.d p.n).bind fun a => (pass p a).map (fun b => (a,b))) =
      (PMF.uniformOfFintype (Outputs p)).map fun raw => (decode p raw,distinct p raw) := by
  rw [←lift_uniform]
  simp only [pass,PMF.map_bind,PMF.map_comp,Function.comp_def,decode_lift]

theorem accept_mass (p : Profile) (a : Matrix p) :
    (PKE.drawA p.d p.n a) * (pass p a true) =
      ((PMF.uniformOfFintype (Outputs p)).map fun raw =>
        if Function.Injective raw then some (decode p raw) else none) (some a) := by
  classical
  have eq := congrArg (fun dist : PMF (Matrix p × Bool) => dist (a,true)) (joint p)
  rw [PMF.bind_apply,tsum_eq_single a] at eq
  · rw [PMF.map_apply,tsum_fintype,Fintype.sum_bool] at eq
    simpa only [Prod.mk.injEq,true_and,if_true,Bool.true_eq_false,if_false,zero_add,add_zero] using
      eq.trans (by
        simp only [PMF.map_apply]
        apply tsum_congr; intro t
        by_cases h : Function.Injective t
        · simp [h,(distinct_iff p t).mpr h]
        · have b : distinct p t = false := Bool.eq_false_iff.mpr (fun e => h ((distinct_iff p t).mp e))
          simp [h,b])
  · intro v ne
    have neq (b : Bool) : (a,true) ≠ (v,b) := fun e => ne (congrArg Prod.fst e).symm
    simp [PMF.map_apply,neq]

/-- At each supplied matrix, the high-part sampler accepts exactly the mass
of the ideal permutation, scaled by the probability of distinct iid blocks. -/
theorem pass_mass (p : Profile) (method : p.generator = .aes) (s : Block) (a : Matrix p) :
    (PKE.drawA p.d p.n a) * (pass p a true) = Figure5AESCondition.rhoE p * Figure5AESCondition.rowLaw p s a :=
  (accept_mass p a).trans (Figure5AESCondition.conditioned_atom_ennreal p method s a).symm

/-- Equality as complete Bool laws, allowing the finite sampler to replace
the likelihood-ratio Bernoulli at either stage of the matrix reduction. -/
theorem eq_gate (p : Profile) (method : p.generator = .aes) (s : Block) (a : Matrix p) :
    pass p a = Figure5GateLaw.gate (PKE.drawA p.d p.n) (Figure5AESCondition.rowLaw p s)
      (Figure5AESCondition.rhoE p) (Figure5AESCondition.density_ennreal p method s) a := by
  apply Figure5GateLaw.eq_gate_of_mass
  · simp [PKE.drawA,PMF.uniformOfFintype_apply]
  · exact pass_mass p method s a

end
end Frodo.Security.Figure5AESGateSampler
