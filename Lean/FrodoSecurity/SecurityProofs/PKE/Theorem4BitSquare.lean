import SecurityProofs.PKE.Theorem4BitCircuit
import Mathlib.LinearAlgebra.Matrix.GeneralLinearGroup.Card

/-! A single square prefix suffices for a constant-factor normal-form LWE
reduction. Its inverse can be computed with a public, polynomial-bit
exponent, so both the verifier and the reduction admit oblivious circuits. -/
namespace Frodo.Security.NormalForm.BitSquare
open Matrix NormalGame
open scoped BigOperators Matrix
open private NormalGame.win_accept from SecurityProofs.PKE.NormalFormGame
open private PivotInverse.even_value from SecurityProofs.PKE.PivotInverse
set_option maxHeartbeats 500000
abbrev Sq (R : Type) (n : ℕ) := Matrix (Fin n) (Fin n) R

def order (n : ℕ) : ℕ := ∏ i : Fin n, ((2:ℕ)^n-2^i.val)

theorem order_eq (n : ℕ) : order n = Nat.card ((Sq (ZMod 2) n)ˣ) := by
  simpa [order,ZMod.card] using (@Matrix.card_GL_field (ZMod 2) _ _ n).symm

theorem order_pos (n : ℕ) : 0 < order n := by rw [order_eq]; exact Nat.card_pos

theorem order_le (n : ℕ) : order n ≤ 2^(n*n) := by
  have h := Finset.prod_le_prod' (s:=Finset.univ) (g:=fun _ : Fin n => (2:ℕ)^n)
    (fun (i : Fin n) _ => Nat.sub_le ((2:ℕ)^n) (2^i.val))
  simpa [order,pow_mul] using h

private theorem power_even (d n : ℕ) (U : Sq (RingQ d) n) (h : U.map (parity d)=1) :
    ∀ j : ℕ, ∃ V : Sq (RingQ d) n, U^(2^j) = 1 + (2:RingQ d)^(j+1) • V := by
  have he : (U-1).map (parity d) = 0 := by
    have eq := (show Sq (RingQ d) n →+* Sq (ZMod 2) n from (parity d).mapMatrix).map_sub U 1
    simpa [h] using eq
  let K : Sq (RingQ d) n := Matrix.of fun i j => (((U-1) i j).val/2:ℕ)
  have fac : U-1 = (2:RingQ d) • K := by
    ext i j
    apply PivotInverse.even_value _ 
    exact congrFun (congrFun he i) j
  intro j; induction j with
  | zero => exact ⟨K,by simpa [sub_eq_iff_eq_add,add_comm] using fac⟩
  | succ j ih =>
    obtain ⟨V,hV⟩ := ih
    refine ⟨V+((2:RingQ d)^j) • (V*V),?_⟩
    rw [pow_succ (2:ℕ) j,pow_mul,hV,pow_two,add_mul,mul_add,mul_add,one_mul,mul_one,one_mul,
      Matrix.smul_mul,Matrix.mul_smul,smul_smul,smul_add,smul_smul]
    simp only [pow_succ]
    let r := (2:RingQ d)^j
    change 1+(r*2) • V + ((r*2) • V+((r*2)*(r*2)) • (V*V)) =
      1+(((r*2)*2) • V + (((r*2)*2)*r) • (V*V))
    rw [show (r*2)*2=r*2+r*2 by ring,show (r*2+r*2)*r=(r*2)*(r*2) by ring,add_smul]
    abel

def exponent (d n : ℕ) := order n * 2^d

theorem exponent_pos (d n : ℕ) : 0 < exponent d n := Nat.mul_pos (order_pos _) (by positivity)

theorem exponent_le (d n : ℕ) : exponent d n ≤ 2^(n*n+d) := by
  simpa [exponent,pow_add] using Nat.mul_le_mul_right (2^d) (order_le n)

theorem unit_pow (d n : ℕ) (Y : Sq (RingQ d) n) (h : IsUnit (Y.map (parity d))) :
    Y^(exponent d n)=1 := by
  obtain ⟨u,hu⟩ := h
  have e : (Y^(order n)).map (parity d) = 1 := by
    change (parity d).mapMatrix (Y^(order n)) = _
    rw [map_pow]
    change Y.map (parity d) ^ order n = _
    rw [←hu,order_eq,←Units.val_pow_eq_pow_val, pow_card_eq_one']
    rfl
  obtain ⟨V,hV⟩ := power_even d n _ e d
  have zero : (2:RingQ d)^(d+1)=0 := by exact_mod_cast ZMod.natCast_self (2^(d+1))
  simpa [exponent,pow_mul,zero] using hV

def inverse (d n : ℕ) (Y : Sq (RingQ d) n) := Y^(exponent d n-1)

theorem inverse_correct (Y : Sq (RingQ d) n) (h : IsUnit (Y.map (parity d))) :
    Y*inverse d n Y=1 ∧ inverse d n Y*Y=1 := by
  have e := unit_pow d n Y h
  have E : exponent d n - 1 + 1 = exponent d n := by have := exponent_pos d n; omega
  exact ⟨by rwa [inverse,←pow_succ',E],by rwa [inverse,←pow_succ,E]⟩

/-- A distributionally sound selector accepts exactly when its candidate
inverse passes both public multiplication checks. -/
def select (d n : ℕ) : Selector (RingQ d) n n := fun Y =>
  let H := inverse d n Y
  if h : H*Y=1 ∧ Y*H=1 then
    some ⟨Function.Embedding.refl _, H,
      by show H * (Y.submatrix (Function.Embedding.refl _) id) = 1
         rw [show Y.submatrix (Function.Embedding.refl _) id = Y by ext i j; rfl]; exact h.1,
      by show (Y.submatrix (Function.Embedding.refl _) id) * H = 1
         rw [show Y.submatrix (Function.Embedding.refl _) id = Y by ext i j; rfl]; exact h.2⟩
  else none

theorem select_some (d n : ℕ) (Y : Sq (RingQ d) n) :
    (select d n Y).isSome = true ↔ IsUnit (Y.map (parity d)) := by
  unfold select; dsimp only
  split
  · rename_i h
    have U : IsUnit Y := ⟨⟨Y,inverse d n Y,h.2,h.1⟩,rfl⟩
    exact ⟨fun _ => U.map (parity d).mapMatrix,fun _ => rfl⟩
  · rename_i h
    simp only [Option.isSome_none,Bool.false_eq_true,false_iff]
    intro u
    exact h (inverse_correct Y u).symm

private theorem order_succ (n : ℕ) :
    order (n+1)=(2^(n+1)-1)*2^n*order n := by
  rw [order,Fin.prod_univ_succ]
  simp only [Fin.val_zero,pow_zero,Fin.val_succ]
  have step (i : Fin n) : 2^(n+1)-2^(i.val+1)=2*(2^n-2^i.val) := by
    rw [Nat.mul_sub_left_distrib,pow_succ,pow_succ]; omega
  simp only [step,Finset.prod_mul_distrib,Finset.prod_const,Finset.card_univ,Fintype.card_fin]
  rw [←order,mul_assoc]

private noncomputable def fraction (n : ℕ) : ℝ := (order n:ℝ)/2^(n*n)

private theorem fraction_next (n : ℕ) :
    fraction (n+1) = fraction n * (1-1/2^(n+1)) := by
  unfold fraction
  rw [order_succ]
  have hsub : ((2 ^ (n + 1) - 1 : ℕ) : ℝ) = (2 : ℝ) ^ (n + 1) - 1 := by
    rw [Nat.cast_sub Nat.one_le_two_pow]; simp
  have h : (n+1)*(n+1)=n*n+(n+(n+1)) := by ring
  rw [Nat.cast_mul, Nat.cast_mul, hsub, h, pow_add, pow_add]
  push_cast
  field_simp
  ring

private theorem fraction_bounds (n : ℕ) : 1/4+1/(2:ℝ)^(n+2)≤fraction (n+1) ∧ fraction (n+1)≤1/2 := by
  induction n with
  | zero => norm_num [fraction,order]
  | succ n ih =>
    rw [fraction_next (n+1)]
    have inv : 0 ≤ 1/(2:ℝ)^(n+1+1) := by positivity
    have scale := mul_le_mul_of_nonneg_right ih.2 inv
    have cancel : 1/(2:ℝ)^(n+2)-(1/2)*(1/2^(n+1+1))=1/2^(n+1+2) := by
      simp only [pow_succ]; ring
    constructor
    · linarith [ih.1]
    · have nonneg : 0 ≤ fraction (n+1) := by unfold fraction; positivity
      linarith [mul_nonneg nonneg inv,ih.2]

private theorem quarter (n : ℕ) : 1/4 ≤ fraction n := by
  cases n with
  | zero => norm_num [fraction,order]
  | succ n => exact (le_add_of_nonneg_right (by positivity)).trans (fraction_bounds n).1

noncomputable section
private theorem ratio (d n : ℕ) : 1 - abort (select d n) = fraction n := by
  classical
  let X := Sq (RingQ d) n
  let Y := Sq (ZMod 2) n
  let f : X →+ Y :=
    { toFun := fun A => A.map (parity d)
      map_zero' := by ext i j; exact (parity d).map_zero
      map_add' := by intro A B; ext i j; exact (parity d).map_add (A i j) (B i j) }
  have hf : Function.Surjective f := by
    intro A; refine ⟨Matrix.of fun i j => ((A i j).val : RingQ d),?_⟩
    ext i j
    change parity d ((A i j).val : RingQ d) = _
    simp
  let B := Finset.univ.filter (fun A : Y => IsUnit A)
  let S := Finset.univ.filter (fun A : X => f A ∈ B)
  let equiv : Yˣ ≃ {a : Y // IsUnit a} :=
    ⟨fun u => ⟨u,u.isUnit⟩,fun a => a.2.unit,fun _ => Units.ext (by simp),fun _ => Subtype.ext (by simp)⟩
  have cardB : B.card=order n := by
    rw [order_eq,Nat.card_eq_fintype_card,Fintype.card_congr equiv,Fintype.card_subtype]
  have count := pullback_card f hf B
  change S.card * Fintype.card Y=B.card * Fintype.card X at count
  have den : Fintype.card Y=2^(n*n) := by
    change Fintype.card (Fin n → Fin n → ZMod 2)=_
    simp [Fintype.card_fun,pow_mul]
  have split : S.card + (bad (select d n)).card = Fintype.card X := by
    have hsp := Finset.card_filter_add_card_filter_not (s:=(Finset.univ:Finset X)) (fun A => f A ∈ B)
    rw [Finset.card_univ] at hsp
    rw [← hsp]
    congr 1
    apply congrArg Finset.card
    ext A
    simp only [bad,Finset.mem_filter,Finset.mem_univ,true_and,B]
    have eq := select_some d n A
    cases e : select d n A <;> simp [e,f] at eq ⊢ <;> tauto
  rw [cardB,den] at count
  have prodR : (S.card:ℝ)*2^(n*n) = (order n:ℝ)*Fintype.card X := by exact_mod_cast count
  have sumR : (S.card:ℝ)+(bad (select d n)).card=Fintype.card X := by exact_mod_cast split
  have pos : 0<(Fintype.card X:ℝ) := by exact_mod_cast Fintype.card_pos
  change 1-(bad (select d n)).card/(Fintype.card X:ℝ) = (order n:ℝ)/2^(n*n)
  field_simp
  nlinarith [congrArg (fun x : ℝ => x*2^(n*n)) sumR]

/-- The square-prefix preprocessing reads n+m samples. The exact success
fraction scales the signed gap of the target decision procedure. -/
theorem advantage (d n m : ℕ) (χ : PMF (RingQ d))
    (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    let B := reduce (select d n) test
    |Hybrid.win (normalReal χ test)-Hybrid.win (normalIdeal test)| ≤
      4*|Hybrid.win (sourceReal χ B)-Hybrid.win (sourceIdeal B)| := by
  dsimp only
  rw [sourceReal_reduce,sourceIdeal_reduce,NormalGame.win_accept,NormalGame.win_accept,←mul_sub,abs_mul,ratio,
    abs_of_nonneg (show 0≤fraction n from (by norm_num : (0:ℝ)≤1/4).trans (quarter n))]
  nlinarith [mul_le_mul_of_nonneg_right (quarter n) (abs_nonneg (Hybrid.win (normalReal χ test)-Hybrid.win (normalIdeal test)))]
end
end Frodo.Security.NormalForm.BitSquare
