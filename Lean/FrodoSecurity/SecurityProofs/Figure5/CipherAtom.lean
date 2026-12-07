import SecurityProofs.Figure5.RevealListIND
import SecurityProofs.Figure5.PublicRandomizedProfile

/-! An upper bound on the mass of any particular Frodo ciphertext, with
arbitrary fixed byte generators and a uniform encryption seed. The cap may
depend on the public key. Equality of two independently sampled ciphertexts
under a fixed message controls every single atom. -/
namespace Frodo.Security.Figure5CipherAtom
open Games OracleComp STChallenge DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R X : Type} [DecidableEq C] [Fintype R] [Nonempty R]

def eqScore (a b : C) : ℝ := if a = b then 1 else 0

def atom (P : ExplicitPKE PK SK C M R) (pk : PK) (m : M) (c : C) : ℝ :=
  mean fun r => eqScore (P.encrypt pk m r) c

def pair (P : ExplicitPKE PK SK C M R) (pk : PK) (m m' : M) : ℝ :=
  mean fun r => mean fun t => eqScore (P.encrypt pk m r) (P.encrypt pk m' t)

private theorem mean_scale (a : ℝ) (f : R → ℝ) : mean (fun r => a*f r) = a*mean f := by
  simp only [mean,←Finset.mul_sum,mul_div_assoc]

theorem atom_sq (P : ExplicitPKE PK SK C M R) (pk : PK) (m : M) (c : C) :
    atom P pk m c ^ 2 ≤ pair P pk m m := by
  let f := fun r => eqScore (P.encrypt pk m r) c
  have prod : mean (fun r => mean (fun t => f r * f t)) = (mean f)^2 := by
    simp_rw [mean_scale]
    rw [show (fun r => f r * mean f) = (fun r => mean f * f r) from funext (fun _ => mul_comm ..),mean_scale,pow_two]
  change (mean f)^2 ≤ _
  rw [←prod]
  apply mean_le; intro r; apply mean_le; intro t
  dsimp [f,eqScore]
  split_ifs <;> simp_all

/-- Whether two encryptions at the same public key agree, using the same
two seeds in both tests, is independent of the chosen message. -/
theorem profile_coincidence (p : Frodo.KEM.Profile) (pr : Frodo.Ietf.Primitives)
    (pk : Figure5Profile.Pub p) (m m' : Figure5Profile.Field p) (r t : Figure5Profile.Seed p) :
    (Figure5Profile.pke p pr).encrypt pk m r = (Figure5Profile.pke p pr).encrypt pk m t ↔
    (Figure5Profile.pke p pr).encrypt pk m' r = (Figure5Profile.pke p pr).encrypt pk m' t := by
  let o := Frodo.AlgebraicIetf.ops p pr
  change Frodo.Algebraic.encrypt o pk m r = Frodo.Algebraic.encrypt o pk m t ↔
    Frodo.Algebraic.encrypt o pk m' r = Frodo.Algebraic.encrypt o pk m' t
  let cancel (a b x y : Frodo.Algebraic.Mat p.d 8 8) (eq : a+x=b+x) : a+y=b+y := by
    funext i j
    have z : a i j + x i j = b i j + x i j := congrFun (congrFun eq i) j
    exact congrArg (· + y i j) (add_right_cancel z)
  simp only [Frodo.Algebraic.encrypt,Frodo.Algebraic.Body.mk.injEq]
  constructor <;> rintro ⟨h,e⟩ <;> exact ⟨h,cancel _ _ _ _ e⟩

/-- A cap uniform in message and ciphertext for each concrete public key. -/
def cap (P : ExplicitPKE PK SK C M R) (pk : PK) (m : M) := Real.sqrt (pair P pk m m)

theorem profile_atom (p : Frodo.KEM.Profile) (pr : Frodo.Ietf.Primitives)
    (pk : Figure5Profile.Pub p) (m m₀ : Figure5Profile.Field p) (c : Figure5Profile.Body p) :
    atom (Figure5Profile.pke p pr) pk m c ≤ cap (Figure5Profile.pke p pr) pk m₀ := by
  apply Real.le_sqrt_of_sq_le
  apply (atom_sq _ _ _ _).trans_eq
  unfold pair
  congr 1; funext r; congr 1; funext t
  simp only [eqScore,profile_coincidence p pr pk m m₀ r t]

/-- Jensen's inequality here only needs the nonnegativity of a variance. -/
theorem expect_sq [Fintype X] (d : ProbComp X) (ok : probFailure d = 0) (f : X → ℝ) :
    expect d f ^ 2 ≤ expect d (fun x => f x ^ 2) := by
  let a := expect d f
  have h : 0 ≤ expect d (fun x => (f x - a)^2) :=
    Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (sq_nonneg _)
  have eq : expect d (fun x => (f x-a)^2) =
      expect d (fun x => f x ^ 2) - (2*a)*expect d f + expect d (fun _ => a^2) := by
    unfold expect
    simp only [Finset.mul_sum,←Finset.sum_sub_distrib,←Finset.sum_add_distrib]
    apply Finset.sum_congr rfl; intros; ring
  rw [eq,expect_const d ok] at h
  dsimp only [a] at h
  nlinarith

end
end Frodo.Security.Figure5CipherAtom
