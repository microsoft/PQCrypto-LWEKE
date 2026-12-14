import SecurityProofs.GHS.Extract
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UKeySeparationBound

/-! Separating the independent fallback secrets from the public-key law.
The experiment may fail during key generation. No conditioning is used. -/
namespace Frodo.Security.GHS.Extract
open OracleComp UKeySeparation DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section

private theorem bind_expect [Fintype X] [Fintype Y] (d : ProbComp X)
    (k : X → ProbComp Y) (f : Y → ℝ) :
    expect (d >>= k) f = expect d (fun x => expect (k x) f) := by
  simp only [bind_mass, expect, Finset.sum_mul, Finset.mul_sum, mul_assoc]
  rw [Finset.sum_comm]

private theorem pure_expect [Fintype X] (x : X) (f : X → ℝ) :
    expect (pure x) f = f x := by
  simp [expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]

private theorem draw_expect [Fintype X] [Nonempty X] (f : X → ℝ) :
    expect (STU.draw X) f = mean f := by
  simp [expect, STU.draw, Games.uniform, mean, ← Finset.mul_sum, div_eq_inv_mul]

private theorem mean_cases [Fintype X] (n : ℕ) (f : (Fin (n+1) → X) → ℝ) :
    mean (fun x : X => mean (fun xs : Fin n → X => f (Fin.cases x xs))) = mean f := by
  let e := Fin.consEquiv (fun _ : Fin (n+1) => X)
  have eq (x : X) (xs : Fin n → X) : Fin.cases x xs = e (x,xs) := by
    funext i
    cases i using Fin.cases <;> simp [e]
  simp_rw [eq]
  apply (mean_prod (fun p => f (e p))).symm.trans
  unfold mean
  rw [e.sum_comp, Fintype.card_congr e]

variable {PK SK C M R : Type} [Fintype PK] [Fintype SK] [Fintype M] [Nonempty M]

/-- The interleaved user key and fallback draws have the same joint law
as a vector of base keys and one independent uniform fallback vector. -/
theorem key_average (P : STU.Base PK SK C M R) (u : ℕ) (f : Keys u PK SK M → ℝ) :
    expect (STEventTrace.keys (keyDraw (tagged P)) u) f =
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        mean (fun fb : Fin u → M => f (extend ks fb))) := by
  induction u with
  | zero =>
    simp only [STEventTrace.keys, pure_expect]
    have empty (fb : Fin 0 → M) : extend (SK:=SK) (PK:=PK) Fin.elim0 fb = Fin.elim0 :=
      funext (fun i => i.elim0)
    simp only [empty, mean_const]
  | succ n ih =>
    rw [STEventTrace.keys, STEventTrace.keys]
    simp only [bind_expect, pure_expect, ih]
    rw [keyDraw, bind_expect]
    apply congrArg (expect P.keygen)
    funext ⟨pk,sk⟩
    simp only [bind_expect, pure_expect, draw_expect]
    rw [mean_expect]
    apply congrArg (expect (STEventTrace.keys P.keygen n))
    funext ks
    have eq (m : M) (fb : Fin n → M) :
        Fin.cases (pk,(sk,pk),m) (extend ks fb) =
          extend (Fin.cases (pk,sk) ks) (Fin.cases m fb) := by
      funext i
      cases i using Fin.cases <;> simp [extend]
    conv_rhs => rw [← mean_cases]
    apply congrArg mean
    funext m
    apply congrArg mean
    funext fb
    exact congrArg f (eq m fb)

/-- A duplicate public key is charged under the actual joint key law.
Sampling the independent rejection secrets does not change this event. -/
theorem expect_collision (P : STU.Base PK SK C M R) (u : ℕ) :
    expect (STEventTrace.keys P.keygen u) (fun ks =>
      if Function.Injective (pub ks) then (0 : ℝ) else 1) =
    (probEvent (STEventTrace.keys (keyDraw P) u)
      (fun ks => ¬Function.Injective (fun i => (ks i).1))).toReal := by
  let f := fun ks : Keys u PK SK M =>
    if Function.Injective (fun i => (ks i).1) then (0 : ℝ) else 1
  have same : ∀ ks : Fin u → PK × SK, mean (fun fb : Fin u → M => f (extend ks fb)) =
      if Function.Injective (pub ks) then (0 : ℝ) else 1 := by
    intro ks
    exact mean_const (X := Fin u → M) (if Function.Injective (pub ks) then 0 else 1)
  rw [← funext same, ← key_average P u f]
  change expect (STEventTrace.keys (keyDraw P) u) f = _
  rw [probEvent_eq_tsum_ite, tsum_fintype, ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro ks _
    by_cases h : Function.Injective (fun i => (ks i).1) <;> simp [h,f]
  · intro ks _
    split <;> simp

end
end Frodo.Security.GHS.Extract
