import SecurityProofs.Quantum.MultiPolynomial

/-! Fair hidden-bit scoring of the original measured multi-receiver experiment.
A failed run loses the game. Returning the fixed guess false on failure gives
a separate, total Boolean-output experiment. -/
namespace Frodo.Security.QuantumMultiSource
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA
open QuantumPuncture QuantumDecapInstrument Sequence Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 220000
set_option maxRecDepth 5000
variable {p : Profile} {u : ℕ} {Z : Type} [Fintype Z]

private theorem projection_total (L : Z→Z) (v : State Z) : (∑o,‖MeasNoRecord.project L v o‖^2)=‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2];rw [Finset.sum_comm]
  exact Finset.sum_congr rfl fun _ _ => by simp [MeasNoRecord.project,apply_ite]

def Total {X : Type} (P : PublicComp (spec p Z) X) : Prop :=
  P.construct' (C:=fun _ => Prop) (fun _ => True) (fun _ _ _ next => ∀o,next o) False

private theorem run_total {X : Type} (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (spec p Z) X)
    (total : Total P) (v : State Z) : run g h f P (fun _ w => ‖w‖^2) v = ‖v‖^2 := by
  induction P using OracleComp.inductionOn generalizing v with
  | pure => rfl
  | failure => exact total.elim
  | query_bind i x k ih =>
    rcases i with n|i
    · change (∑j : Fin (n+1),run g h f (k j) _ v)/_ = _
      simp only [fun j => ih j (total j) v,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_add,Nat.cast_one]
      field_simp
    · cases i with
      | rd1 | rd2 | rdF => exact ih _ (total _) v
      | gate => exact (ih () (total ()) _).trans (congrArg (·^2) (x.norm_map v))
      | g1 => exact (ih () (total ()) _).trans (congrArg (·^2) ((fixedQuery x g).norm_map v))
      | g2 => exact (ih () (total ()) _).trans (congrArg (·^2) ((fixedQuery x h).norm_map v))
      | finalHash => exact (ih () (total ()) _).trans (congrArg (·^2) ((fixedQuery x f).norm_map v))
      | observe => exact (Finset.sum_congr rfl (fun o _ => ih o (total o) _)).trans (projection_total x v)

private theorem run_add {X : Type} (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (spec p Z) X)
    (a b : X → State Z→ℝ) (v : State Z) :
    run g h f P (fun x w => a x w+b x w) v=run g h f P a v+run g h f P b v := by
  induction P using OracleComp.inductionOn generalizing v with
  | pure => rfl
  | failure => exact (zero_add 0).symm
  | query_bind i x k ih =>
    rcases i with n|i
    · change (∑j : Fin (n+1),run g h f (k j) _ v)/_ = _
      simp only [ih,Finset.sum_add_distrib,add_div];rfl
    · cases i with
      | rd1 | rd2 | rdF | gate | g1 | g2 | finalHash => exact ih _ _
      | observe => exact (Finset.sum_congr rfl (fun o _ => ih o _)).trans Finset.sum_add_distrib

def experiment (base : Ietf.Primitives) (A : Controller p Z u) (cap : ℕ) (b : Bool) (w : World p u) :=
  QuantumSlotHybrid.multi (scheme (primitives p base w.2.1)) (keys base w) A cap fun _ => b

def scored (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ)
    (b : Bool) (K : Bool→State Z→ℝ) :=
  mean (flat (Fin u → KeyCoins p)) fun c => mean (tableLaw p) fun T => mean (flat (Raw p)) fun r =>
    let w : World p u := (c,T,r)
    let t := restrictions p r
    run t.1 t.2.1 t.2.2 (experiment base A cap b w) K (ψ fun i => (keys base w i).1)

def successful (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) (b : Bool) :=
  scored base ψ A cap b (fun _ w => ‖w‖^2)

def wins (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) (b : Bool) :=
  scored base ψ A cap b (fun answer w => if answer=b then ‖w‖^2 else 0)

def fairWin (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) :=
  mean (flat Bool) (wins base ψ A cap)

private theorem bool_avg (f : Bool→ℝ) : mean (flat Bool) f=(f false+f true)/2 := by
  simp only [mean,Fintype.sum_bool,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,Fintype.card_bool,Nat.cast_ofNat]
  norm_num;ring

private theorem missing (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) :
    successful base ψ A cap false = wins base ψ A cap false+multiGame base ψ A cap false := by
  let K : Bool→State Z→ℝ := fun answer w => if answer=false then ‖w‖^2 else 0
  have sum : (fun (_ : Bool) (w : State Z) => ‖w‖^2)=fun b w => K b w+initialScore b w := by
    funext b w;cases b <;> simp [K,initialScore]
  unfold successful wins multiGame score scored
  simp only [sum,run_add,mean_add]
  rfl

theorem abort_identity (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) :
    2*(fairWin base ψ A cap-1/2)= multiGame base ψ A cap true-multiGame base ψ A cap false-
       (1-successful base ψ A cap false) := by
  have yes : wins base ψ A cap true=multiGame base ψ A cap true := by
    unfold wins multiGame score scored
    have eq : (fun (answer : Bool) (w : State Z) => if answer=true then ‖w‖^2 else 0)=initialScore := by
      funext b w;cases b <;> rfl
    rw [eq];rfl
  rw [fairWin,bool_avg,yes,missing];ring

/-- Surviving mass of an arbitrary controller that may abort. -/
theorem run_successful_bounds {X : Type} (g : G₁ p) (h : G₂ p) (f : F p) (P : PublicComp (spec p Z) X)
    (v : State Z) : 0≤run g h f P (fun _ w => ‖w‖^2) v ∧ run g h f P (fun _ w => ‖w‖^2) v≤‖v‖^2 := by
  induction P using OracleComp.inductionOn generalizing v with
  | pure => exact ⟨sq_nonneg _,le_rfl⟩
  | failure => exact ⟨le_rfl,sq_nonneg _⟩
  | query_bind i x k ih =>
    rcases i with n | i
    · let V := fun j : Fin (n+1) => run g h f (k j) (fun _ w => ‖w‖^2) v
      change 0≤(∑j,V j)/(n+1) ∧ (∑j,V j)/(n+1)≤‖v‖^2
      constructor
      · exact div_nonneg (Finset.sum_nonneg fun j _ => (ih j v).1) (by positivity)
      · apply (div_le_iff₀ (by positivity : (0:ℝ)<n+1)).mpr
        exact (Finset.sum_le_sum (fun (j : Fin (n+1)) _ => (ih j v).2)).trans_eq (by simp [nsmul_eq_mul,mul_comm])
    · cases i with
      | rd1 | rd2 | rdF => exact ih _ v
      | gate =>
        let U : Unitary Z := x
        have e := ih () (U v)
        exact ⟨e.1,e.2.trans_eq (congrArg (·^2) (U.norm_map v))⟩
      | g1 => simpa only [LinearIsometryEquiv.norm_map] using! ih () (fixedQuery x g v)
      | g2 => simpa only [LinearIsometryEquiv.norm_map] using! ih () (fixedQuery x h v)
      | finalHash => simpa only [LinearIsometryEquiv.norm_map] using! ih () (fixedQuery x f v)
      | observe => exact ⟨Finset.sum_nonneg (fun o _ => (ih o _).1),
          (Finset.sum_le_sum fun o _ => (ih o (MeasNoRecord.project x v o)).2).trans_eq (projection_total x v)⟩

private theorem mean_unitInterval {I : Type} [Fintype I] (μ : PMF I) (F : I→ℝ) (bound : ∀i,0≤F i ∧ F i≤1) :
    0≤mean μ F ∧ mean μ F≤1 :=
  ⟨(const_mean μ 0).symm.le.trans (mean_mono μ (fun i _ => (bound i).1)),
    (mean_mono μ fun i _ => (bound i).2).trans_eq (const_mean μ 1)⟩

theorem successful_bounds (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) (b : Bool) :
    0≤successful base ψ A cap b ∧ successful base ψ A cap b≤1 := by
  unfold successful scored
  apply mean_unitInterval;intro c
  apply mean_unitInterval;intro T
  apply mean_unitInterval;intro r
  let w : World p u := (c,T,r)
  let o := restrictions p r
  simpa only [unit,one_pow] using run_successful_bounds o.1 o.2.1 o.2.2 (experiment base A cap b w)
    (ψ fun i => (keys base w i).1)

theorem successful_of_total (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) (b : Bool) (admissible : ∀w,Total (experiment base A cap b w)) :
    successful base ψ A cap b=1 := by
  unfold successful scored
  simp only [fun g h f w v => run_total g h f _ (admissible w) v,unit,one_pow,const_mean]

theorem normalized (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ)
    (admissible : successful base ψ A cap false=1) :
    2*|fairWin base ψ A cap-1/2|=|multiGame base ψ A cap false-multiGame base ψ A cap true| := by
  rw [←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul,abs_of_nonneg (by norm_num : (0:ℝ)≤2),abort_identity,admissible]
  rw [sub_self,sub_zero,abs_sub_comm]

/-- A fixed false guess on failure wins exactly on the false hidden bit. -/
def completedWin (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) :=
  mean (flat Bool) fun b => wins base ψ A cap b + if b then 0 else 1-successful base ψ A cap b

theorem completed_normalized (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (A : Controller p Z u) (cap : ℕ) :
    2*|completedWin base ψ A cap-1/2|=|multiGame base ψ A cap false-multiGame base ψ A cap true| := by
  have id := abort_identity base ψ A cap
  rw [fairWin,bool_avg] at id
  rw [completedWin,bool_avg]
  simp only [Bool.false_eq_true,if_false,if_true,add_zero]
  rw [←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul,abs_of_nonneg (by norm_num : (0:ℝ)≤2),abs_sub_comm (multiGame ..)]
  apply congrArg abs
  linarith

theorem fair_security (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) [LinearOrder (Derive p)]
    (admissible : successful base ψ A cap false=1) :
    2*|fairWin base ψ A cap-1/2| ≤ ∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (QuantumMultiSecurity.slotBudget base ψ unit A j s) (QuantumMultiSecurity.slotAdv base ψ unit A j s) :=
  (normalized base ψ A cap admissible).le.trans (QuantumMultiSecurity.multi_security base ψ unit A cap)

/-- Explicit abort cost for the fair game in which a failed execution loses. -/
theorem fair_security_with_abort (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) [LinearOrder (Derive p)] :
    2*|fairWin base ψ A cap-1/2| ≤ (∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (QuantumMultiSecurity.slotBudget base ψ unit A j s) (QuantumMultiSecurity.slotAdv base ψ unit A j s))+
      (1-successful base ψ A cap false) := by
  let a := 1-successful base ψ A cap false
  have pos : 0≤a := sub_nonneg.mpr (successful_bounds base ψ unit A cap false).2
  rw [←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul,abs_of_nonneg (by norm_num : (0:ℝ)≤2),abort_identity]
  have triangle := abs_sub (multiGame base ψ A cap true-multiGame base ψ A cap false) a
  rw [abs_of_nonneg pos,abs_sub_comm (multiGame base ψ A cap true) (multiGame base ψ A cap false)] at triangle
  exact triangle.trans (add_le_add_left (QuantumMultiSecurity.multi_security base ψ unit A cap) _)

theorem completed_security (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) [LinearOrder (Derive p)] :
    2*|completedWin base ψ A cap-1/2| ≤ ∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (QuantumMultiSecurity.slotBudget base ψ unit A j s) (QuantumMultiSecurity.slotAdv base ψ unit A j s) :=
  (completed_normalized base ψ A cap).le.trans (QuantumMultiSecurity.multi_security base ψ unit A cap)

end
end Frodo.Security.QuantumMultiSource
