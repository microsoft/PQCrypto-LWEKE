import SecurityProofs.Quantum.SlotCompile
import SecurityProofs.Quantum.SlotEvaluation

/-! Semantic preservation of the complete one-receiver free controller on
arbitrary subnormalized work states and sampled public tables. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Games Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumMultiSource OracleComp OracleSpec
open QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 200000
variable {p : Profile} {Z : Type} [Fintype Z]

theorem compileOp_law (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p) (N : ℕ)
    (w : Z) (i : Op) (x : (spec p Z).domain i) (t : (spec p Z).range i → Program p (Space p Z N) b)
    (hist : Option (Cipher p)) (v : State Z) :
    direct pr u real h (compileOp N w i x t) hist (tagged none v)=
      step u.g h u.f i x (fun j v => direct pr u real h (t j) hist (tagged none v)) v := by
  have read_eq {D Y : Type} [Nonempty Y] (e : Y ↪ Cell p N) (a : D) (f : D → Y)
      (next : Y → Program p (Space p Z N) b) :
      direct pr u real h (measure w (fun i => next (Function.invFun e i))) hist
        (fixedQuery (answerPort e a) f (tagged none v)) =
        direct pr u real h (next (f a)) hist (tagged none v) := by
    rw [tagged_answer, measure_tagged, Function.leftInverse_invFun e.injective]
  cases i with
  | rd1 => exact read_eq (fieldAddr p N) x u.g t
  | rd2 => exact read_eq (pairAddr p N) x h t
  | rdF => exact read_eq (fieldAddr p N) x u.f t
  | gate =>
    dsimp only [OracleSpec.domain, OracleSpec.range, QuantumMultiSource.spec] at x t
    simp only [compileOp,direct,QuantumMultiSource.step,tagged_gate]
  | g1 | g2 | finalHash =>
    dsimp only [OracleSpec.domain, OracleSpec.range, QuantumMultiSource.spec] at x t
    simp only [compileOp,direct,QuantumMultiSource.step,tagged_port]
  | observe =>
    dsimp only [OracleSpec.domain, OracleSpec.range, QuantumMultiSource.spec] at x t
    simp only [compileOp,direct,Fintype.sum_prod_type,tagged_observe,apply_ite,direct_zero]
    simp only [Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true] <;> rfl

theorem compile_correct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (N : ℕ) (w : Z) (P : Code p Z) (b : Bool) (hist : Option (Cipher p)) (v : State Z)
    (coins : coinCap P≤N) (consistent : b=hist.isNone) :
    direct pr u real h (compile N w P b) hist (tagged none v)=external pr u real h P hist v := by
  induction P using OracleComp.inductionOn generalizing b hist v with
  | pure val =>
    cases val
    · change QROM.acceptMass (∅ : Finset (Space p Z N)) _=0
      simp [QROM.acceptMass]
    · change QROM.acceptMass Finset.univ (tagged none v : State (Space p Z N))=‖v‖^2
      rw [←tagged_norm (none : Option (Cell p N)) v,PiLp.norm_sq_eq_of_L2]
      rfl
  | failure => change QROM.acceptMass (∅ : Finset (Space p Z N)) _=0;simp [QROM.acceptMass]
  | query_bind i x k ih =>
    change max (modulus i) (maxNext i (fun j => coinCap (k j))) ≤ N at coins
    have child (j) : coinCap (k j)≤N := (maxNext_ge i _ j).trans ((le_max_right ..).trans coins)
    rcases i with (n | op) | (c | c)
    · have hn : n≤N := (le_max_left ..).trans coins
      change direct pr u real h (if e : n≤N then _ else _) hist (tagged none v)=_
      rw [dif_pos hn,uniform_law,Fintype.card_fin]
      change (∑ j : Fin (n+1), direct pr u real h (compile N w (k j) b) hist (tagged none v))/(n+1:ℕ) =
        (∑ j : Fin (n+1), external pr u real h (k j) hist v)/(n+1)
      simp only [Nat.cast_add,Nat.cast_one,ih _ b hist v (child _) consistent]
    · change direct pr u real h (compileOp N w op x (fun j => compile N w (k j) b)) hist (tagged none v)=_
      rw [compileOp_law]
      exact congrFun (congrArg (step u.g h u.f op x) (funext fun j => funext fun s => ih j b hist s (child j) consistent)) v
    · cases c;cases hist with
      | none =>
        subst b
        exact ih _ false _ v (child _) rfl
      | some ct =>
        subst b
        change QROM.acceptMass (∅ : Finset (Space p Z N)) _=0
        simp [QROM.acceptMass]
    · cases c
      exact ih _ b hist v (child _) consistent

end
end Frodo.Security.QuantumSlotCompile
