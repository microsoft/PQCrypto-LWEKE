import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.AppendixC.UKeySeparationBound
import SecurityProofs.AppendixC.UTwoKeys
import SecurityProofs.AppendixC.UCandidateLog
import SecurityProofs.AppendixC.UCCAAverage

/-! Embed one genuine external base key into the independently generated Figure 4
rows. The target keeps its own locally sampled, independent fallback. -/
namespace Frodo.Security.UKeyEmbed
open OracleComp OracleSpec STEventTrace UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 500000
variable {PK SK M C R X Z E : Type}

/-- Public keys that the embedded participant can assemble without target secrets. -/
def publicKeys (ks : Keys u PK SK M) (j : Fin u) (pk : PK) : Fin u → PK :=
  Function.update (fun i => (ks i).1) j pk

/-- Completion used only by the challenger in the equality of experiments. -/
def install (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) : Keys u PK SK M :=
  Function.update ks j (x.1,(x.2,x.1),(ks j).2.2)

@[simp] theorem install_self (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) :
    install ks j x j = (x.1,(x.2,x.1),(ks j).2.2) := Function.update_self ..

@[simp] theorem install_other (ks : Keys u PK SK M) (j i : Fin u) (x : PK × SK) (ne : i ≠ j) :
    install ks j x i = ks i := Function.update_of_ne ne ..

theorem install_public (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) :
    (fun i => (install ks j x i).1) = publicKeys ks j x.1 := by
  funext i; by_cases e : i = j
  · subst i; simp [publicKeys]
  · simp [publicKeys,Function.update_of_ne e,e]

/-- An independently sampled target fallback can be averaged while the local
keys, external base key and table used by the simulator stay fixed. -/
def replace (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) (fb : M) : Keys u PK SK M :=
  Function.update ks j (x.1,(x.2,x.1),fb)

@[simp] theorem replace_self (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) (fb : M) :
    replace ks j x fb j = (x.1,(x.2,x.1),fb) := Function.update_self ..

@[simp] theorem replace_other (ks : Keys u PK SK M) (j i : Fin u) (x : PK × SK) (fb : M) (ne : i ≠ j) :
    replace ks j x fb i = ks i := Function.update_of_ne ne ..

theorem replace_public (ks : Keys u PK SK M) (j : Fin u) (x : PK × SK) (fb : M) :
    (fun i => (replace ks j x fb i).1) = publicKeys ks j x.1 := by
  funext i; by_cases eq : i = j
  · subst i; simp [publicKeys]
  · simp [publicKeys,Function.update_of_ne eq,eq]

private theorem update_zero (a : X) (ks : Fin n → X) (b : X) :
    Function.update (Fin.cases (motive:=fun _ => X) a ks) (0 : Fin (n+1)) b = Fin.cases (motive:=fun _ => X) b ks := by
  funext i; refine Fin.cases (by simp) (fun j => ?_) i
  rw [Function.update_of_ne (Fin.succ_ne_zero _),Fin.cases_succ,Fin.cases_succ]

private theorem update_succ (a : X) (ks : Fin n → X) (j : Fin n) (b : X) :
    Function.update (Fin.cases (motive:=fun _ => X) a ks) j.succ b = Fin.cases (motive:=fun _ => X) a (Function.update ks j b) := by
  funext i; refine Fin.cases ?_ (fun i => ?_) i
  · simp [Function.update_of_ne (Fin.succ_ne_zero _).symm]
  · by_cases e : i = j
    · subst i; simp
    · simp [Function.update_of_ne e,Function.update_of_ne (fun h => e (Fin.succ_injective _ h)),Fin.cases_succ]

/-- A one-row distributional replacement lifts to an arbitrary coordinate of iid rows.
Neither the key space nor the return type needs to be finite. -/
theorem update_law (d : ProbComp (PK × SK)) (ext : ProbComp E)
    (replace : E → (PK × SK) → (PK × SK))
    (local_law : ∀ (k : (PK × SK) → ProbComp Z) (z : Z),
      probOutput (ext >>= fun x => d >>= fun a => k (replace x a)) z = probOutput (d >>= k) z)
    (j : Fin u) (k : (Fin u → PK × SK) → ProbComp Z) (z : Z) :
    probOutput (ext >>= fun x => keys d u >>= fun ks => k (Function.update ks j (replace x (ks j)))) z =
    probOutput (keys d u >>= k) z := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) j
    · simp only [keys,bind_assoc,pure_bind,Fin.cases_zero,update_zero]
      let cont (a : PK × SK) : ProbComp Z := (keys d n).bind fun t =>
        k (Fin.cases (motive:=fun _ => PK × SK) a t)
      exact local_law cont z
    · simp only [keys,bind_assoc,pure_bind,Fin.cases_succ,update_succ]
      let cont (x : E) (a : PK × SK) : ProbComp Z := (keys d n).bind fun t =>
        k (Fin.cases (motive:=fun _ => PK × SK) a (Function.update t j (replace x (t j))))
      change probOutput (ext >>= fun x => d >>= cont x) z = _
      rw [STChance.output_comm ext d cont z]
      exact ProbCompLaws.output_bind_congr d z fun a => ih j (fun t => k (Fin.cases (motive:=fun _ => PK × SK) a t))

variable [Fintype M] [Nonempty M]

private theorem row_law (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (k : (PK × (SK × PK) × M) → ProbComp Z) (z : Z) :
    probOutput (P.keygen >>= fun x => keyDraw P >>= fun a => k (x.1,(x.2,x.1),a.2.2)) z =
    probOutput (keyDraw P >>= k) z := by
  simp only [keyDraw,bind_assoc,pure_bind]
  apply ProbCompLaws.output_bind_congr; intro x
  rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl),total]; simp

/-- Drawing the external Figure 6 key and all local rows, then overwriting the
target while retaining its local fallback, gives exactly the original Figure 4 row law
for every continuation, including ones that fail. -/
theorem install_law (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (j : Fin u) (k : Keys u PK SK M → ProbComp Z) (z : Z) :
    probOutput (P.keygen >>= fun x => keys (keyDraw P) u >>= fun ks => k (install ks j x)) z =
    probOutput (keys (keyDraw P) u >>= k) z :=
  update_law (keyDraw P) P.keygen (fun x a => (x.1,(x.2,x.1),a.2.2)) (row_law P total) j k z

theorem install_event (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (j : Fin u) (k : Keys u PK SK M → ProbComp Z) (event : Z → Prop) :
    probEvent (P.keygen >>= fun x => keys (keyDraw P) u >>= fun ks => k (install ks j x)) event =
    probEvent (keys (keyDraw P) u >>= k) event := by
  simp only [probEvent_eq_tsum_ite,install_law P total j k]

/-- Resample the entire chosen row, then move its independent fallback after all
the local draws. The post-sampling continuation may inspect every key. -/
theorem replace_law (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (j : Fin u) (k : Keys u PK SK M → ProbComp Z) (z : Z) :
    probOutput (P.keygen >>= fun x => keys (keyDraw P) u >>= fun ks =>
      STU.draw M >>= fun fb => k (replace ks j x fb)) z = probOutput (keys (keyDraw P) u >>= k) z := by
  let d := keyDraw P
  have hd : probFailure d = 0 := by
    simp [d,keyDraw,probFailure_bind_eq_tsum,STU.draw,Games.uniform,total]
  have loc (cont : (PK × (SK × PK) × M) → ProbComp Z) (a : Z) :
      probOutput (d >>= fun x => d >>= fun _ => cont x) a = probOutput (d >>= cont) a := by
    apply ProbCompLaws.output_bind_congr; intro x
    rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl),hd]; simp
  have h := update_law d d (fun x _ => x) loc j k z
  calc
    _ = probOutput (P.keygen >>= fun x => STU.draw M >>= fun fb =>
          keys d u >>= fun ks => k (replace ks j x fb)) z := by
      apply ProbCompLaws.output_bind_congr; intro x
      exact STChance.output_comm (keys d u) (STU.draw M) (fun ks fb => k (replace ks j x fb)) z
    _ = _ := by
      change _ = probOutput (keys d u >>= k) z
      rw [← h]
      change _ = probOutput (keyDraw P >>= fun x => keys d u >>= fun ks => k (Function.update ks j x)) z
      simp only [keyDraw,bind_assoc,pure_bind,replace]

theorem replace_event (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (j : Fin u) (k : Keys u PK SK M → ProbComp Z) (event : Z → Prop) :
    probEvent (P.keygen >>= fun x => keys (keyDraw P) u >>= fun ks =>
      STU.draw M >>= fun fb => k (replace ks j x fb)) event = probEvent (keys (keyDraw P) u >>= k) event := by
  simp only [probEvent_eq_tsum_ite,replace_law P total j k]

variable {S K : Type} [DecidableEq C] [DecidableEq S]
  [Fintype S] [Nonempty S] [SelectableType K]

/-- Fixed-table candidate transcripts have the same law when the external
target's public key is inserted into the list exposed to the attacker. -/
theorem logged_event (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (G : M × S → R) (F : UChallengeGame.Address M C S → K)
    (cap : ℕ) (j : Fin u) (A : (Fin u → PK) → OracleComp (UChallengeGame.Source u M S C R K) Bool)
    (e : UCandidateLog.Output u cap M C S → Prop) :
    probEvent (P.keygen >>= fun x => keys (keyDraw P) u >>= fun ks =>
      UCandidateLog.trace P G F (install ks j x) (A (publicKeys ks j x.1)) Games.Hist.empty []) e =
    probEvent (UCandidateLog.logged P G F u cap A) e := by
  have h := install_event P total j
    (fun ks => UCandidateLog.trace P G F ks (A fun i => (ks i).1) Games.Hist.empty []) e
  simpa only [install_public,UCandidateLog.logged] using h

open UCCAAverage DeferredSampling

private theorem event_bind [Fintype X] (d : ProbComp X) (k : X → ProbComp Z) (e : Z → Prop) :
    (probEvent (d >>= k) e).toReal = expect d (fun x => (probEvent (k x) e).toReal) := by
  simp only [expect,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top),ENNReal.toReal_mul]

private theorem event_draw (k : M → ProbComp Z) (e : Z → Prop) :
    (probEvent (STU.draw M >>= k) e).toReal = mean (fun fb => (probEvent (k fb) e).toReal) := by
  rw [event_bind]
  simp [expect,mean,STU.draw,Games.uniform,← Finset.mul_sum,div_eq_mul_inv,mul_comm]

variable [Fintype C] [Fintype K] [Fintype PK] [Fintype SK] [DecidableEq M]

set_option maxHeartbeats 1500000 in
/-- Normalize the candidate-log risk at one target with G fixed. The external
base key, all private local keys, and the independent target fallback precede F. -/
theorem logged_average (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (G : M × S → R) (cap : ℕ) (j : Fin u)
    (A : (Fin u → PK) → OracleComp (UChallengeGame.Source u M S C R K) Bool)
    (e : UCandidateLog.Output u cap M C S → Prop) :
    mean (fun F => (probEvent (UCandidateLog.logged P G F u cap A) e).toReal) =
      expect P.keygen (fun x => expect (keys (keyDraw P) u) (fun ks => mean (fun fb => mean (fun F =>
        (probEvent (UCandidateLog.trace P G F (replace ks j x fb)
          (A (publicKeys ks j x.1)) Games.Hist.empty []) e).toReal)))) := by
  have point (F : UChallengeGame.Address M C S → K) :=
    replace_event P total j (fun ks => UCandidateLog.trace P G F ks (A fun i => (ks i).1) Games.Hist.empty []) e
  have risk (F : UChallengeGame.Address M C S → K) := congrArg ENNReal.toReal (point F).symm
  simp only [replace_public] at risk
  unfold UCandidateLog.logged
  trans mean (fun F => expect P.keygen (fun x => expect (keys (keyDraw P) u) (fun ks =>
    mean (fun fb => (probEvent (UCandidateLog.trace P G F (replace ks j x fb)
      (A (publicKeys ks j x.1)) Games.Hist.empty []) e).toReal))))
  · apply congrArg mean; funext F
    rw [risk F, event_bind P.keygen]
    apply congrArg (expect P.keygen); funext x
    rw [event_bind (keys (keyDraw P) u)]
    apply congrArg (expect (keys (keyDraw P) u)); funext ks
    exact event_draw _ e
  · rw [mean_expect]
    apply congrArg (expect P.keygen); funext x
    rw [mean_expect]
    apply congrArg (expect (keys (keyDraw P) u)); funext ks
    exact mean_comm _


end
end Frodo.Security.UKeyEmbed
