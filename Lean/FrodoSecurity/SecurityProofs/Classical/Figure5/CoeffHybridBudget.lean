import SecurityProofs.Figure5.UserBudget
import SecurityProofs.Figure5.SlotReduction

/-! Pathwise cost of the user and slot reductions for any public KEM.
An admissible local decryption may run the full encryption algorithm. -/
namespace Frodo.Security.Figure5CoeffHybridBudget
open Games USimulation OracleComp OracleSpec Figure5UserHybrid Figure5UserSetup Figure5UserBudget
open scoped Classical
noncomputable section
set_option maxHeartbeats 900000
set_option linter.unusedSectionVars false
variable {I PK SK C K X : Type} {H : OracleSpec I} [DecidableEq C] [Fintype K] [Nonempty K]

private theorem keys_budget (G : PublicComp H (PK×SK)) (raw : ℕ⊕I → ℕ) (k : ℕ)
    (bound : Within raw G k) (n : ℕ) : Within raw (drawKeys G n) (k*n) := by
  induction n with
  | zero => trivial
  | succ n ih =>
    rw [Nat.mul_succ,Nat.add_comm (k*n) k]
    exact Within.bind bound (fun _ => Within.bind (m:=0) ih (fun _ => by trivial))

theorem others_budget (G : PublicComp H (PK×SK)) (raw : ℕ⊕I → ℕ) (k : ℕ)
    (bound : Within raw G k) (j : Fin u) : Within raw (drawOthers G j) (k*(u-1)) := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) j
    · exact Within.bind (m:=0) (keys_budget _ _ _ bound n) (fun _ => by trivial)
    · have hn : n-1+1=n := by have := j.isLt; omega
      change Within raw _ (k*n)
      conv_rhs => rw [← hn,Nat.mul_succ,Nat.add_comm]
      exact Within.bind bound (fun _ => Within.bind (m:=0) (ih j) (fun _ => by trivial))

private theorem coins_budget (w : ℕ ⊕ I → ℕ) (free : ∀ n, w (.inl n)=0) (A : ProbComp X) :
    Within w (liftM A : PublicComp H X) 0 := by
  induction A using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind n x k ih => exact ⟨by simp [free], fun v => by rw [free, Nat.sub_zero]; exact ih v⟩

theorem issue_budget (P : KEM H PK SK C K) (w : ℕ⊕I → ℕ) (free : ∀ n, w (.inl n)=0)
    (e : ℕ) (enc : ∀ pk, Within w (P.encaps pk) e) (pk : PK) (b : Bool) :
    Within w (row P pk b) e := by
  exact Within.bind (m:=0) (enc pk) (fun _ =>
    Within.bind (n:=0) (m:=0) (coins_budget _ free (uniform K)) (fun _ => by trivial))

/-- Includes exactly the non-target keys and at most all challenge slots
except the one issued externally. The remaining decryption count bounds
every replay of the local decryption operation. -/
theorem pair_budget (P : KEM H PK SK C K) (cap : ℕ) (A : Attack u H PK C K) (j : Fin u) (s : Fin cap)
    (w : (ℕ⊕I) ⊕ (Unit⊕Unit) → ℕ) (k e d q qD : ℕ)
    (coins : ∀ n, w (.inl (.inl n)) = 0) (challenge : w (.inr (.inl ()))=0)
    (kg : Within (fun i => w (.inl i)) P.keygen k)
    (enc : ∀ pk, Within (fun i => w (.inl i)) (P.encaps pk) e)
    (dec : ∀ sk ct, Within (fun i => w (.inl i)) (P.decaps sk ct) d)
    (bd : ∀ pk, Within w (A pk) q) (dd : ∀ pk, Within countDecaps (A pk) qD) (pk : Fin 1 → PK) :
    Within w (Figure5SlotHybrid.reduction P cap s (reduction P cap j A) pk)
      (q + k*(u-1) + e*(u*cap-1) + d*qD) := by
  let raw := fun i => w (.inl i)
  have issue := issue_budget P raw coins e enc
  have usr : Within w (reduction P cap j A pk) (k*(u-1) + (q + e*((u-1)*cap) + d*qD)) := by
    apply Within.bind (inject_bound (SS:=K) w _ _ (others_budget P.keygen raw k kg j))
    intro os
    let keys := insert j (pk 0) (fun i hi => (os i hi).1)
    have h := emulate_bound P j os w challenge e d (fun i hi b => issue (os i hi).1 b)
      (fun i hi ct => dec (os i hi).2 ct) (A keys) (Hist.empty : Hist u cap C)
      q qD (bd keys) (dd keys)
    simpa only [slots_empty] using h
  have full := Figure5SlotBudget.embed_bound P pk s w challenge e issue (reduction P cap j A pk)
    (Hist.empty : Hist 1 cap C) _ usr
  simp only [Figure5SlotBudget.localSlots,Hist.empty,List.length_nil,Nat.zero_le,true_and,
    s.isLt,if_true,Nat.sub_zero] at full
  have he : (u-1)*cap + (cap-1) = u*cap-1 := by
    have hu : 0 < u := Nat.zero_lt_of_lt j.isLt
    have hc : 0 < cap := Nat.zero_lt_of_lt s.isLt
    have hp : cap ≤ u*cap := by simpa using Nat.mul_le_mul_right cap hu
    rw [Nat.sub_mul,one_mul]; omega
  have htotal := congrArg (fun n => e*n) he
  rw [Nat.mul_add] at htotal
  exact full.mono (by omega)

end
end Frodo.Security.Figure5CoeffHybridBudget
