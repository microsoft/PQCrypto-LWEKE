import SecurityProofs.AppendixC.UMultiTouchEarlier

/-! Per-user accounting for an adaptive schedule. Each remaining
decapsulation can precede at most cap challenges to that same user.
Each remaining challenge can hit an address already seen in its row
or a fresh address contributed by a preceding challenge in that row. -/
namespace Frodo.Security.GHS.Theorem8
open Games

variable {u cap : ℕ} {X D : Type}

def charge (h : Hist u cap X) (ds : Fin u → Finset D) (n : ℕ) : ℕ :=
  cap*n + ∑ i, ((cap-(h.entries i).length)*(ds i).card + (cap-(h.entries i).length).choose 2)

theorem charge_empty (u cap n : ℕ) :
    charge (Hist.empty : Hist u cap X) (fun _ => (∅ : Finset D)) n =
      u * cap.choose 2 + cap*n := by
  simp [charge, Hist.empty, add_comm]

theorem charge_deny (h : Hist u cap X) (ds : Fin u → Finset D) (n : ℕ) :
    charge h ds (n-1) ≤ charge h ds n :=
  Nat.add_le_add_right (Nat.mul_le_mul_left cap (Nat.sub_le n 1)) _

private theorem slot_le (i : Fin u) {a b : ℕ} {f g : Fin u → ℕ}
    (step : a + f i ≤ b + g i) (other : ∀ j, j ≠ i → f j = g j) :
    a + ∑ j, f j ≤ b + ∑ j, g j := by
  rw [← Finset.add_sum_erase _ f (Finset.mem_univ i), ← Finset.add_sum_erase _ g (Finset.mem_univ i),
    ← add_assoc, ← add_assoc]
  apply Nat.add_le_add step
  exact le_of_eq (Finset.sum_congr rfl fun j hj => other j (Finset.mem_erase.mp hj).1)

variable [DecidableEq D]

theorem charge_dec (h : Hist u cap X) (ds : Fin u → Finset D) (n : ℕ) (hn : 1 ≤ n)
    (i : Fin u) (a : D) :
    charge h (Function.update ds i (insert a (ds i))) (n-1) ≤ charge h ds n := by
  unfold charge
  apply slot_le i
  · simp only [Function.update_self]
    have inc := Nat.mul_le_mul_left (cap-(h.entries i).length) (Finset.card_insert_le a (ds i))
    rw [Nat.mul_add, Nat.mul_one] at inc
    have paid : cap*n = cap*(n-1) + cap := by
      rw [← Nat.mul_succ, Nat.succ_eq_add_one, Nat.sub_add_cancel hn]
    omega
  · intro j ne
    simp [ne]

theorem charge_challenge (h : Hist u cap X) (ds : Fin u → Finset D) (n : ℕ) (i : Fin u)
    (x : X) (room : (h.entries i).length < cap) (a : D) :
    (ds i).card + charge (h.record i x room) (Function.update ds i (insert a (ds i))) n ≤
      charge h ds n := by
  unfold charge
  rw [← add_assoc]
  apply slot_le i
  · simp only [Function.update_self, Hist.record_self, List.length_cons]
    let r := cap-((h.entries i).length+1)
    have step : cap-(h.entries i).length = r+1 := by unfold r; omega
    have inc := Nat.mul_le_mul_left r (Finset.card_insert_le a (ds i))
    rw [Nat.mul_add, Nat.mul_one] at inc
    rw [step, Nat.succ_mul, Nat.choose_succ_succ, Nat.choose_one_right]
    change (ds i).card + cap*n + (r*(insert a (ds i)).card + r.choose 2) ≤
      cap*n + (r*(ds i).card + (ds i).card + (r + r.choose 2))
    omega
  · intro j ne
    simp [ne]

end Frodo.Security.GHS.Theorem8
