import SecurityProofs.GHS.PairDefs
import SecurityProofs.GHS.Swap

/-! On a private match, exchange the matching private pair with the
earlier real pair. This leaves the two public lists, including the first
collision and its selected recipient, unchanged. -/
namespace Frodo.Security.GHS.Theorem7.Pair
open OracleComp Extract Swap Function
open scoped Classical
noncomputable section

variable {PK SK : Type} {u : ℕ}

private def route (pk : Fin u → PK) (yk : Fin (u-1) → PK) (j : Fin (u-1))
    (i : Fin u) : Prop :=
  first pk yk j ∧ if h : hit pk j (yk j) then i = h.choose else False

private theorem split_route (pk : Fin u → PK) (yk : Fin (u-1) → PK) (j : Fin (u-1)) (z : ℝ) :
    (if first pk yk j ∧ hit pk j (yk j) then z else 0) =
      ∑ i, if route pk yk j i then z else 0 := by
  by_cases a : first pk yk j
  · by_cases b : hit pk j (yk j) <;> simp [route, a, b]
  · simp [route, a]

private theorem route_update (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK)
    (j : Fin (u-1)) (i : Fin u) (h : route (pub ks) (pub ys) j i) :
    route (pub (update ks i (ys j))) (pub (update ys j (ks i))) j i := by
  have same : (ks i).1 = (ys j).1 := by
    have chosen := h.2
    split at chosen
    · rename_i hitY
      rw [chosen]
      exact hitY.choose_spec.2
    · contradiction
  have left : pub (update ks i (ys j)) = pub ks := by
    funext k
    by_cases e : k = i
    · subst k; simp [pub, same]
    · simp [pub, e]
  have right : pub (update ys j (ks i)) = pub ys := by
    funext k
    by_cases e : k = j
    · subst k; simp [pub, same]
    · simp [pub, e]
  rwa [left, right]

private theorem route_iff (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK)
    (j : Fin (u-1)) (i : Fin u) :
    route (pub (update ks i (ys j))) (pub (update ys j (ks i))) j i ↔
      route (pub ks) (pub ys) j i := by
  refine ⟨fun h => ?_, route_update ks ys j i⟩
  simpa using route_update _ _ j i h

/-- The contribution of a matching private key is at least the success
guaranteed by the real list's worst decryption risk on the same event. -/
theorem matched [Fintype PK] [Fintype SK] (d : ProbComp (PK × SK)) (j : Fin (u-1))
    (w : PK × SK → ℝ) (risk : (Fin u → PK × SK) → ℝ)
    (h : ∀ ks i, 1 - risk ks ≤ w (ks i)) :
    avg d (fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
      if first (pub ks) (pub ys) j ∧ hit (pub ks) j (ys j).1 then 1 - risk ks else 0) ≤
    avg d (fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
      if first (pub ks) (pub ys) j ∧ hit (pub ks) j (ys j).1 then w (ys j) else 0) := by
  let gate (i : Fin u) (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) :=
    route (pub ks) (pub ys) j i
  let f := fun i ks ys => if gate i ks ys then 1 - risk ks else 0
  let g := fun i ks ys => if gate i ks ys then w (ys j) else 0
  have split (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) (z : ℝ) :
      (if first (pub ks) (pub ys) j ∧ hit (pub ks) j (ys j).1 then z else 0) =
        ∑ i, if gate i ks ys then z else 0 := split_route (pub ks) (pub ys) j z
  simp_rw [split]
  rw [avg_sum d f, avg_sum d g]
  apply Finset.sum_le_sum
  intro i _
  refine le_trans ?_ (exchange d i j (g i)).le
  apply avg_le
  intro ks ys
  simp only [f, g, gate, route_iff, update_self]
  split
  · exact h ks i
  · exact le_rfl

end
end Frodo.Security.GHS.Theorem7.Pair
