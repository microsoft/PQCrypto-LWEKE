import SecurityProofs.Quantum.GHS5.CPA

/-! A public schedule for an adaptive CPA tree. Each oracle phase has
one G port and one H port. Every branch uses at most one of them.
All other phases are local work, measurements, challenges or extraction. -/
namespace Frodo.Security.GHS5.CPA
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 200000

variable {PK M R C S K Z : Type} {u c : ℕ}
  [Fintype M] [Fintype PK] [Fintype R] [Fintype C] [Fintype S] [Fintype K] [Fintype Z]

inductive Phase where
  | work
  | oracle
deriving DecidableEq

def phase : CPA u c PK M R C S K Z → Phase
  | .readG .. | .readH .. | .readKey .. => .oracle
  | _ => .work

private def height : CPA u c PK M R C S K Z → ℕ
  | .done _ => 0
  | .gate _ t | .readG _ t | .readH _ t => height t + 1
  | .observe _ t => (Finset.univ.sup fun o => height (t o)) + 1
  | .challenge _ t => (Finset.univ.sup fun o => height (t o)) + 1
  | .extract _ _ _ t => (Finset.univ.sup fun o => height (t o)) + 1
  | .readKey _ t => (Finset.univ.sup fun o => height (t o)) + 1

private def suffix (n : ℕ) : ℕ → List Phase
  | 0 => []
  | q+1 => .oracle :: (List.replicate n .work ++ suffix n q)

/-- The public schedule starts with n work phases and then q oracle
phases, each followed by n work phases. -/
def schedule (n q : ℕ) : List Phase := List.replicate n .work ++ suffix n q

theorem schedule_count (n q : ℕ) :
    (schedule n q).count .oracle = q := by
  induction q with
  | zero => simp [schedule, suffix, List.count_replicate]
  | succ q ih =>
    change (List.replicate n Phase.work ++ Phase.oracle :: schedule n q).count .oracle = q+1
    simp [List.count_replicate,ih]

theorem schedule_length (n q : ℕ) :
    (schedule n q).length = (q+1)*n+q := by
  induction q with
  | zero => simp [schedule, suffix]
  | succ q ih =>
    change (List.replicate n Phase.work ++ Phase.oracle :: schedule n q).length = _
    rw [List.length_append, List.length_replicate, List.length_cons, ih]
    ring

/-- A tree fits if every possible path reaches a decision by the end
of the schedule. A node whose phase differs from the next tick waits. -/
def Fits : List Phase → CPA u c PK M R C S K Z → Prop
  | [], t => ∃ E, t = .done E
  | p::ps, t =>
      if phase t ≠ p then Fits ps t else
      match t with
      | .done _ => True
      | .gate _ r | .readG _ r | .readH _ r => Fits ps r
      | .challenge _ r => ∀ o, Fits ps (r o)
      | .observe _ r => ∀ o, Fits ps (r o)
      | .extract _ _ _ r => ∀ o, Fits ps (r o)
      | .readKey _ r => ∀ o, Fits ps (r o)

private theorem wait_for_query (t : CPA u c PK M R C S K Z) (hp : phase t = .oracle)
    (ps : List Phase) (k : ℕ) :
    Fits (List.replicate k .work ++ ps) t ↔ Fits ps t := by
  induction k with
  | zero => simp
  | succ k ih =>
    rw [List.replicate_succ, List.cons_append]
    cases t <;> simp [phase] at hp <;> simp [Fits, phase, ih]

theorem fits_done (E : Finset Z) (ps : List Phase) :
    Fits ps (CPA.done E : CPA u c PK M R C S K Z) := by
  induction ps with
  | nil => exact ⟨E,rfl⟩
  | cons p ps ih => cases p <;> simp [Fits,phase,ih]

private theorem shorter {I : Type} [Fintype I] (f : I → ℕ) (m : ℕ)
    (lim : (Finset.univ.sup f) + 1 ≤ m + 1) (i : I) :
    f i ≤ m :=
  (Finset.le_sup (f := f) (Finset.mem_univ i)).trans (Nat.le_of_succ_le_succ lim)

private theorem passes (pk : Fin u → PK) (n : ℕ) (t : CPA u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d k : ℕ)
    (cap : Bounded pk t l slots g h d) (room : height t ≤ k) (le : k ≤ n) :
    Fits (List.replicate k .work ++ suffix n (g+h)) t := by
  induction t generalizing l slots g h d k with
  | done E => exact fits_done E _
  | gate U t ih =>
    rw [height] at room
    cases k with
    | zero => omega
    | succ k =>
      rw [List.replicate_succ, List.cons_append, Fits, if_neg (by simp [phase])]
      exact ih l slots g h d k cap (by omega) (by omega)
  | readG P t ih =>
    obtain ⟨pos,rest⟩ := cap
    rw [height] at room
    rw [wait_for_query (.readG P t) rfl, show g+h = (g-1+h)+1 by omega, suffix, Fits,
        if_neg (by simp [phase])]
    exact ih l slots (g-1) h d n rest (by omega) le_rfl
  | readH P t ih =>
    obtain ⟨pos,rest⟩ := cap
    rw [height] at room
    rw [wait_for_query (.readH P t) rfl, show g+h = (g+(h-1))+1 by omega, suffix, Fits,
        if_neg (by simp [phase])]
    exact ih l slots g (h-1) d n rest (by omega) le_rfl
  | readKey x t ih =>
    obtain ⟨pos,rest⟩ := cap
    rw [height] at room
    rw [wait_for_query (.readKey x t) rfl, show g+h = (g+(h-1))+1 by omega, suffix, Fits,
        if_neg (by simp [phase])]
    intro y
    refine ih y l slots g (h-1) d n (rest y) ?_ le_rfl
    exact (Finset.le_sup (f := fun j => height (t j)) (Finset.mem_univ y)).trans
      ((Nat.le_succ _).trans (room.trans le))
  | observe f t ih =>
    rw [height] at room
    cases k with
    | zero => omega
    | succ k =>
      rw [List.replicate_succ, List.cons_append, Fits, if_neg (by simp [phase])]
      exact fun y => ih y l slots g h d k (cap y)
        (shorter (fun j => height (t j)) k room y) (by omega)
  | challenge j t ih =>
    obtain ⟨_,rest⟩ := cap
    rw [height] at room
    cases k with
    | zero => omega
    | succ k =>
      rw [List.replicate_succ, List.cons_append, Fits, if_neg (by simp [phase])]
      exact fun y => ih y _ (slots.erase j) g h d k (rest y)
        (shorter (fun a => height (t a)) k room y) (by omega)
  | extract i ct s t ih =>
    obtain ⟨_,_,rest⟩ := cap
    rw [height] at room
    cases k with
    | zero => omega
    | succ k =>
      rw [List.replicate_succ, List.cons_append, Fits, if_neg (by simp [phase])]
      exact fun y => ih y l slots g h (d-1) k (rest y)
        (shorter (fun a => height (t a)) k room y) (by omega)

/-- The same schedule works for every key vector and every measurement branch. -/
theorem common_schedule (B : Adversary u c PK M R C S K Z) (g h d : ℕ)
    (cap : B.Bounded g h d) :
    ∃ n : ℕ, ∀ pk, Fits (schedule n (g+h)) (B.plan pk) := by
  let n := Finset.univ.sup fun pk => height (B.plan pk)
  refine ⟨n, fun pk => passes pk n (B.plan pk) [] Finset.univ g h d n (cap pk) ?_ le_rfl⟩
  exact Finset.le_sup (f := fun k => height (B.plan k)) (Finset.mem_univ pk)

end
end Frodo.Security.GHS5.CPA
