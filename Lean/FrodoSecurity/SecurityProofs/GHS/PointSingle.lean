import SecurityProofs.GHS.PointMonitor
import SecurityProofs.AppendixC.STEventBudget

/-! A solver asking only one challenge with no public hash reads cannot
trigger the overlap monitor, regardless of duplicated public keys. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge USimulation STEventTrace STChallenge STCoinReplace
noncomputable section
open scoped Classical

private theorem draw_zero {D R X : Type} [SelectableType R] [DecidableEq D]
    (d : ProbComp X) (k : X → PublicComp (D →ₒ R) Bool)
    (h : ∀ x, probOutput (close ∅ (k x)) true = 0) :
    probOutput (close ∅ ((liftM d : PublicComp (D →ₒ R) X) >>= k)) true = 0 := by
  rw [close_draw, probOutput_bind_eq_tsum]
  simp [h]

private theorem false_zero {D R : Type} [SelectableType R] [DecidableEq D] :
    probOutput (close (∅ : Cache D R) (pure false)) true = 0 := by
  simp [close, StateT.run'_eq]

variable {PK SK C M S R α : Type} [DecidableEq PK] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

private theorem online_single_aux (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M)
    (A : STEventIND.Body u (PK × M) S R C α) (ctr : Counter u cap) (hid : Finset ((PK × M) × S))
    (n : ℕ) (hn : n ≤ 1) (clear : 0 < n → hid = ∅)
    (h : Within ordinaryCost A 0) (hc : Within (fun i => if i = .inr () then 1 else 0) A n) :
    probOutput (close ∅ (online P pk dummy false A ctr ∅ hid)) true = 0 := by
  induction A using OracleComp.inductionOn generalizing ctr hid n with
  | pure | failure => exact false_zero
  | query_bind i x k ih =>
    obtain ⟨hcost, hk⟩ := h
    obtain ⟨ccost, ck⟩ := hc
    rcases i with (q | ⟨⟩) | ⟨⟩
    · change probOutput (close ∅ ((liftM (liftM (query (spec:=unifSpec) q x) : ProbComp _) :
          PublicComp (H (PK × M) S R) _) >>= fun y => online P pk dummy false (k y) ctr ∅ hid)) true = 0
      apply draw_zero
      intro y
      exact ih y ctr hid n hn clear (hk y) (ck y)
    · exact False.elim ((by decide : ¬ 1 ≤ 0) hcost)
    · change 1 ≤ n at ccost
      rw [clear ccost]
      change probOutput (close ∅ (if room : (ctr.entries x).length < cap then do
        let a ← drawAddress pk x
        if a ∈ (∅ : Finset ((PK × M) × S)) ∨ a ∈ (∅ : Finset ((PK × M) × S)) then pure true else do
          let ct ← (basePKE (S:=S) P).enc (pk x) dummy
          online P pk dummy false (k (ct,a.2)) (ctr.record x () room) ∅ (insert a ∅)
        else pure false)) true = 0
      by_cases room : (ctr.entries x).length < cap
      · rw [dite_eq_left room]
        simp only [drawAddress, basePKE, Games.PKE.enc, bind_assoc, pure_bind, Finset.notMem_empty, or_self, ite_false]
        apply draw_zero
        intro m
        apply draw_zero
        intro s
        apply draw_zero
        intro r
        apply ih _ _ _ 0 (Nat.zero_le _) (by simp) (hk _)
        have only : n = 1 := Nat.le_antisymm hn ccost
        subst n
        exact ck _
      · rw [dite_eq_right room]
        exact false_zero

theorem online_single (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M)
    (A : STEventIND.Body u (PK × M) S R C α) (cap : ℕ)
    (h : Within ordinaryCost A 0) (hc : Within (fun i => if i = .inr () then 1 else 0) A 1) :
    searchAdvantage (runROM (online P pk dummy false A (Hist.empty : Counter u cap) ∅ ∅)) = 0 := by
  have eq := online_single_aux P pk dummy A (Hist.empty : Counter u cap) ∅ 1 le_rfl
    (fun _ => rfl) h hc
  exact (congrArg ENNReal.toReal eq).trans ENNReal.toReal_zero

end
end Frodo.Security.GHS.Theorem7
