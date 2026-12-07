import SecurityProofs.AppendixC.UEmbedPrivate

/-! Private cache misses use only private randomness. Any uniform pathwise
query bound for the full-table interpreters also bounds the lazy interpreter. -/
namespace Frodo.Security.UEmbedPrivate
open Games OracleComp OracleSpec USimulation UAfterChallengeST UEmbedSolver
open scoped Classical
noncomputable section
variable {M S C R K α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype K] [Nonempty K]

private def agrees (b : Cache M C S K) (T : Rows M C S K) : Prop :=
  ∀ a z, b a = some z → T a = z

omit [DecidableEq M] [DecidableEq S] [DecidableEq C] [Fintype K] in
private theorem extend (b : Cache M C S K) : ∃ T, agrees b T := by
  refine ⟨fun a => (b a).getD (Classical.choice ‹Nonempty K›),?_⟩
  intro a z h
  simp [h]

private theorem transport (p : OracleComp (Extra M S C R K) α) (g f n : ℕ)
    (b : Cache M C S K)
    (all : ∀ T, agrees b T → Within (targetCost g f) (eager T p) n) :
    Within (targetCost g f) (lazy p b) n := by
  induction p using OracleComp.inductionOn generalizing n b with
  | pure | failure => trivial
  | query_bind i t k ih =>
    rcases i with i | ⟨⟩
    · have step (T) (a : agrees b T) := all T a
      obtain ⟨T,a⟩ := extend b
      exact ⟨(step T a).1, fun y => ih y _ b fun T a => (step T a).2 y⟩
    · change Slot M C S at t
      change Within _ (match b t with | some z => _ | none => _) n
      cases e : b t with
      | some z =>
        apply ih z n b
        intro T a
        have h := all T a
        change Within (targetCost g f) (eager T (k (T t))) n at h
        rwa [a t z e] at h
      | none =>
        apply (Within.bind (freeDraw (M:=M) (C:=C) (S:=S) (R:=R) (Games.uniform K) g f)
          (m:=n) (fun z => ?_)).mono (by simp)
        apply ih z n (Function.update b t (some z))
        intro T a
        have old : agrees b T := by
          intro s v hv
          by_cases st : s=t
          · subst s; simp [e] at hv
          · exact a s v (by simpa [Function.update_of_ne st] using hv)
        have chosen := a t z (by simp)
        have h := all T old
        change Within (targetCost g f) (eager T (k (T t))) n at h
        rwa [chosen] at h

theorem lazy_budget (p : OracleComp (Extra M S C R K) α) (g f n : ℕ)
    (all : ∀ T, Within (targetCost g f) (eager T p) n) :
    Within (targetCost g f) (lazy p (fun _ => none)) n :=
  transport p g f n _ (fun T _ => all T)

end
end Frodo.Security.UEmbedPrivate
