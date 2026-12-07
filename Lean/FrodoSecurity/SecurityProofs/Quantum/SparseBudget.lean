import SecurityProofs.Quantum.SparseRun

/-! Branchwise storage and re-encryption budget for the complete PKE observer.
Each decision, including private extraction and monitored misses, inherits a
bound on occupied G₂ records from the original attacker's query budget. -/
namespace Frodo.Security.QuantumSparseStorage
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MeasuredCompiler
open QuantumDecapInstrument QuantumPuncture Sequence
open Figure5QuantumMonitor (Secrets)
open QuantumAdaptiveLoose Figure5MeasuredCCA.Loose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 300000
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

private theorem support_mono {q n : ℕ} {v : Sim p Z} (h : supported q v) (le : q≤n) :
    supported n v := fun z r big => h z r (le.trans_lt big)

private theorem support_work {q : ℕ} {v : Sim p Z} (h : supported q v) (U : Unitary Z) :
    supported q (onWork U v) := by
  intro z r big
  have blank : (WithLp.equiv 2 _).symm (fun w => v (w,r)) = (0 : State Z) := by ext w; exact h _ _ big
  change U ((WithLp.equiv 2 _).symm (fun w => v (w,r))) z = 0
  rw [blank,map_zero]; rfl

private theorem support_select {q : ℕ} {v : Sim p Z} (h : supported q v) (ok : Z→Prop) :
    supported q (selectWork ok v) := by intro z r big; simp [selectWork,h z r big]

/-- Every state reached by the sparse observer fits the fixed table.
The extraction bound counts only rows at which re-encryption is evaluated. -/
def FitsStorage (M : ℕ) (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (published : Field p) (k : Secrets p) :
    {b : Bool} → Program p Z b → Bool → Sim p Z → Prop
  | _,P,watch,v => supported M v ∧ match P with
    | .done _ => True
    | .gate U t => FitsStorage M pr u ch published k t watch (onWork U v)
    | .g1 P t => FitsStorage M pr u ch published k t watch (onWork (fixedQuery P u.g) v)
    | .g2 P t => FitsStorage M pr u ch published k t watch (sparseRead P
        (if watch then unmarked (fun z => .inr (.inl (P.address z))) k v else v))
    | .finalHash P t => FitsStorage M pr u ch published k t watch (onWork (fixedQuery P u.f)
        (if watch then unmarked (fun z => .inr (.inr (P.address z))) k v else v))
    | .observe L t => ∀o, FitsStorage M pr u ch published k (t o) watch (selectWork (fun z => L z=o) v)
    | .decap ct t => if watch && decide (ch=ct) then FitsStorage M pr u ch published k (t none) watch v
        else (∀ z r, v (z,r)≠0 → (lookupTarget pr u ct r).2≤M) ∧
          ∀o : Option (Derive p) × Field p, FitsStorage M pr u ch published k (t (some o.2)) watch (sparseBranch pr u ct v o.1 o.2)
    | .challenge t => FitsStorage M pr u ch published k (t ch published) true v

theorem fitsStorage_of_budget (M : ℕ) (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p)
    (published : Field p) (k : Secrets p) {b : Bool} (P : Program p Z b) (watch : Bool) (v : Sim p Z)
    (q g f d : ℕ) (budget : Figure5MeasuredCCA.fits P g f d) (cap : q+g+d≤M) (h : supported q v) :
    FitsStorage M pr u ch published k P watch v := by
  induction P generalizing watch v q g f d with
  | done => exact ⟨support_mono h (by omega),trivial⟩
  | gate U t ih => exact ⟨support_mono h (by omega),ih watch _ q g f d budget cap (support_work h U)⟩
  | g1 P t ih =>
    exact ⟨support_mono h (by omega),ih watch _ q (g-1) f d budget.2 (by omega) (support_work h _)⟩
  | g2 P t ih =>
    refine ⟨support_mono h (by omega),ih watch _ (q+1) (g-1) f d budget.2 (by have := budget.1; omega) ?_⟩
    apply sparseRead_supported; cases watch
    · exact h
    · exact support_select h _
  | finalHash P t ih =>
    refine ⟨support_mono h (by omega),ih watch _ q g (f-1) d budget.2 cap (support_work ?_ _)⟩
    cases watch
    · exact h
    · exact support_select h _
  | observe L t ih => exact ⟨support_mono h (by omega),fun o => ih o watch _ q g f d (budget o) cap (support_select h _)⟩
  | decap ct t ih =>
    refine ⟨support_mono h (by omega),?_⟩
    split
    · exact ih none watch _ q g f (d-1) (budget.2 none) (by omega) h
    · refine ⟨fun z r active => (lookupTarget_supported pr u ct h r z active).trans (by omega),?_⟩
      intro o
      exact ih (some o.2) watch _ (q+1) g f (d-1) (budget.2 _) (by have := budget.1; omega)
        (sparseBranch_supported pr u ct v q h o.1 o.2)
  | challenge t ih =>
    exact ⟨support_mono h (by omega),ih ch published true _ q g f d (budget ch published) cap h⟩

theorem start_supported (ψ : State Z) : supported 0 (start (p:=p) ψ) := by
  intro z r big
  have ne : r≠empty := by rintro rfl; exact Nat.not_lt_zero 0 big
  simp [start,ne]

end
end Frodo.Security.QuantumSparseStorage
