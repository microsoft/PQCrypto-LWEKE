import SecurityProofs.Figure5.SimDecGames
import SecurityProofs.Figure5.PriorInputsROM
import Batteries.Tactic.OpenPrivate

/-! A zero source budget makes the relevant Figure 5 simulation error
event impossible, even though the honest prefix reads the shared G₂ table. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec USimulation JointROM Figure5DecapGuess Figure5DecapGuessCCA
open Figure5Public (addr)
open Figure5DecapGuessROMGame (logged)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private abbrev H (D R K SS : Type) := hashSpec D R K SS
private abbrev Cache (D R K SS : Type) := (H D R K SS).QueryCache

private theorem bind_zero (p : ProbComp X) (f : X → ProbComp Bool) (zero : ∀ x, probOutput (f x) true = 0) :
    probOutput (p >>= f) true = 0 := by simp only [probOutput_bind_eq_tsum,zero,mul_zero,tsum_zero]

private theorem read_zero (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i)
    (k : (Pub D R K SS).range i → Open D R K SS Bool) (c : Cache D R K SS)
    (none : ∀ v c', probOutput (close c' (k v)) true = 0) :
    probOutput (close c (OracleComp.lift (query i x) >>= k)) true = 0 := by
  rcases i with n|j
  · erw [private_step (H:=H D R K SS)]; exact bind_zero _ _ (fun v => none v c)
  · cases eq : c j x with
    | some v => erw [hit_step (H:=H D R K SS) c j x v eq]; exact none _ _
    | none => erw [miss_step (H:=H D R K SS) c j x eq]; exact bind_zero _ _ (fun v => none v _)

private theorem no_ghost (test : Ghost C S R K → Open D R K SS Bool) (a : OracleComp (Audit D R K SS C S) X)
    (budget : Within ghostCost a 0) (c : Cache D R K SS) : probOutput (close c (detect test a)) true = 0 := by
  induction a using OracleComp.inductionOn generalizing c with
  | pure | failure => change probOutput (close c (pure false)) true = 0; simp [close]
  | query_bind i x k ih =>
    obtain ⟨cost,rest⟩ := budget
    rcases i with i|⟨⟩
    · exact read_zero i x _ c (fun v c' => ih v (by simpa using! rest v) c')
    · exact (Nat.not_succ_le_zero 0 cost).elim

private theorem no_rows (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (a : OracleComp (Full D R K SS C S) X)
    (budget : Within gCost a 0) (c : Cache D R K SS) :
    probOutput (close c (detect (listedTest P w pk sk d) (compile P w decode pk d fb h a []))) true = 0 := by
  induction a using OracleComp.inductionOn generalizing c with
  | pure | failure => change probOutput (close c (pure false)) true = 0; simp [close]
  | query_bind i x k ih =>
    obtain ⟨cost,rest⟩ := budget
    have next (v : (Full D R K SS C S).range i) := ih v (by simpa using! rest v)
    rcases i with (n|(⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · exact read_zero (.inl n) x _ c next
    · exact read_zero (.inr .G₁) x _ c next
    · exact (Nat.not_succ_le_zero 0 cost).elim
    · exact read_zero (.inr .F) x _ c next
    · change probOutput (close c (pure false)) true = 0; simp [close]
    · obtain ⟨j,ct⟩ := x
      change probOutput (close c (detect _ (if ct ∈ h.entries j then _ else _))) true = 0
      by_cases ban : ct ∈ h.entries j
      · rw [if_pos ban]; exact next none c
      · rw [if_neg ban]
        have good : ¬ ListedWrong P w pk sk d ct [] := by simp [ListedWrong]
        change probOutput (close c ((pure (decide (ListedWrong P w pk sk d ct [])) : Open D R K SS Bool) >>=
          fun b => if b then pure true else _)) true = 0
        simp only [pure_bind,decide_eq_false good,Bool.false_eq_true,if_false]
        exact read_zero (.inr .F) _ _ c (fun v => next (some v))

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
open private Figure5PriorInputs.pass from SecurityProofs.Figure5.PriorInputsROM

private theorem audit_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) (test : Test PK SK C S D R K SS)
    (none : ∀ pk sk d fb ct z c, probOutput (close c (detect (test pk sk d)
      (compile P w decode pk d fb (logged ct) (A pk ct z) []))) true = 0) :
    probOutput (auditGame P w decode A test) true = 0 := by
  apply bind_zero; rintro ⟨⟨pk,sk⟩,fb,m,s⟩
  unfold auditRound
  apply read_zero (.inr .G₁) _ _ (∅ : Cache D R K SS); intro d c
  apply read_zero (.inr .G₂) _ _ c; intro v c'
  erw [Figure5PriorInputs.pass c' (Games.uniform SS)]
  exact bind_zero _ _ (fun z => none pk sk d fb _ z c')

/-- Both the listed and the unlisted error monitor see no decapsulation marks. -/
theorem no_decap_audit (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) (test : Test PK SK C S D R K SS)
    (bd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) 0) :
    probOutput (auditGame P w decode A test) true = 0 := by
  apply audit_zero; intro pk sk d fb ct z c
  exact no_ghost _ _ (ghost_budget P w decode pk d fb (logged ct) (A pk ct z) [] 0 (bd ..)) c

/-- An honest challenge's private G₂ call never populates the list of
publicly observed rows. It stays empty when the public G₂ budget is zero. -/
theorem no_g2_listed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) (bd : ∀ pk ct z, Within gCost (A pk ct z) 0) :
    probOutput (auditGame P w decode A (listedTest P w)) true = 0 := by
  apply audit_zero; intro pk sk d fb ct z c
  exact no_rows P w decode pk sk d fb (logged ct) _ (bd ..) c

end
end Frodo.Security.Figure5SimDec
