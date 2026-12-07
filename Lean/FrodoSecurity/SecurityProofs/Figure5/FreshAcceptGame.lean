import SecurityProofs.Figure5.FreshAccept
import SecurityProofs.Figure5.SimDecRun

/-! The private tests occur at the actual permitted decapsulation commands
of the secret-key-free list simulator. The challenge address is initially a
hidden allocated G₂ cell. If the receiver derives that cell, a successful
re-encryption would give exactly the blacklisted challenge ciphertext. -/
namespace Frodo.Security.Figure5FreshAccept
open Games OracleComp OracleSpec JointROM DeferredSampling USimulation Figure5SimDec
open Figure5Public (addr initial)
open Figure5DecapGuess (Full)
open Figure5DecapGuessROMGame (logged)
open Figure5DecapPatch (bindsDerivation)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]

def derived (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (sk : SK) (d : D)
    (ticket : Ghost C S R K) := addr w (P.decrypt sk ticket.2.1.1) ticket.2.1.2 d

def accepts (P : ExplicitPKE PK SK C M R) (pk : PK) (sk : SK) (h : Hist 1 cap (C×S))
    (ticket : Ghost C S R K) (r : R) : Bool :=
  decide (ticket.2.1 ∉ h.entries ticket.1 ∧ ticket.2.1.1 = P.encrypt pk (P.decrypt sk ticket.2.1.1) r)

def visibleRows (rows : Rows R K) : Finset Bits := (rows.map Prod.fst).toFinset

def score (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) (rows : Rows R K) :=
  watch (derived P w sk d) (accepts P pk sk h) (compile P w decode pk d fb h A rows)
    (visibleRows rows)

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R]
    [Fintype K] [Nonempty K] [SelectableType (R×K)] [Fintype SS] [Nonempty SS] [SelectableType SS]

/-- Conditional on the honest challenge inputs and their actual table replies,
the probability of an unlisted successful decapsulation along the public
simulator's adaptive transcript is bounded by qD times the largest ciphertext
atom at this key. -/
theorem conditioned (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (binds : bindsDerivation w) (decode : Bits → Option M) (pk : PK) (sk : SK) (d : D)
    (fb : Z) (m : M) (s : S) (v : R×K) (A : OracleComp (Full D R K SS C S) X)
    (q : ℕ) (budget : Within Figure5CrossReject.decapsCost A q)
    (ε : ℝ) (nn : 0 ≤ ε) (risk : ∀ t c, mean (fun r => if P.encrypt pk t r = c then (1:ℝ) else 0) ≤ ε) :
    (probOutput (close (initial (w.pk pk) (addr w m s d) d v)
      (score P w decode pk sk d fb (logged (P.encrypt pk m v.1,s)) A [])) true).toReal ≤ (q:ℝ)*ε := by
  let h := logged (P.encrypt pk m v.1,s)
  refine watch_bound_safe (derived P w sk d) (accepts P pk sk h) ε nn ?_
    (compile P w decode pk d fb h A []) q (ghost_budget P w decode pk d fb h A [] q budget) _ _ ?_
  · intro t
    apply (mean_le _ _ _).trans (risk (P.decrypt sk t.2.1.1) t.2.1.1)
    intro r
    by_cases ban : t.2.1 ∈ h.entries t.1
    · simp [accepts,ban]; split <;> norm_num
    · simp only [accepts,ban,not_false_eq_true,true_and,decide_eq_true_eq]
      by_cases eq : t.2.1.1 = P.encrypt pk (P.decrypt sk t.2.1.1) r
      · rw [if_pos eq,if_pos eq.symm]
      · rw [if_neg eq,if_neg (Ne.symm eq)]
  · intro t val cached _
    let a := derived P w sk d t
    have same : a = addr w m s d := by
      by_cases ne : a = addr w m s d
      · exact ne
      change (initial (SS:=SS) (w.pk pk) (addr w m s d) d v) .G₂ a = some val at cached
      have empty : (initial (SS:=SS) (w.pk pk) (addr w m s d) d v) .G₂ a = none := by
        simp [initial,QueryCache.cacheQuery,Function.update,ne]; rfl
      rw [empty] at cached
      contradiction
    have value : v = val := by
      change (initial (SS:=SS) (w.pk pk) (addr w m s d) d v) .G₂ a = some val at cached
      simpa [same,initial,QueryCache.cacheQuery] using cached
    subst val
    have ms := binds d (a₁:=(P.decrypt sk t.2.1.1,t.2.1.2)) (a₂:=(m,s)) same
    have hm := congrArg Prod.fst ms
    have hs := congrArg Prod.snd ms
    simp only [accepts,decide_eq_false_iff_not]
    rintro ⟨allow,accept⟩
    change P.decrypt sk t.2.1.1 = m at hm
    change t.2.1.2 = s at hs
    have ct : t.2.1 = (P.encrypt pk m v.1,s) := Prod.ext (hm ▸ accept) hs
    have j : t.1 = 0 := Subsingleton.elim _ _
    exact allow (by
      rw [ct,j]
      change _ ∈ [_]
      exact List.mem_cons_self)

end
end Frodo.Security.Figure5FreshAccept
