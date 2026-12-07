import SecurityProofs.Figure5.RevealBound

/-! Figure 4 after a single challenge, with public final-hash access and
a zero budget for public G₂ requests. -/
namespace Frodo.Security.Figure5Reveal
open OracleSpec OracleComp Games Figure5Public Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C M S Z X Y : Type}
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS]

private theorem after_zero (p : ProbComp X) (f : X → ProbComp Y) (v : Y)
    (h : ∀ x, probOutput (f x) v = 0) : probOutput (p >>= f) v = 0 := by
  simp only [probOutput_bind_eq_tsum,h,mul_zero,tsum_zero]

/-- Even intermediate honest hash entries and repeated F queries cannot
trigger the monitor without a G₂ query in the public observer. -/
theorem watch_zero (a : Bits) (p : Post R K SS X) (b : Within gCost p 0)
    (c : Cache D R K SS) : probOutput (JointROM.close c (embed (watch a p))) true = 0 := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure | failure => simp [watch,embed,OracleComp.construct',JointROM.close,StateT.run'_eq]
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := b
    rcases i with ⟨⟩ | ⟨⟩
    · exact (Nat.not_succ_le_zero 0 hc).elim
    · change probOutput (JointROM.close c ((liftM (query (spec:=PublicOracles (hashSpec D R K SS))
        (.inr .F) x)) >>= _)) true = 0
      cases h : c .F x with
      | some y =>
        erw [JointROM.hit_step (H:=hashSpec D R K SS) c .F x y h]
        exact ih y (hk y) c
      | none =>
        erw [JointROM.miss_step (H:=hashSpec D R K SS) c .F x h]
        apply after_zero; intro y; exact ih y (hk y) _

theorem revealAt_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (m : M) (s : S) (A : Observe C S R K SS)
    (budget : ∀ ct z, Within gCost (A ct z) 0) :
    probOutput (runROM (revealAt P w pk m s A)) true = 0 := by
  rw [revealAt,closed_coin]
  apply after_zero; intro z
  rw [lookup]
  apply after_zero; intro d
  apply after_zero; intro q
  exact watch_zero _ _ (budget _ _) _

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

theorem reveal_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (A : ChallengeObserver PK C S R K SS) (budget : ∀ pk ct z, Within gCost (A pk ct z) 0) :
    Pr (P.keygen >>= fun k => revealBranch P w k.1 (A k.1)) = 0 := by
  unfold Pr
  rw [show probOutput (P.keygen >>= fun k => revealBranch P w k.1 (A k.1)) true = 0 by
    apply after_zero; intro k
    unfold revealBranch
    apply after_zero; intro m
    apply after_zero; intro s
    apply revealAt_zero P w _ _ _ _ (budget k.1)]
  rfl

variable [DecidableEq C] [DecidableEq S] [Fintype Z] [Nonempty Z]

/-- With a zero G₂ budget the only loss is the query bound for F. -/
theorem indCCA_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (A : ChallengeObserver PK C S R K SS)
    (qF : ℕ) (hf : ∀ pk ct z, Within cost (A pk ct z) qF)
    (hg : ∀ pk ct z, Within gCost (A pk ct z) 0)
    (legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant A))) legal ≤ (qF:ℝ)/Fintype.card K := by
  simpa only [reveal_zero P w A hg,zero_add] using indCCA_one_challenge P w inj A qF hf legal

/-- A total family of reduction programs indexed by the observer's G₂
budget. The zero case has no query slots to sample. -/
def attackBudget (qG : ℕ) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (dummy : M) (A : ChallengeObserver PK C S R K SS) : Figure5RevealIND.Attack PK C M :=
  match qG with
  | 0 => fun _ _ => pure dummy
  | q + 1 => attack (q:=q+1) w decode dummy A

/-- For every pair of public G₂/F budgets, the restricted Figure 4
advantage is bounded using one explicit ordinary Figure 3 participant.
When qG = 0 the entire base-security term vanishes. -/
theorem indCCA_to_indCPA_all [DecidableEq M] (P : ExplicitPKE PK SK C M R)
    (total : probFailure P.keygen = 0) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (A : ChallengeObserver PK C S R K SS) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within gCost (A pk ct z) qG) (hf : ∀ pk ct z, Within cost (A pk ct z) qF)
    (legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant A))) = 0) :
    let B := attackBudget qG w decode dummy A
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant A))) legal ≤
      (qG:ℝ) * (indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (Figure5RevealIND.adversary dummy B))) (Figure5RevealIND.complete P total dummy B) +
        1 / (Fintype.card M : ℝ)) + (qF:ℝ) / Fintype.card K := by
  cases qG with
  | zero => simpa only [Nat.cast_zero,zero_mul,zero_add] using indCCA_zero P w inj A qF hf hg legal
  | succ q => exact indCCA_to_indCPA P total w inj decode left dummy A qF hg hf legal

end
end Frodo.Security.Figure5Reveal
