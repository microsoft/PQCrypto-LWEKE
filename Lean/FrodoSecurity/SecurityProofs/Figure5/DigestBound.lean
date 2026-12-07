import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.Figure5.DigestGame

/-! A publicly available honest key digest can be given explicitly to both
phases of the one-user prefix/suffix adversary. -/
namespace Frodo.Security.Figure5Digest
open Games OracleComp OracleSpec Figure5Public Figure5Game Figure5Prefix Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C S M Z X Y : Type}

theorem force_coin (a : Bits) (d : D) (q : ProbComp X) :
    force (R:=R) (K:=K) (SS:=SS) a d (liftM q) = liftM q := by
  induction q using OracleComp.inductionOn with
  | pure | failure => simp [force]
  | query_bind n t k ih =>
    change simulateQ (handler a d) (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) t) >>= _) = _
    erw [simulateQ_query_bind]
    exact congrArg _ (funext ih)

theorem force_embed (a : Bits) (d : D) (p : Post R K SS X) : force a d (embed p) = embed p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [embed,force,OracleComp.construct']
  | query_bind i t k ih =>
    rcases i with ⟨⟩ | ⟨⟩
    · change simulateQ (handler a d) (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₂) t) >>= _) = _
      erw [simulateQ_query_bind]
      exact congrArg (fun f => hquery .G₂ t >>= f) (funext ih)
    · change simulateQ (handler a d) (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr .F) t) >>= _) = _
      erw [simulateQ_query_bind]
      exact congrArg (fun f => hquery .F t >>= f) (funext ih)

theorem force_bind (a : Bits) (d : D) (p : PublicComp (Raw D R K SS) X)
    (f : X → PublicComp (Raw D R K SS) Y) : force a d (p >>= f) = (force a d p >>= fun x => force a d (f x)) := by
  simp only [force,simulateQ_bind,Function.comp_def]

@[simp] theorem force_read1 (a : Bits) (d : D) : force (R:=R) (K:=K) (SS:=SS) a d (hquery .G₁ a) = pure d := by
  unfold force hquery; erw [simulateQ_query]; simp [handler,hquery]
@[simp] theorem force_read2 (a x : Bits) (d : D) : force (R:=R) (K:=K) (SS:=SS) a d (hquery .G₂ x) = hquery .G₂ x := by
  unfold force hquery; erw [simulateQ_query]; simp [handler,hquery]
@[simp] theorem force_readF (a x : Bits) (d : D) : force (R:=R) (K:=K) (SS:=SS) a d (hquery .F x) = hquery .F x := by
  unfold force hquery; erw [simulateQ_query]; simp [handler,hquery]
@[simp] theorem force_pure (a : Bits) (d : D) (x : X) : force (R:=R) (K:=K) (SS:=SS) a d (pure x) = pure x := by
  simp [force]

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

abbrev readPre (w : Wire PK C M S D K Z) (pre : D → Prefix PK R K SS X) :
    Before PK D R K SS (D×X) := fun pk => do
  let d ← hquery .G₁ (w.pk pk)
  let x ← embed (pre d pk)
  pure (d,x)

abbrev readPost (post : D → Suffix PK C S R K SS X) : After PK C S D R K SS (D×X) :=
  fun dx pk ct z => embed (post dx.1 dx.2 pk ct z)

def honest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : D → Prefix PK R K SS X) (post : D → Suffix PK C S R K SS X)
    (pk : PK) (b : Bool) (d : D) :=
  force (w.pk pk) d (transcript P w (readPre w pre) (readPost post) pk b)

/-- At fixed digest d the true transcript is precisely the one produced
by a wire that always serializes d for its coin derivation. The independent
keygen digest d' in that modified wire is operationally irrelevant. -/
theorem at_digest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : D → Prefix PK R K SS X) (post : D → Suffix PK C S R K SS X) (pk : PK) (b : Bool) (d d' : D) :
    honest P w pre post pk b d =
      force (w.pk pk) d' (transcript P (frozen w d) (fun pk => embed (pre d pk))
        (fun x pk ct z => embed (post d x pk ct z)) pk b) := by
  simp only [honest,transcript,readPre,readPost,frozen,saltedFO,sfoEncAt,bind_assoc,force_bind,force_coin,
    force_pure,force_embed,pure_bind]
  have hr1 (d0 : D) : force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .G₁ (w.pk pk)) = pure d0 := force_read1 _ _
  have hr2 (x : Bits) (d0 : D) : force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .G₂ x) = hquery .G₂ x := force_read2 _ _ _
  have hrF (x : Bits) (d0 : D) : force (R:=R) (K:=K) (SS:=SS) (w.pk pk) d0 (hquery .F x) = hquery .F x := force_readF _ _ _
  simp only [hr1, hr2, hrF, force_embed, pure_bind]

set_option maxHeartbeats 800000 in
/-- The complete normalized-game law is a mixture of actual Figure 4
experiments on the frozen wire; its source explicitly queries G₁(pk). -/
theorem given_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : D → Prefix PK R K SS X) (post : D → Suffix PK C S R K SS X) :
    (evalDist (runROM (indCCA (saltedFO P w) 1 1 (given w pre post)))).run =
      (evalDist (($ᵗ D) >>= fun d => runROM (indCCA (saltedFO P (frozen w d)) 1 1
        (Figure5Prefix.original (pre d) (post d))))).run := by
  apply evalDist_ext_probEvent; intro y
  change probOutput (runROM (indCCA (saltedFO P w) 1 1 (staged (readPre w pre) (readPost post)))) y = _
  rw [closed_staged]
  let g := fun (d : D) => staged (D:=D) (fun pk => embed (pre d pk))
    (fun x pk ct z => embed (post d x pk ct z))
  change _ = probOutput (($ᵗ D) >>= fun d => runROM (indCCA (saltedFO P (frozen w d)) 1 1 (g d))) y
  simp_rw [g,closed_staged]
  let setup := uniform Bool >>= fun b => P.keygen >>= fun ks => uniform Z >>= fun _ =>
    (pure (b,ks.1) : ProbComp _)
  let rest := fun (e : Bool × PK) (d : D) => runROM (honest P w pre post e.2 e.1 d)
  have comm := STChance.output_comm setup ($ᵗ D) rest y
  simp only [setup,rest,bind_assoc,pure_bind] at comm
  apply comm.trans
  simp only [probOutput_bind_eq_tsum]
  congr 1; funext d; congr 1
  congr 1; funext b; congr 1
  congr 1; funext ks; congr 1
  congr 1; funext z; congr 1
  have eq := fun d' => at_digest P w pre post ks.1 b d d'
  change _ = ∑' d' : D, probOutput ($ᵗ D) d' * probOutput (runROM (force (w.pk ks.1) d' (transcript P (frozen w d) (fun pk => embed (pre d pk)) (fun x pk ct z => embed (post d x pk ct z)) ks.1 b))) y
  simp_rw [←eq]
  simpa only [probOutput_bind_eq_tsum] using
    (ProbCompLaws.output_bind_discard ($ᵗ D) SelectableType.probFailure_selectElem (runROM (honest P w pre post ks.1 b d)) y).symm

/-- Select a component of a full-support finite mixture with at least the
overall normalized advantage. Totality of each component follows from
the observed legality of the source game. -/
theorem choose_case {E : Type} [Fintype E] [Nonempty E] (s : ProbComp E)
    (hs : probFailure s = 0) (support : ∀ e, e ∈ s.support) (actual : ProbComp Bool) (gs : E → ProbComp Bool)
    (same : (evalDist actual).run = (evalDist (s >>= gs)).run) (ok : probFailure actual = 0) :
    ∃ e, ∃ legal : probFailure (gs e) = 0, indAdvantage actual ok ≤ indAdvantage (gs e) legal := by
  have normal : probFailure (s >>= gs) = 0 := (congrArg (fun law => law none) same).symm.trans ok
  have leg (e) : probFailure (gs e) = 0 := by
    rw [probFailure_bind_eq_tsum] at normal
    have eq := ENNReal.tsum_eq_zero.mp (add_eq_zero.mp normal).2 e
    exact (mul_eq_zero.mp eq).resolve_left (fun z => ((not_mem_support_iff_probOutput_eq_zero ..).mpr z) (support e))
  let adv := fun e => indAdvantage (gs e) (leg e)
  obtain ⟨e,he⟩ := AdvantageMixture.exists_ge_expect s hs adv
  refine ⟨e,leg e,?_⟩
  apply (le_trans _ (AdvantageMixture.bound s hs gs leg)).trans he
  simp only [Games.indAdvantage_eq]; unfold probOutput
  rw [same]

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [DecidableEq SS] [DecidableEq M]

/-- A single ordinary base IND test suffices after supplying the actual
honest digest to the two-stage observer. Its G₂ and F budgets count all
calls across the public prefix and suffix. -/
theorem given_to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (pre : D → Prefix PK R K SS X) (post : D → Suffix PK C S R K SS X) (qG qF : ℕ)
    (hg : ∀ d pk ct z, Within Figure5Reveal.gCost (delayed (pre d) (post d) pk ct z) qG)
    (hf : ∀ d pk ct z, Within cost (delayed (pre d) (post d) pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (given w pre post))) = 0) :
    ∃ d, let B := Figure5RevealList.attack (frozen w d) decode (delayed (pre d) (post d))
      indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (given w pre post))) ok ≤
        indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
          (Figure5RevealListIND.adversary dummy qG B))) (Figure5RevealListIND.complete P total dummy qG B) +
          (qG:ℝ) / Fintype.card M + (qF:ℝ) / Fintype.card K := by
  obtain ⟨d,legal,h⟩ := choose_case ($ᵗ D) SelectableType.probFailure_selectElem
    (fun d => SelectableType.mem_support_selectElem d) _ _ (given_law P w pre post) ok
  exact ⟨d,h.trans (Figure5Prefix.to_indCPA P total (frozen w d) inj decode left dummy
    (pre d) (post d) qG qF (hg d) (hf d) legal)⟩

end
end Frodo.Security.Figure5Digest
