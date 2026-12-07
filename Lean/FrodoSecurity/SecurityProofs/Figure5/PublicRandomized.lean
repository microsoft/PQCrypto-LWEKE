import SecurityProofs.Figure5.AllPublic

/-! A single base challenge participant samples the independent digest and
finite G₁ response table internally. Averaging is done on list-recovery
probabilities before applying the ordinary IND-CPA reduction. -/
namespace Frodo.Security.Figure5PublicRandomized
open Games OracleComp OracleSpec Figure5Public Figure5Split USimulation
open Figure5Digest Figure5Prefix Figure5G1Observer Figure5AllPublic
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS S Z X E : Type} [Fintype M] [Nonempty M] [DecidableEq M] [SelectableType R]

def mix (s : ProbComp E) (A : E → Figure5RevealListIND.Attack PK C M) : Figure5RevealListIND.Attack PK C M :=
  fun pk c => s >>= fun e => A e pk c

theorem commute (P : ExplicitPKE PK SK C M R) (q : ℕ) (s : ProbComp E)
    (A : E → Figure5RevealListIND.Attack PK C M) (v : Bool) :
    probOutput (s >>= fun e => Figure5RevealListIND.recover q P (A e)) v =
      probOutput (Figure5RevealListIND.recover q P (mix s A)) v := by
  let pre := P.keygen >>= fun ks => uniform M >>= fun m => ($ᵗ R) >>= fun r =>
    (pure (ks.1,m,P.encrypt ks.1 m r) : ProbComp _)
  let rest := fun e (z : PK × M × C) =>
    A e z.1 z.2.2 >>= fun out => (pure (decide (z.2.1 ∈ out.take q)) : ProbComp Bool)
  have h := STChance.output_comm s pre rest v
  simpa only [pre,rest,Figure5RevealListIND.recover,mix,bind_assoc,pure_bind] using h

/-- Mixture of successful list-recovery experiments, implemented by
sampling the component inside one ordinary base list-recovery participant. -/
theorem average_recover_supported [Fintype E] (P : ExplicitPKE PK SK C M R) (q : ℕ) (s : ProbComp E)
    (total : probFailure s = 0)
    (A : E → Figure5RevealListIND.Attack PK C M) (source : ProbComp Bool) (ok : probFailure source = 0)
    (gs : E → ProbComp Bool) (law : (evalDist source).run = (evalDist (s >>= gs)).run) (b : ℝ)
    (hs : ∀ e ∈ s.support, ∀ (leg : probFailure (gs e) = 0), indAdvantage (gs e) leg ≤
      searchAdvantage (Figure5RevealListIND.recover q P (A e)) + b) :
    indAdvantage source ok ≤ searchAdvantage (Figure5RevealListIND.recover q P (mix s A)) + b := by
  have normal : probFailure (s >>= gs) = 0 := (congrArg (fun f => f none) law).symm.trans ok
  classical
  let gt := fun e => if e ∈ s.support then gs e else pure false
  have leg (e) : probFailure (gt e) = 0 := by
    by_cases h : e ∈ s.support
    · simp only [gt,if_pos h]
      rw [probFailure_bind_eq_tsum] at normal
      have eq := ENNReal.tsum_eq_zero.mp (add_eq_zero.mp normal).2 e
      exact (mul_eq_zero.mp eq).resolve_left (fun z => ((not_mem_support_iff_probOutput_eq_zero ..).mpr z) h)
    · simp [gt,h]
  have pr : probOutput source true = probOutput (s >>= gt) true := by
    have e : probOutput source true = probOutput (s >>= gs) true := congrArg (fun f => f (some true)) law
    rw [e,probOutput_bind_eq_tsum,probOutput_bind_eq_tsum]; apply tsum_congr; intro i
    by_cases hi : i ∈ s.support
    · simp [gt,hi]
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp hi]
  have av : indAdvantage source ok ≤ UCCAAverage.expect s (fun e => indAdvantage (gt e) (leg e)) := by
    simp only [Games.indAdvantage_eq]; rw [pr]
    simpa only [Games.indAdvantage_eq] using AdvantageMixture.bound s total gt leg
  apply av.trans
  unfold searchAdvantage
  rw [← commute P q s A true,UCCAAverage.bind_mass,← AdvantageMixture.expect_add_const s total]
  apply Finset.sum_le_sum; intro e _
  by_cases h : e ∈ s.support
  · have legal : probFailure (gs e) = 0 := by simpa only [gt,if_pos h] using leg e
    exact mul_le_mul_of_nonneg_left (by simpa only [gt,if_pos h,Games.indAdvantage_eq,searchAdvantage] using hs e h legal) ENNReal.toReal_nonneg
  · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp h]

theorem average_recover [Fintype E] (P : ExplicitPKE PK SK C M R) (q : ℕ) (s : ProbComp E)
    (total : probFailure s = 0)
    (A : E → Figure5RevealListIND.Attack PK C M) (source : ProbComp Bool) (ok : probFailure source = 0)
    (gs : E → ProbComp Bool) (law : (evalDist source).run = (evalDist (s >>= gs)).run) (b : ℝ)
    (hs : ∀ e (leg : probFailure (gs e) = 0), indAdvantage (gs e) leg ≤
      searchAdvantage (Figure5RevealListIND.recover q P (A e)) + b) :
    indAdvantage source ok ≤ searchAdvantage (Figure5RevealListIND.recover q P (mix s A)) + b :=
  average_recover_supported P q s total A source ok gs law b (fun e _ => hs e)

variable [DecidableEq C] [DecidableEq S] [DecidableEq SS]
  [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R × K)]

def fixedList (w : Wire PK C M S D K Z) (decode : Bits → Option M) (pre : Pre PK D R K SS X)
    (post : Figure5AllPublic.Post PK C S D R K SS X) (d : D) (H : Bits → D) : Figure5RevealListIND.Attack PK C M :=
  Figure5RevealList.attack (frozen w d) decode (delayed (prepared w H d pre) (continued w H d post))

/-- The uniform cover is computed from every possible path for this digest;
the sampled finite table supplies all off-key G₁ requests consistently. -/
def atDigest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (d : D) :
    Figure5RevealListIND.Attack PK C M :=
  let s := Figure5G1Marginal.cover (intermediate P w pre post d)
  mix (uniform (s→D)) (fun T => fixedList w decode pre post d (Figure5G1Marginal.extend s T))

/-- The reduction's own private coins determine its digest and off-key G₁
table. It takes only the base public key and the base challenge ciphertext. -/
def recovery (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) : Figure5RevealListIND.Attack PK C M :=
  mix ($ᵗ D) (atDigest P w decode pre post)

theorem fixed_recover (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost cost) (joined pre post pk ct z) qF)
    (d : D) (H : Bits → D)
    (leg : probFailure (runROM (Figure5G1Marginal.fixG1 H (intermediate P w pre post d))) = 0) :
    indAdvantage (runROM (Figure5G1Marginal.fixG1 H (intermediate P w pre post d))) leg ≤
      searchAdvantage (Figure5RevealListIND.recover qG P (fixedList w decode pre post d H)) + (qF:ℝ)/Fintype.card K := by
  let A := delayed (prepared w H d pre) (continued w H d post)
  have eq := (frozen_game P w pre post H d).trans (Figure5Prefix.game_law P (frozen w d)
    (prepared w H d pre) (continued w H d post))
  have legal : probFailure (runROM (indCCA (saltedFO P (frozen w d)) 1 1 (Figure5Public.participant A))) = 0 :=
    (congrArg (fun f => f none) eq).symm.trans leg
  have bound := (Figure5Public.indCCA_one_challenge P (frozen w d) inj A qF (delayed_budget w H d pre post _ qF hf) legal).trans
    (add_le_add_left (Figure5RevealList.to_list_recover P (frozen w d) decode left A qG (delayed_budget w H d pre post _ qG hg)) _)
  apply le_trans _ bound
  simp only [Games.indAdvantage_eq]; unfold probOutput; rw [eq]

theorem to_recover (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) ok ≤
      searchAdvantage (Figure5RevealListIND.recover qG P (recovery P w decode pre post)) + (qF:ℝ)/Fintype.card K := by
  apply average_recover P qG ($ᵗ D) SelectableType.probFailure_selectElem
    _ _ ok _ (choose_digest P w pre post) _
  intro d leg
  let program := intermediate P w pre post d
  let s := Figure5G1Marginal.cover program
  apply average_recover P qG (uniform (s→D)) (by simp [uniform])
    _ _ leg _ (Figure5G1Marginal.law program s (Finset.Subset.refl s)) _
  exact fun T legal => fixed_recover P w inj decode left pre post qG qF hg hf d _ legal

/-- A single specified randomized one-challenge Figure 3 participant. Its
construction samples a finite G₁ table and makes no maximizing choice. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) = 0) :
    let B := recovery P w decode pre post
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) ok ≤
      indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (Figure5RevealListIND.adversary dummy qG B)))
        (Figure5RevealListIND.complete P total dummy qG B) + (qG:ℝ)/Fintype.card M + (qF:ℝ)/Fintype.card K :=
  (to_recover P w inj decode left pre post qG qF hg hf ok).trans
    (add_le_add_left (Figure5RevealListIND.to_indCPA P total dummy qG _) _)

end
end Frodo.Security.Figure5PublicRandomized
