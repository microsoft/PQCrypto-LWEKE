import SecurityProofs.Figure5.MaskReplay
import SecurityProofs.Figure5.MaskAfter

/-! A prechallenge replay is the only extra way the challenge-first
observer can return true at fixed tables and fixed honest ciphertext. -/
namespace Frodo.Security.Figure5MaskReplay
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA USimulation
open Figure5Mask (Oracles Pre Post Q expand expandQuery delayed)
open Figure5DecapPatch
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1200000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

private theorem dec_head (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (ct y : C×S) (different : y ≠ ct) :
    (reply P w T pk sk (T.G₁ (w.pk pk)) fb (logged ct)).impl (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,y)) =
      fixedTable T ((expandQuery P w pk sk fb).impl (query (spec:=Q D R K SS C S) (.inr ()) y)) := by
  obtain ⟨c,s⟩ := y
  change fixedTable T (allowedDecaps (saltedFO P w) _ (logged ct) 0 (c,s)) = _
  have notin : (c,s) ∉ (logged ct).entries 0 := by simpa [logged,Hist.record,Hist.empty] using different
  have query_eq : @originalQuery R D K SS = @hquery D R K SS := rfl
  simp only [allowedDecaps,notin,if_false,saltedFO,sfoDecAt,expandQuery,Figure5GameSelected.selectedDec,query_eq,
    fixed_map,fixed_bind,fixed_g1,fixed_g2,fixed_f,pure_bind,fixed_pure,map_pure]
  repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [fixed_f] | rw [pure_bind] | rw [map_pure] | rw [fixed_pure]
  first | rfl | split <;> rfl

private theorem total_head (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (i) (x : (Q D R K SS C S).domain i) :
    probFailure (fixedTable T ((expandQuery P w pk sk fb).impl (query i x))) = 0 := by
  rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|⟨⟩
  · exact probFailure_query (spec:=unifSpec) n x
  · exact probFailure_pure _
  · exact probFailure_pure _
  · exact probFailure_pure _
  · obtain ⟨c,s⟩ := x
    have query_eq : @originalQuery R D K SS = @hquery D R K SS := rfl
    simp only [expandQuery,Figure5GameSelected.selectedDec,query_eq,fixed_bind,fixed_g1,fixed_g2,fixed_f,fixed_pure,pure_bind]
    exact probFailure_pure _

private def score (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (ct : C×S) (a : OracleComp (Q D R K SS C S) X) (seen : List (C×S)) : ProbComp Bool :=
  fixedTable T (trace P w pk sk fb a seen) >>= fun t => pure (decide (ct ∈ t.2))

private theorem already (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (ct : C×S) (a : OracleComp (Q D R K SS C S) X) (seen : List (C×S)) (hit : ct ∈ seen) :
    probOutput (score P w T pk sk fb ct a seen) true = 1 := by
  induction a using OracleComp.inductionOn generalizing seen with
  | pure | failure => simp [score,trace,OracleComp.construct',fixed_pure,hit]
  | query_bind i x k ih =>
    change probOutput (fixedTable T (((expandQuery P w pk sk fb).impl (query i x)) >>= fun v => trace P w pk sk fb (k v) (remember i x seen)) >>= _) true = _
    rw [fixed_bind,bind_assoc]
    change probOutput (_ >>= fun v => score P w T pk sk fb ct (k v) (remember i x seen)) true = _
    have mem : ct ∈ remember i x seen := by rcases i with i|⟨⟩; exact hit; exact List.mem_cons_of_mem _ hit
    rw [probOutput_bind_of_const _ _ true 1 (fun v => ih v _ mem)]
    simp [total_head]

open private Figure5DecapGuess.mono_add from SecurityProofs.Figure5.DecapGuessCore in
private theorem gather (p : ProbComp Y) (a b e : Y → ProbComp Bool)
    (h : ∀ y, probOutput (a y) true ≤ probOutput (b y) true ∧ probOutput (b y) true ≤ probOutput (a y) true + probOutput (e y) true) :
    probOutput (p >>= a) true ≤ probOutput (p >>= b) true ∧ probOutput (p >>= b) true ≤ probOutput (p >>= a) true + probOutput (p >>= e) true := by
  constructor
  · simp only [probOutput_bind_eq_tsum]; exact ENNReal.tsum_le_tsum (fun y => mul_le_mul_left' (h y).1 _)
  · exact Figure5DecapGuess.mono_add _ _ _ _ (fun y => (h y).2)

private theorem point (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (ct : C×S) (k : X → OracleComp (Full D R K SS C S) Bool)
    (a : OracleComp (Q D R K SS C S) X) (seen : List (C×S)) :
    let run := eval P w T pk sk (T.G₁ (w.pk pk)) fb (logged ct) (X:=Bool)
    let orig := fixedTable T (expand P w pk sk fb a) >>= fun x => run (k x)
    let stop := run (guard ct k a)
    probOutput orig true ≤ probOutput stop true ∧ probOutput stop true ≤ probOutput orig true + probOutput (score P w T pk sk fb ct a seen) true := by
  intro run
  induction a using OracleComp.inductionOn generalizing seen with
  | pure x => exact ⟨le_rfl,le_self_add⟩
  | failure => exact ⟨le_rfl,le_self_add⟩
  | query_bind i x k' ih =>
    let H := fixedTable T ((expandQuery P w pk sk fb).impl (query i x))
    let A := fun v => fixedTable T (expand P w pk sk fb (k' v)) >>= fun y => run (k y)
    let B := fun v => run (guard ct k (k' v))
    let E := fun v => score P w T pk sk fb ct (k' v) (remember i x seen)
    have ea : (fixedTable T (expand P w pk sk fb (liftM (query i x) >>= k')) >>= fun y => run (k y)) = (H >>= A) := by
      simp only [expand,simulateQ_query_bind,fixed_bind,bind_assoc,H,A,Function.comp_def]
    have ee : score P w T pk sk fb ct (liftM (query i x) >>= k') seen = (H >>= E) := by
      change (fixedTable T (((expandQuery P w pk sk fb).impl (query i x)) >>= _) >>= _) = _
      rw [fixed_bind,bind_assoc]; rfl
    dsimp only
    rw [ea,ee]
    have tail := gather H A B E (fun v => ih v (remember i x seen))
    rcases i with j|⟨⟩
    · have eq : run (guard ct k (liftM (query (spec:=Q D R K SS C S) (.inl j) x) >>= k')) = (H >>= B) := by
        change eval P w T pk sk _ fb _ (liftM (query (spec:=Full D R K SS C S) (.inl j) x) >>= _) = _
        rw [eval,simulateQ_query_bind]
        rcases j with n|(⟨⟩|⟨⟩|⟨⟩) <;> rfl
      rw [eq]; exact tail
    · by_cases hit : x = ct
      · subst x
        have eb : run (guard ct k (liftM (query (spec:=Q D R K SS C S) (.inr ()) ct) >>= k')) = pure true := by
          change run (if ct = ct then pure true else _) = _
          rw [if_pos rfl]; rfl
        have ev : probOutput (H >>= E) true = 1 := by
          rw [probOutput_bind_of_const H E true 1 (fun v => already P w T pk sk fb ct (k' v) (ct::seen) (List.mem_cons_self ..))]
          rw [mul_one, show probFailure H = 0 from total_head P w T pk sk fb _ _, tsub_zero]
        rw [eb,ev,probOutput_pure_self]; exact ⟨probOutput_le_one,le_add_self⟩
      · have eq : run (guard ct k (liftM (query (spec:=Q D R K SS C S) (.inr ()) x) >>= k')) = (H >>= B) := by
          change run (if x = ct then pure true else _) = _
          rw [if_neg hit]
          change eval P w T pk sk _ fb _ (liftM (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,x)) >>= _) = _
          rw [eval,simulateQ_query_bind,dec_head P w T pk sk fb ct x hit]; rfl
        rw [eq]; exact tail

end
end Frodo.Security.Figure5MaskReplay
