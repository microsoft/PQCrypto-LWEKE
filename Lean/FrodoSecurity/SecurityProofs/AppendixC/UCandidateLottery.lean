import SecurityProofs.AppendixC.UCandidateMachine

/-! Extraction from the public addresses in a completed row-simulation log.
The distinguished user is already fixed, so guessing a public message index
costs only the bound on public final-hash queries. -/
namespace Frodo.Security.UCandidateLottery
open OracleComp OracleSpec Games UChallengeGame UKeySeparation UCandidateMachine UCandidateRows UCandidateLog USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type} [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

def test {q : ℕ} [NeZero q] (target : Fin u) (dummy : M) (z : Output u cap M C S) : ProbComp Bool := do
  let n ← Games.uniform (Fin q)
  return decide ((z.1.map Prod.fst).getD n dummy ∈ (z.2.entries target).map Prod.fst)

theorem rows_length (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (d : C × S → Option M) (T : Table M (C × S) K) (q : ℕ) (hf : Within UQueryExtraction.fCost A q)
    (z : Output u cap M C S) (mem : z ∈ (rows d T (run P G j ks A h xs)).support) :
    z.1.length ≤ xs.length + q := by
  induction A using OracleComp.inductionOn generalizing h xs q with
  | pure | failure =>
    change z ∈ (rows d T (pure (xs,h))).support at mem
    simp only [rows_pure,support_pure, Set.mem_singleton_iff] at mem; simp [mem]
  | query_bind i t k ih =>
    obtain ⟨hc,hk⟩ := hf
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change z ∈ (rows d T (draw _ >>= _)).support at mem
      rw [rows_bind,rows_draw] at mem
      obtain ⟨v,_,mem⟩ := (mem_support_bind_iff ..).mp mem
      exact ih v h xs q (hk _) mem
    · exact ih (G t) h xs q (hk _) mem
    · change z ∈ (rows d T (known t >>= _)).support at mem
      rw [rows_bind,rows_known,pure_bind] at mem
      have e := ih _ h (t::xs) (q-1) (hk _) mem
      change 1 ≤ q at hc; simp only [List.length_cons] at e; omega
    · change z ∈ (rows d T (if r : (h.entries t).length < cap then _ else pure (xs,h))).support at mem
      split at mem
      next r =>
        simp only [rows_bind,rows_draw] at mem
        obtain ⟨m,_,mem⟩ := (mem_support_bind_iff ..).mp mem
        obtain ⟨s,_,mem⟩ := (mem_support_bind_iff ..).mp mem
        obtain ⟨y,_,mem⟩ := (mem_support_bind_iff ..).mp mem
        exact ih _ _ xs q (hk _) mem
      next => simp only [rows_pure,support_pure,Set.mem_singleton_iff] at mem; simp [mem]
    · rcases t with ⟨i,ct⟩
      change z ∈ (rows d T (if ct ∈ (h.entries i).map Prod.snd then _ else if ne : i = j then _ else _)).support at mem
      split at mem
      · exact ih _ h xs q (hk _) mem
      · split at mem
        · simp only [rows_bind,rows_hidden,pure_bind] at mem; exact ih _ h xs q (hk _) mem
        · simp only [rows_bind,rows_known,pure_bind] at mem; exact ih _ h xs q (hk _) mem

private theorem guess {q : ℕ} [NeZero q] (target : Fin u) (dummy : M) (z : Output u cap M C S)
    (hl : z.1.length ≤ q) (hit : found target z) : 1 ≤ (q:ℝ≥0∞) * probOutput (test (q:=q) target dummy z) true := by
  obtain ⟨a,ha,hc⟩ := hit
  let l := z.1.map Prod.fst
  have hmem : a.1 ∈ l := List.mem_map_of_mem ha
  have hm : a.1 ∈ (z.2.entries target).map Prod.fst := List.mem_map_of_mem hc
  obtain ⟨n,hn,he⟩ := List.getElem_of_mem hmem
  let i : Fin q := ⟨n,lt_of_lt_of_le hn (by simpa [l] using hl)⟩
  have sel : l.getD i dummy = a.1 := by simpa [i,List.getD_getElem?,hn] using he
  let g : Fin q → ProbComp Bool := fun t => pure (decide (l.getD t dummy ∈ (z.2.entries target).map Prod.fst))
  have one := Finset.single_le_sum (s:=Finset.univ) (f:=fun t : Fin q =>
    probOutput (Games.uniform (Fin q)) t * probOutput (g t) true) (fun _ _ => zero_le) (Finset.mem_univ i)
  have step : (q:ℝ≥0∞)⁻¹ ≤ probOutput (test (q:=q) target dummy z) true := by
    rw [test,probOutput_bind_eq_sum_fintype]
    change _ ≤ ∑ t, probOutput (Games.uniform (Fin q)) t * probOutput (g t) true
    have gh : probOutput (g i) true = 1 := by
      change probOutput (pure (decide (l.getD i dummy ∈ (z.2.entries target).map Prod.fst)) : ProbComp Bool) true = 1
      rw [sel,decide_eq_true hm,probOutput_pure_self]
    apply le_trans _ one
    change _ ≤ probOutput (Games.uniform (Fin q)) i * probOutput (g i) true
    rw [gh,mul_one]
    simp [Games.uniform,one_div]
  exact (ENNReal.mul_inv_cancel (by exact_mod_cast NeZero.ne q) (ENNReal.natCast_ne_top _)).symm.le.trans (mul_le_mul_left' step _)

theorem bound (P : STU.Base PK SK C M R) (G : M × S → R) (target : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (cap : ℕ) (d : C × S → Option M) (T : Table M (C × S) K)
    (qF : ℕ) [NeZero qF] (dummy : M) (hf : Within UQueryExtraction.fCost A qF) :
    let p := rows d T (run P G target ks A (Hist.empty : Hist u cap (Address M C S)) [])
    (probEvent p (found target)).toReal ≤ (qF:ℝ) * (probOutput (p >>= test (q:=qF) target dummy) true).toReal := by
  let p := rows d T (run P G target ks A (Hist.empty : Hist u cap (Address M C S)) [])
  suffices h : probEvent p (found target) ≤ (qF:ℝ≥0∞) * probOutput (p >>= test (q:=qF) target dummy) true by
    simpa only [ENNReal.toReal_mul,ENNReal.toReal_natCast] using ENNReal.toReal_mono (ENNReal.mul_ne_top (ENNReal.natCast_ne_top _) probOutput_ne_top) h
  rw [probEvent_eq_tsum_ite,probOutput_bind_eq_tsum,←ENNReal.tsum_mul_left]
  apply ENNReal.tsum_le_tsum; intro z
  by_cases hit : found target z
  · rw [if_pos hit]
    by_cases hz : z ∈ p.support
    · have h := guess (q:=qF) target dummy z (by simpa using rows_length P G target ks A _ [] d T qF hf z hz) hit
      simpa only [mul_one,mul_left_comm] using mul_le_mul_left' h (probOutput p z)
    · simp [(not_mem_support_iff_probOutput_eq_zero p z).mp hz]
  · simp [hit]

end
end Frodo.Security.UCandidateLottery
