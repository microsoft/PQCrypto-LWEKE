import SecurityProofs.Figure5.G2CollisionFresh

/-! Sum the G₂-cache hit and fresh-prekey costs over honest challenges in
the complete selected Figure 5 first-overlap experiment. -/
namespace Frodo.Security.Figure5G2Tracked
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5GameStage URepeated
  Figure5ChallengeRepeat Figure5CrossReject
open USimulation (Within)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
variable {PK SK C M S D R K SS Z X : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def rest (N n ext : ℕ) (d₁ d₂ : ℝ) : ℝ :=
  ((N:ℝ)-n)*ext/d₁ + ((N.choose 2:ℝ)-n.choose 2)/d₁ + ((N.choose 2:ℝ)-n.choose 2)/d₂

private theorem rest_nonneg {n N ext : ℕ} {d₁ d₂ : ℝ} (le : n≤N) (a : 0 ≤ d₁) (b : 0 ≤ d₂) :
    0 ≤ rest N n ext d₁ d₂ := by
  have l : (0:ℝ) ≤ (N:ℝ)-n := sub_nonneg.mpr (by exact_mod_cast le)
  have l' : (0:ℝ) ≤ (N.choose 2:ℝ)-n.choose 2 := sub_nonneg.mpr (by exact_mod_cast Nat.choose_le_choose 2 le)
  unfold rest
  positivity

private theorem rest_step (N n ext : ℕ) (d₁ d₂ : ℝ) :
    rest N n ext d₁ d₂ = ((ext+n:ℕ):ℝ)/d₁ + (n:ℝ)/d₂ + rest N (n+1) ext d₁ d₂ := by
  simp only [rest,Nat.choose_succ_succ,Nat.choose_one_right,Nat.cast_add,Nat.cast_one]; ring

private def service : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl i => rowCost i
  | .inr (.inl ()) => 0
  | .inr (.inr ()) => 1

private abbrev size (h : Hist u cap X) := ∑ i, (h.entries i).length
open private enc_eq from SecurityProofs.Figure5.ChallengeRepeatGame

private theorem allowed_cost (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (ks : Keys u PK SK Z D)
    (h : Hist u cap (C×S)) (j : Fin u) (ct : C×S) :
    Within rowCost (allowedDecaps (withDecap (SS:=SS) P w (Figure5GameSelected.selectedDec P w))
      (fun i => (ks i).2) h j ct) 1 := by
  unfold allowedDecaps
  split
  · trivial
  · apply Within.map
    obtain ⟨c,s⟩ := ct
    generalize (ks j).2 = key
    rcases key with ⟨sk,pk,fb,d⟩
    exact ⟨le_rfl,fun _ => ⟨le_rfl,fun _ => trivial⟩⟩

private theorem key_cost (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (u : ℕ) :
    Within rowCost (drawKeys (saltedFO (SS:=SS) P w).keygen u) 0 := by
  have free {Y : Type} (q : ProbComp Y) : Within rowCost (liftM q : PublicComp (hashSpec D R K SS) Y) 0 := by
    induction q using OracleComp.inductionOn with
    | pure | failure => trivial
    | query_bind n x k ih => exact ⟨le_rfl,ih⟩
  have one : Within rowCost (saltedFO (SS:=SS) P w).keygen 0 := by
    apply Within.bind (m:=0) (free P.keygen)
    rintro ⟨pk,sk⟩
    apply Within.bind (m:=0) (free (uniform Z))
    exact fun _ => ⟨le_rfl,fun _ => trivial⟩
  induction u with
  | zero => trivial
  | succ u ih =>
    apply Within.bind (m:=0) one
    intro x
    exact Within.bind ih (m:=0) (fun _ => trivial)

private theorem play_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w) (ks : Keys u PK SK Z D)
    (A : OracleComp (Source u D R K SS C S) X) (h : Hist u cap (C×S)) (gc : GCache D R K)
    (fc : FCache SS) (hid rows : Finset (List Bool)) (ch : Covers gc rows)
    (hs : hid.card ≤ size h) (ext q : ℕ) (qq : Within service A q) (rs : rows.card + q ≤ ext + size h)
    (post : X × Hist u cap (C × S) → Bool) :
    score (markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks A h >>= fun z => pure (post z)) gc fc hid ≤
      rest (u*cap) (size h) ext ((Fintype.card M:ℝ)*Fintype.card S) ((Fintype.card S:ℝ)*Fintype.card K) := by
  let d₁ : ℝ := (Fintype.card M:ℝ)*Fintype.card S
  let d₂ : ℝ := (Fintype.card S:ℝ)*Fintype.card K
  have hd₁ : 0 ≤ d₁ := by dsimp [d₁]; positivity
  have hd₂ : 0 ≤ d₂ := by dsimp [d₂]; positivity
  induction A using OracleComp.inductionOn generalizing h gc fc hid rows q with
  | pure _ => simpa [markedPlayWith,score,watchTree,firstTree,StateT.run'_eq] using
      rest_nonneg (ext:=ext) (count h) hd₁ hd₂
  | failure => simpa [markedPlayWith,score,watchTree,firstTree,StateT.run'_eq,StateT.run_failure'] using
      rest_nonneg (ext:=ext) (count h) hd₁ hd₂
  | query_bind i t k ih =>
    obtain ⟨cost,tail⟩ := qq
    simp only [markedPlayWith,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases i with i|(⟨⟩|⟨⟩)
    · change score ((liftOriginal (OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i t)) >>=
        fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      change rowCost i ≤ q at cost
      apply ordinary _ _ _ _ _ rows ch (rowCost i) (Within.one i t) _ (rest_nonneg (count h) hd₁ hd₂)
      intro y g c r cov sz
      exact ih y h g c hid r cov hs (q-rowCost i) (tail y) (by omega)
    · change score ((if r : (h.entries t).length < cap then markedEnc P w (ks t).1 >>=
        fun z => pure (z,h.record t z.1 r) else failure) >>= _) gc fc hid ≤ _
      by_cases room : (h.entries t).length < cap
      · rw [dif_pos room,bind_assoc]
        simp only [pure_bind]
        rw [enc_eq]
        let n := size h
        have he (ct : C×S) : size (h.record t ct room) = n+1 := record h t ct room
        have hn : n+1 ≤ u*cap := by
          have lt := Finset.sum_lt_sum (s:=(Finset.univ : Finset (Fin u))) (f:=fun j => (h.entries j).length)
            (g:=fun _ => cap) (fun j _ => h.bounded j) ⟨t,Finset.mem_univ (show Fin u from t),room⟩
          simpa [n,size] using lt
        apply (challenge P w pair binds (ks t).1 _ gc fc hid rows ch (rest (u*cap) (n+1) ext d₁ d₂)
          (rest_nonneg hn hd₁ hd₂) _).trans
        · rw [rest_step (u*cap) n ext d₁ d₂]
          apply add_le_add_left
          apply add_le_add
          · exact div_le_div_of_nonneg_right (by exact_mod_cast (show rows.card ≤ ext+n by omega)) hd₁
          · exact div_le_div_of_nonneg_right (by exact_mod_cast hs) hd₂
        · intro c s key z g cache r cov sz
          have sz' : (insert (finish w c s key) hid).card ≤ size (h.record t (c,s) room) := by
            rw [he]; exact (Finset.card_insert_le ..).trans (Nat.add_le_add_right hs 1)
          have rs' : r.card + q ≤ ext + size (h.record t (c,s) room) := by rw [he]; dsimp only [n]; omega
          have hih := ih ((c,s),z) (h.record t (c,s) room) g cache _ r cov sz' q (tail _) rs'
          rwa [he] at hih
      · rw [dif_neg room]
        simpa [score,watchTree,firstTree,StateT.run'_eq,StateT.run_failure'] using rest_nonneg (ext:=ext) (count h) hd₁ hd₂
    · obtain ⟨j,ct⟩ := t
      change score ((liftOriginal (allowedDecaps (withDecap P w (Figure5GameSelected.selectedDec P w))
        (fun i => (ks i).2) h j ct) >>= fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      change 1 ≤ q at cost
      apply ordinary _ _ _ _ _ rows ch 1 (allowed_cost P w ks h j ct) _ (rest_nonneg (count h) hd₁ hd₂)
      intro y g c r cov sz
      exact ih y h g c hid r cov hs (q-1) (tail y) (by omega)

def bound (N ext messages salts keys : ℕ) : ℝ :=
  ((N:ℝ)*ext + N.choose 2) / ((messages:ℝ)*salts) + (N.choose 2:ℝ)/((salts:ℝ)*keys)

/-- Actual first hidden–hidden overlap. Only explicit public G₂ queries,
legal or blocked decapsulation attempts, and previously issued honest challenges
can contribute to the G₂ cache coverage. The estimate allows an empty salt. -/
theorem selected_repeat (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w)
    (u cap qG qD : ℕ) (A : Attack u PK D R K SS C S)
    (hg : ∀ pp, Within publicG₂ (A pp) qG) (hd : ∀ pp, Within decapsCost (A pp) qD) :
    (probOutput (URepeated.watch (labelStage (markedWith P w (Figure5GameSelected.selectedDec P w) u cap A))) true).toReal ≤
      bound (u*cap) (qG+qD) (Fintype.card M) (Fintype.card S) (Fintype.card K) := by
  have combine (pp) : Within service (A pp) (qG+qD) := by
    have e : (fun i => publicG₂ i + decapsCost i) = service := by
      funext i; rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
    rw [← e]
    exact UEmbedSolver.within_add _ _ _ _ _ (hg pp) (hd pp)
  change score _ ∅ ∅ ∅ ≤ _
  unfold markedWith
  apply ordinary _ _ _ _ _ ∅ (fun a h => by change false = true at h; contradiction) 0 (key_cost P w u) _ (by unfold bound; positivity)
  intro ks gc fc rows cov sz
  have initial : rows.card + (qG+qD) ≤ qG+qD + size (Hist.empty : Hist u cap (C×S)) := by simpa [size,Hist.empty] using sz
  have h := play_bound P w pair binds ks (A (fun j => (ks j).1)) (Hist.empty : Hist u cap (C×S))
    gc fc ∅ rows cov (by simp) (qG+qD) _ (combine _) initial (fun z => z.1)
  simp only [size,Hist.empty,List.length_nil,Finset.sum_const_zero,rest,Nat.cast_zero,sub_zero,
    Nat.choose_zero_succ] at h
  have heq : (do let __x ← markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks (A fun i => (ks i).1) (Hist.empty : Hist u cap (C×S)); pure __x.1) =
      (do let __x ← markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks (A fun i => (ks i).1) (Hist.empty : Hist u cap (C×S)); match __x with | (v, _) => pure v) :=
    rfl
  rw [heq]
  exact h.trans_eq (by unfold bound; ring)

end
end Frodo.Security.Figure5G2Tracked
