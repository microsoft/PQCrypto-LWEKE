import SecurityProofs.Figure5.EarlierFinalChallenge
import SecurityProofs.Figure5.EarlierFinalPartition
import SecurityProofs.Figure5.BackwardCache

/-! Charge every first overlap on an honest challenge instruction in the
selected multiuser Figure 5 game. The remaining event fires only when a later
ordinary read hits an honest challenge address. -/
namespace Frodo.Security.Figure5EarlierFinal
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5GameStage Figure5CrossReject
open Figure5G2Tracked (rowCost Covers PairSuffix)
open USimulation (Within)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK SK C M S D R K SS Z X : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def terms (N n e : ℕ) (d : ℝ) : ℝ := (((N:ℝ)-n)*e + ((N.choose 2:ℝ)-n.choose 2))/d
private theorem nn {N n ext : ℕ} {d : ℝ} (le : n≤N) (hd : 0≤d) : 0 ≤ terms N n ext d := by
  have h : 0 ≤ (N:ℝ)-n := sub_nonneg.mpr (by exact_mod_cast le)
  have h' : 0 ≤ (N.choose 2:ℝ)-n.choose 2 := sub_nonneg.mpr (by exact_mod_cast Nat.choose_le_choose 2 le)
  unfold terms; positivity
private theorem terms_step (N n ext : ℕ) (d : ℝ) :
    terms N n ext d = ((ext+n:ℕ):ℝ)/d + terms N (n+1) ext d := by
  simp only [terms,Nat.choose_succ_succ,Nat.choose_one_right,Nat.cast_add,Nat.cast_one]; ring

def publicF : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ | .inl (.inr .F) => 1 | _ => 0
private def service (c : ℕ ⊕ HashIndex → ℕ) : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl i => c i | .inr (.inl ()) => 0 | .inr (.inr ()) => 1
private abbrev size (h : Hist u cap X) := ∑ i, (h.entries i).length
open private enc_eq from SecurityProofs.Figure5.ChallengeRepeatGame
open private allowed_cost key_cost from SecurityProofs.Figure5.G2CollisionSelected

private theorem allowed_fCost (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (ks : Keys u PK SK Z D)
    (h : Hist u cap (C×S)) (j : Fin u) (ct : C×S) :
    Within fCost (allowedDecaps (withDecap (SS:=SS) P w (Figure5GameSelected.selectedDec P w))
      (fun i => (ks i).2) h j ct) 1 := by
  unfold allowedDecaps
  split
  · trivial
  · apply Within.map
    obtain ⟨c,s⟩ := ct
    generalize (ks j).2 = key
    rcases key with ⟨sk,pk,fb,d⟩
    exact ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩

private theorem key_fCost (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (u : ℕ) :
    Within fCost (drawKeys (saltedFO (SS:=SS) P w).keygen u) 0 := by
  have free {Y : Type} (q : ProbComp Y) : Within fCost (liftM q : PublicComp (hashSpec D R K SS) Y) 0 := by
    induction q using OracleComp.inductionOn with
    | pure | failure => trivial
    | query_bind n x k ih => exact ⟨le_rfl,ih⟩
  have one : Within fCost (saltedFO (SS:=SS) P w).keygen 0 := by
    apply Within.bind (m:=0) (free P.keygen)
    rintro ⟨pk,sk⟩
    apply Within.bind (m:=0) (free (uniform Z))
    exact fun _ => ⟨le_rfl,fun _ => trivial⟩
  induction u with
  | zero => trivial
  | succ u ih =>
    apply Within.bind (m:=0) one
    intro x; exact Within.bind ih (m:=0) (fun _ => trivial)

private theorem play_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w) (ks : Keys u PK SK Z D)
    (A : OracleComp (Source u D R K SS C S) X) (h : Hist u cap (C×S)) (gc : GCache D R K)
    (fc : FCache SS) (hid rows fs : Finset Bits) (cov : Covers gc rows) (fcov : FCovers fc fs)
    (hs : hid.card ≤ size h) (extG extF qG qF : ℕ)
    (rg : Within (service rowCost) A qG) (rf : Within (service fCost) A qF)
    (rs : rows.card + qG ≤ extG + size h) (os : fs.card + qF ≤ extF)
    (post : X × Hist u cap (C×S) → Bool) :
    score (markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks A h >>= fun z => pure (post z)) gc fc hid ≤
      terms (u*cap) (size h) extG ((Fintype.card M:ℝ)*Fintype.card S) +
      terms (u*cap) (size h) extF ((Fintype.card S:ℝ)*Fintype.card K) := by
  let d₁ : ℝ := (Fintype.card M:ℝ)*Fintype.card S
  let d₂ : ℝ := (Fintype.card S:ℝ)*Fintype.card K
  have hd₁ : 0 ≤ d₁ := by dsimp [d₁]; positivity
  have hd₂ : 0 ≤ d₂ := by dsimp [d₂]; positivity
  induction A using OracleComp.inductionOn generalizing h gc fc hid rows fs qG qF with
  | pure _ =>
    change (win (pure false)).toReal ≤ _
    simpa using add_nonneg (nn (ext:=extG) (URepeated.count h) hd₁) (nn (ext:=extF) (URepeated.count h) hd₂)
  | failure =>
    change (win (pure false)).toReal ≤ _
    simpa using add_nonneg (nn (ext:=extG) (URepeated.count h) hd₁) (nn (ext:=extF) (URepeated.count h) hd₂)
  | query_bind i t k ih =>
    obtain ⟨cg,tg⟩ := rg; obtain ⟨cf,tf⟩ := rf
    simp only [markedPlayWith,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    have nb := add_nonneg (nn (ext:=extG) (URepeated.count h) hd₁) (nn (ext:=extF) (URepeated.count h) hd₂)
    rcases i with i|(⟨⟩|⟨⟩)
    · change score ((liftOriginal (OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i t)) >>=
        fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      change rowCost i ≤ qG at cg; change fCost i ≤ qF at cf
      apply ordinaryBoth _ _ gc fc hid rows fs cov fcov (rowCost i) (fCost i) (Within.one (O:=PublicOracles (hashSpec D R K SS)) (w:=rowCost) i t) (Within.one (O:=PublicOracles (hashSpec D R K SS)) (w:=fCost) i t) _ nb
      intro y g c r o hr ho sr so
      exact ih y h g c hid r o hr ho hs (qG-rowCost i) (qF-fCost i) (tg y) (tf y) (by omega) (by omega)
    · change score ((if r : (h.entries t).length < cap then markedEnc P w (ks t).1 >>=
        fun z => pure (z,h.record t z.1 r) else failure) >>= _) gc fc hid ≤ _
      by_cases room : (h.entries t).length < cap
      · rw [dif_pos room,bind_assoc]; simp only [pure_bind]; rw [enc_eq]
        let n := size h
        have he (ct : C×S) : size (h.record t ct room) = n+1 := URepeated.record h t ct room
        have hn : n+1 ≤ u*cap := by
          have lt := Finset.sum_lt_sum (s:=(Finset.univ : Finset (Fin u))) (f:=fun j => (h.entries j).length)
            (g:=fun _ => cap) (fun j _ => h.bounded j) ⟨t,Finset.mem_univ (show Fin u from t),room⟩
          simpa [n,size] using lt
        apply (challenge P w pair binds (ks t).1 _ gc fc hid rows fs cov fcov
          (terms (u*cap) (n+1) extG d₁ + terms (u*cap) (n+1) extF d₂)
          (add_nonneg (nn hn hd₁) (nn hn hd₂)) _).trans
        · rw [terms_step (u*cap) n extG d₁,terms_step (u*cap) n extF d₂]
          have lhs : (rows.card:ℝ) / d₁ ≤ ((extG+n:ℕ):ℝ)/d₁ :=
            div_le_div_of_nonneg_right (by exact_mod_cast (show rows.card ≤ extG+n by omega)) hd₁
          have sz := Finset.card_union_le hid fs
          have rhs : ((hid∪fs).card:ℝ) / d₂ ≤ ((extF+n:ℕ):ℝ)/d₂ :=
            div_le_div_of_nonneg_right (by exact_mod_cast (show (hid∪fs).card ≤ extF+n by omega)) hd₂
          linarith
        · intro c s key z g r cv sz
          have hs' : (insert (Figure5ChallengeRepeat.finish w c s key) hid).card ≤ size (h.record t (c,s) room) := by
            rw [he]; exact (Finset.card_insert_le ..).trans (Nat.add_le_add_right hs 1)
          have rs' : r.card + qG ≤ extG + size (h.record t (c,s) room) := by rw [he]; dsimp only [n]; omega
          have hih := ih ((c,s),z) (h.record t (c,s) room) g fc _ r fs cv fcov hs' qG qF (tg _) (tf _) rs' os
          rwa [he] at hih
      · rw [dif_neg room]
        change (win (pure false)).toReal ≤ _; simpa using nb
    · obtain ⟨j,ct⟩ := t
      change score ((liftOriginal (allowedDecaps (withDecap P w (Figure5GameSelected.selectedDec P w))
          (fun i => (ks i).2) h j ct) >>= fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      change 1 ≤ qG at cg; change 1 ≤ qF at cf
      apply ordinaryBoth _ _ _ _ hid rows fs cov fcov 1 1 (allowed_cost P w ks h j ct)
        (allowed_fCost P w ks h j ct) _ nb
      intro y g c r o hr ho sr so
      exact ih y h g c hid r o hr ho hs (qG-1) (qF-1) (tg y) (tf y) (by omega) (by omega)

def bound (N g f m s k : ℕ) : ℝ :=
  ((N:ℝ)*g + N.choose 2)/((m:ℝ)*s) + ((N:ℝ)*f + N.choose 2)/((s:ℝ)*k)

theorem early_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w)
    (u cap qG qF qD : ℕ) (A : Attack u PK D R K SS C S)
    (hg : ∀ pp, Within publicG₂ (A pp) qG) (hf : ∀ pp, Within publicF (A pp) qF)
    (hd : ∀ pp, Within decapsCost (A pp) qD) :
    score (markedWith P w (Figure5GameSelected.selectedDec P w) u cap A) ∅ ∅ ∅ ≤
      bound (u*cap) (qG+qD) (qF+qD) (Fintype.card M) (Fintype.card S) (Fintype.card K) := by
  have cg : (fun i => publicG₂ i + decapsCost i) = service rowCost := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  have cf : (fun i => publicF i + decapsCost i) = service fCost := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  unfold markedWith
  apply ordinaryBoth _ _ _ _ _ ∅ ∅ (fun _ h => by change false = true at h; contradiction)
    (fun _ h => by change false = true at h; contradiction) 0 0 (key_cost P w u)
    (key_fCost P w u) _ (by unfold bound; positivity)
  intro ks gc fc r o cr co sr so
  apply (play_bound P w pair binds ks (A fun j => (ks j).1) (Hist.empty : Hist u cap (C×S))
    gc fc ∅ r o cr co (by simp) (qG+qD) (qF+qD) (qG+qD) (qF+qD) _ _ _ _ (fun z => z.1)).trans_eq
  · simp [bound,terms,size,Hist.empty]
  · rw [←cg]; exact UEmbedSolver.within_add _ _ _ _ _ (hg _) (hd _)
  · rw [←cf]; exact UEmbedSolver.within_add _ _ _ _ _ (hf _) (hd _)
  · simpa [size,Hist.empty] using sr
  · simpa using so

variable [Fintype D] [Nonempty D]

/-- Arbitrary interleaving of all public hashes, all users' challenges and
decapsulations. The sole remaining event is a later ordinary F query whose
input was already used by an honest challenge. -/
theorem to_later (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w)
    (u cap qG qF qD : ℕ) (A : Attack u PK D R K SS C S)
    (hg : ∀ pp, Within publicG₂ (A pp) qG) (hf : ∀ pp, Within publicF (A pp) qF)
    (hd : ∀ pp, Within decapsCost (A pp) qD)
    (ok : probFailure (runROM (indCCA (saltedFO P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) u cap A)) ok ≤
      bound (u*cap) (qG+qD) (qF+qD) (Fintype.card M) (Fintype.card S) (Fintype.card K) +
        (win (laterEvent P w u cap A)).toReal := by
  apply (indCCA_to_selected_overlap P w u cap A ok).trans
  have split := marked_partition (markedWith P w (Figure5GameSelected.selectedDec P w) u cap A) ∅ ∅ ∅
  change (win (UChallenge.detectTree _ ∅ ∅)).toReal ≤ _
  unfold labelStage
  rw [split,ENNReal.toReal_add probOutput_ne_top probOutput_ne_top]
  exact add_le_add_left (early_bound P w pair binds u cap qG qF qD A hg hf hd) _

end
end Frodo.Security.Figure5EarlierFinal
