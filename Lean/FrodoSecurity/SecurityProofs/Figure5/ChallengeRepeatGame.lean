import SecurityProofs.Figure5.ChallengeRepeat

/-! A birthday bound on two honest final-hash addresses in the Figure 4/5
first-overlap experiment with adaptive interleaving across all users. -/
namespace Frodo.Security.Figure5ChallengeRepeat
open OracleComp OracleSpec Games Figure5Game Figure5GameROM Figure5GameStage URepeated
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {PK SK C M Salt S D R K SS X Y : Type}
  [SelectableType D] [SelectableType (R × K)] [SelectableType SS]
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

private theorem enc_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK)
    (f : (C × Salt) × SS → Program D R K SS X) :
    markedEnc P w pk >>= f = encQuery P w pk f := by
  simp only [markedEnc,prepareEnc,encQuery,liftOriginal,simulateQ_bind,simulateQ_pure,
    Function.comp_def,bind_assoc,pure_bind]

private def potential (N n : ℕ) (S : Type) [Fintype S] : ℝ :=
  ((N.choose 2 : ℝ) - n.choose 2)/Fintype.card S

private theorem potential_nonneg (h : n ≤ N) : 0 ≤ potential N n Salt :=
  div_nonneg (sub_nonneg.mpr (by exact_mod_cast Nat.choose_le_choose 2 h)) (by positivity)

private theorem potential_step (N n : ℕ) :
    potential N n Salt = (n:ℝ)/Fintype.card Salt + potential N (n+1) Salt := by
  simp only [potential,Nat.choose_succ_succ,Nat.choose_one_right,Nat.cast_add]
  ring

private abbrev size (h : Hist u cap X) := ∑ j, (h.entries j).length

private theorem play_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binds : bindsSalt w)
    (decap : Decap PK SK C Salt S D R K SS) (ks : Keys u PK SK S D)
    (A : OracleComp (Source u D R K SS C Salt) X) (h : Hist u cap (C × Salt))
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (hs : hid.card ≤ size h)
    (post : X × Hist u cap (C × Salt) → Bool) :
    score (markedPlayWith P w decap ks A h >>= fun z => pure (post z)) gc fc hid ≤
      potential (u*cap) (size h) Salt := by
  induction A using OracleComp.inductionOn generalizing h gc fc hid with
  | pure x => simpa [markedPlayWith,score,watchTree,firstTree,StateT.run'_eq] using potential_nonneg (Salt:=Salt) (count h)
  | failure => simpa [markedPlayWith,score,watchTree,firstTree,StateT.run'_eq,StateT.run_failure'] using potential_nonneg (Salt:=Salt) (count h)
  | query_bind i t k ih =>
    simp only [markedPlayWith,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases i with i | (⟨⟩ | ⟨⟩)
    · change score ((liftOriginal (OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i t)) >>=
        fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      exact ordinary _ _ _ _ _ _ (potential_nonneg (count h)) (fun y g c => ih y h g c hid hs)
    · change score ((if r : (h.entries t).length < cap then
        markedEnc P w (ks t).1 >>= fun z => pure (z,h.record t z.1 r) else failure) >>= _) gc fc hid ≤ _
      by_cases room : (h.entries t).length < cap
      · rw [dif_pos room,bind_assoc]
        simp only [pure_bind]
        rw [enc_eq]
        let n := size h
        have he (ct : C × Salt) : size (h.record t ct room) = n + 1 := record h t ct room
        have hn : n + 1 ≤ u*cap := by
          have lt := Finset.sum_lt_sum (s:=(Finset.univ : Finset (Fin u))) (f:=fun j => (h.entries j).length)
            (g:=fun _ => cap) (fun j _ => h.bounded j) ⟨t, Finset.mem_univ (show Fin u from t), room⟩
          simpa [n,size] using lt
        have hb : 0 ≤ potential (u*cap) (n+1) Salt := potential_nonneg hn
        apply (challenge_bound P w binds _ _ gc fc hid _ hb _).trans
        · rw [potential_step (u*cap) n]
          apply add_le_add_left
          apply div_le_div_of_nonneg_right _ (by positivity)
          exact_mod_cast Finset.card_image_le.trans hs
        · intro c s key z g cache
          have hs' : (insert (finish w c s key) hid).card ≤ size (h.record t (c,s) room) := by
            rw [he]; exact (Finset.card_insert_le ..).trans (Nat.add_le_add_right hs 1)
          have hih := ih ((c,s),z) (h.record t (c,s) room) g cache _ hs'
          rwa [he] at hih
      · rw [dif_neg room]; simp [score,watchTree,firstTree,StateT.run'_eq,StateT.run_failure',potential_nonneg (Salt:=Salt) (count h)]
    · obtain ⟨j,ct⟩ := t
      change score ((liftOriginal (allowedDecaps (withDecap P w decap) (fun i => (ks i).2) h j ct) >>=
        fun v => pure (v,h)) >>= _) gc fc hid ≤ _
      simp only [bind_assoc,pure_bind]
      exact ordinary _ _ _ _ _ _ (potential_nonneg (count h)) (fun y g c => ih y h g c hid hs)

/-- Exact repeated-address component of the existing marked Figure 5 game.
Key generation, public queries, challenge scheduling, decapsulation and early
aborts retain their original semantics. -/
theorem repeated_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binds : bindsSalt w)
    (decap : Decap PK SK C Salt S D R K SS) (u cap : ℕ) (A : Attack u PK D R K SS C Salt) :
    (probOutput (URepeated.watch (labelStage (markedWith P w decap u cap A))) true).toReal ≤
      ((u*cap).choose 2 : ℝ) / Fintype.card Salt := by
  change score _ ∅ ∅ ∅ ≤ _
  unfold markedWith
  apply ordinary _ _ _ _ _ _ (by positivity)
  intro ks g c
  simpa [potential,size,Hist.empty] using play_bound P w binds decap ks (A fun j => (ks j).1)
    (Hist.empty : Hist u cap (C × Salt)) g c ∅ (by simp) (fun z => z.1)

/-- A specified set of user rows contributes at most its total number of
logged addresses to the next challenge's collision risk. Taking a singleton
gives the selected user's own-row count, and taking its complement gives the
count for other users at that point of the execution. -/
theorem challenge_rows (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binds : bindsSalt w)
    (pk : PK) (f : (C × Salt) × SS → Program D R K SS X) (users : Finset (Fin u))
    (rows : Fin u → List Bits) (gc : GCache D R K) (fc : FCache SS) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ c s k z g cache, score (f ((c,s),z)) g cache
      (insert (finish w c s k) (users.biUnion fun i => (rows i).toFinset)) ≤ b) :
    score (encQuery P w pk f) gc fc (users.biUnion fun i => (rows i).toFinset) ≤
      ((∑ j ∈ users, (rows j).length : ℕ):ℝ) / Fintype.card Salt + b := by
  apply (challenge_bound P w binds pk f gc fc _ b hb hf).trans
  apply add_le_add_left
  apply div_le_div_of_nonneg_right _ (by positivity)
  exact_mod_cast Finset.card_image_le.trans (Finset.card_biUnion_le.trans
    (Finset.sum_le_sum fun j _ => List.toFinset_card_le (rows j)))

/-- The global collision numerator consists of all same-user unordered pairs
and every pair of slots from distinct users. -/
theorem slot_pairs (u cap : ℕ) :
    (u*cap).choose 2 = u * cap.choose 2 + u.choose 2 * cap^2 := by
  have poly (n : ℕ) : (n.choose 2 : ℝ) = (n:ℝ)*((n:ℝ)-1)/2 := by
    induction n with
    | zero => norm_num
    | succ n ih =>
      rw [Nat.choose_succ_succ,Nat.choose_one_right]
      push_cast; rw [ih]; ring
  have eq : ((u*cap).choose 2 : ℝ) = (u:ℝ)*cap.choose 2 + (u.choose 2:ℝ)*(cap:ℝ)^2 := by
    rw [poly,poly,poly,Nat.cast_mul]; ring
  exact_mod_cast eq

/-- The residual event includes only an ordinary-versus-honest first overlap
in the selected-address experiment. -/
def otherOverlap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) : ProbComp Bool :=
  URepeated.other (labelStage (markedWith P w (Figure5GameSelected.selectedDec P w) u cap A))

variable [Fintype D] [Fintype (R × K)] [Nonempty D] [Nonempty (R × K)]

theorem to_other (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binds : bindsSalt w)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (saltedFO P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) u cap A)) ok ≤
      ((u*cap).choose 2 : ℝ)/Fintype.card Salt + (probOutput (otherOverlap P w u cap A) true).toReal := by
  apply (indCCA_to_selected_overlap P w u cap A ok).trans
  unfold selectedOverlap overlapWith otherOverlap
  rw [touch_split,ENNReal.toReal_add probOutput_ne_top probOutput_ne_top]
  exact add_le_add_left (repeated_bound P w binds _ u cap A) _

attribute [local instance] Figure5Profile.bytesSampler

/-- All IETF profiles, with the exact salt length of each profile. -/
theorem profile (p : Frodo.KEM.Profile) (h : Frodo.Ietf.Primitives) (u cap : ℕ)
    (A : Figure5Profile.Attacker p u)
    (ok : probFailure (runROM (indCCA (saltedFO (Figure5Profile.pke p h) (Figure5Profile.wire p)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (Figure5Profile.pke p h) (Figure5Profile.wire p)) u cap A)) ok ≤
      ((u*cap).choose 2 : ℝ)/(2:ℝ)^(8*p.saltBytes) +
        (probOutput (otherOverlap (Figure5Profile.pke p h) (Figure5Profile.wire p) u cap A) true).toReal := by
  have card : Fintype.card (Figure5Profile.Salt p) = 2^(8*p.saltBytes) := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.saltBytes),Fintype.card_fun,Fintype.card_fin]
    simp only [Fintype.card_fin,pow_mul]
    rfl
  simpa only [card,Nat.cast_pow,Nat.cast_ofNat] using
    to_other (Figure5Profile.pke p h) (Figure5Profile.wire p) (profile_binds p) u cap A ok

end
end Frodo.Security.Figure5ChallengeRepeat
