import SecurityProofs.Figure5.EarlierGame

/-! The first complete-ciphertext replay against an earlier permitted
decapsulation is charged to the independently drawn challenge salt. -/
namespace Frodo.Security.Figure5Earlier
open Games STChallenge OracleSpec OracleComp USimulation DeferredSampling
open Frodo.Security.Figure5Game (Keys Source Attack)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000

section probability
variable {I α : Type} {H : OracleSpec I} [DecidableEq I] [H.DecidableEq] [∀ i, SelectableType (H.range i)]

private def closed (p : PublicComp H Bool) (c : H.QueryCache) : ProbComp Bool :=
  closeAt p c >>= fun z => pure z.1
private abbrev score (p : PublicComp H Bool) (c : H.QueryCache) := (probOutput (closed p c) true).toReal

private theorem bind_limit (p : PublicComp H α) (f : α → PublicComp H Bool) (c : H.QueryCache)
    (v : ℝ) (nonneg : 0 ≤ v) (h : ∀ x ch, score (f x) ch ≤ v) : score (p >>= f) c ≤ v := by
  simp only [score,closed,close_bind,bind_assoc]
  exact STChance.bounded_continuation _ _ v nonneg (fun x => h x.1 x.2)

private theorem uniform_score [Fintype α] [Nonempty α] (f : α → PublicComp H Bool) (c : H.QueryCache) :
    score ((liftM (uniform α) : PublicComp H α) >>= f) c = mean (fun x => score (f x) c) := by
  letI : SelectableType α := finiteSampler α
  have hcl : closed ((liftM (uniform α) : PublicComp H α) >>= f) c =
      (($ᵗ α) >>= fun x => closed (f x) c) := by
    unfold closed
    rw [close_bind, close_coin, bind_assoc, bind_assoc]
    simp only [pure_bind]
    rfl
  unfold score
  rw [hcl]
  exact uniform_then (O:=α) (fun x => closed (f x) c) true

private theorem score_le_one (p : PublicComp H Bool) (c : H.QueryCache) : score p c ≤ 1 := by
  exact (ENNReal.toReal_mono (by simp) probOutput_le_one).trans_eq ENNReal.toReal_one
end probability

private theorem salt_charge {S : Type} [DecidableEq S] [Fintype S] [Nonempty S]
    (xs : List S) (n : ℕ) (lengthBound : xs.length ≤ n) (f : S → ℝ) (rest : ℝ)
    (nonneg : 0 ≤ rest) (bounded : ∀ s, f s ≤ 1) (miss : ∀ s, s ∉ xs → f s ≤ rest) :
    mean f ≤ rest + (n:ℝ)/Fintype.card S := by
  let B := xs.toFinset
  calc
    _ ≤ mean (fun s => rest + (if s ∈ B then (1:ℝ) else 0)) := by
      apply mean_le
      intro s
      by_cases h : s ∈ xs
      · simpa [B,h] using (bounded s).trans (by linarith : (1:ℝ) ≤ rest+1)
      · simpa [B,h] using miss s h
    _ = rest + (B.card:ℝ)/Fintype.card S := by
      unfold mean
      rw [Finset.sum_add_distrib,add_div]
      simp [Fintype.card_ne_zero, mul_div_cancel_right₀]
    _ ≤ _ := by
      apply add_le_add_right
      apply div_le_div_of_nonneg_right _ (by positivity)
      exact_mod_cast ((List.toFinset_card_le xs).trans lengthBound)

variable {PK SK C M Salt D R K S SS α : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]
  [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

private def allowance (h : Hist u cap (C × Salt)) (limit : ℕ) :=
  (NoiseTape.remaining h : ℝ) * ((limit:ℝ)/Fintype.card Salt)

private theorem budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (b : Bool)
    (ks : Keys u PK SK S D) (A : OracleComp (Source u D R K SS C Salt) α)
    (n limit : ℕ) (bound : Within decapCost A n) (h : Hist u cap (C × Salt)) (seen : List (C × Salt))
    (len : seen.length + n ≤ limit) (cache : (hashSpec D R K SS).QueryCache) :
    score (play P w b ks true A (fun _ => false) h seen) cache ≤ allowance h limit := by
  have pos (h : Hist u cap (C × Salt)) : 0 ≤ allowance h limit := by unfold allowance; positivity
  induction A using OracleComp.inductionOn generalizing n h seen cache with
  | pure x =>
    change score (pure false) cache ≤ _
    simpa only [score,closed,close_pure,pure_bind,probOutput_pure,Bool.true_eq_false,ite_false,
      ENNReal.toReal_zero] using pos h
  | failure =>
    change score failure cache ≤ _
    simpa [score,closed,closeAt,StateT.run_failure'] using pos h
  | query_bind t x k ih =>
    obtain ⟨cost,tail⟩ := bound
    rcases t with t|(⟨⟩|⟨⟩)
    · exact bind_limit _ _ _ _ (pos _) (fun v ch => ih v n (tail v) h seen len ch)
    · change Fin u at x
      change score (if room : (h.entries x).length < cap then _ else _) cache ≤ _
      split
      next room =>
        apply bind_limit _ _ _ _ (pos _)
        intro m ch
        rw [uniform_score]
        let rest := ((NoiseTape.remaining h - 1 : ℕ) : ℝ) * ((limit:ℝ)/Fintype.card Salt)
        have restPos : 0 ≤ rest := by dsimp [rest]; positivity
        have update (ct : C × Salt) : allowance (h.record x ct room) limit = rest := by
          have eq := NoiseTape.remaining_record h x ct room
          unfold allowance rest
          rw [show NoiseTape.remaining h - 1 = NoiseTape.remaining (h.record x ct room) by omega]
        have total : rest + (limit:ℝ)/Fintype.card Salt = allowance h limit := by
          have eq : cap - (h.entries x).length ≤ NoiseTape.remaining h :=
            Finset.single_le_sum (f:=fun i => cap - (h.entries i).length) (fun _ _ => Nat.zero_le _) (Finset.mem_univ x)
          have positive : 0 < NoiseTape.remaining h := by omega
          unfold rest allowance
          rw [Nat.cast_sub (by omega),Nat.cast_one,sub_mul,one_mul,sub_add_cancel]
        rw [← total]
        apply salt_charge (seen.map Prod.snd) limit (by simpa using (show seen.length ≤ limit by omega))
          _ _ restPos (fun _ => score_le_one _ _)
        intro s noSalt
        apply bind_limit _ _ _ _ restPos
        rintro ⟨c,v⟩ ch'
        have noCt : (c,s) ∉ seen := fun hm => noSalt (List.mem_map_of_mem hm)
        simp only [noCt,decide_false,Bool.and_false,Bool.false_eq_true,if_false]
        apply bind_limit (liftM (uniform SS)) _ _ _ restPos
        intro z ch''
        let reply := ((c,s), if b then z else v)
        exact (ih reply n (tail reply) (h.record x (c,s) room) seen len ch'').trans_eq (update (c,s))
      next => simpa [score,closed,closeAt,StateT.run_failure'] using pos h
    · obtain ⟨j,ct⟩ := x
      change 1 ≤ n at cost
      apply bind_limit _ _ _ _ (pos _)
      intro v ch
      apply ih v (n-1) (tail v) h _ _ ch
      split <;> simp_all only [List.length_cons] <;> omega

/-- For either real or random challenge keys, the stopped probability of a
new challenge matching any previously permitted decapsulation ciphertext
under any key is at most u·cap·qD divided by the number of salts. -/
theorem branch_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (b : Bool) (A : Attack u PK D R K SS C Salt) (qD : ℕ)
    (bound : ∀ pk, Within decapCost (A pk) qD) :
    (probOutput (runROM (branch P w u cap b true A (fun _ => false))) true).toReal ≤
      ((u * cap * qD : ℕ) : ℝ) / Fintype.card Salt := by
  rw [rom_eq]
  change score _ _ ≤ _
  unfold branch
  apply bind_limit _ _ _ _ (by positivity)
  intro ks ch
  have h := budget P w b ks (A fun j => (ks j).1) qD qD (bound _)
    (Hist.empty : Hist u cap (C × Salt)) [] (by simp) ch
  simpa [allowance,NoiseTape.remaining,Hist.empty,mul_div_assoc] using h

end
end Frodo.Security.Figure5Earlier
