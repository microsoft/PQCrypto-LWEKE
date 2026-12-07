import SecurityProofs.Figure5.RevealIND

/-! Test a bounded list of message guesses in an ordinary one-challenge IND-CPA game. -/
namespace Frodo.Security.Figure5RevealListIND
open Figure5RevealIND Games OracleComp OracleSpec STChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {PK SK C M R X : Type} [Fintype M] [Nonempty M] [DecidableEq M] [SelectableType R]

abbrev Attack (PK C M : Type) := PK → C → ProbComp (List M)

/-- The baseline recovery experiment with the ordinary base encryption coins. -/
def recover (q : ℕ) (P : ExplicitPKE PK SK C M R) (A : Attack PK C M) : ProbComp Bool := do
  let k ← P.keygen
  let m ← Games.uniform M
  let r ← $ᵗ R
  let guess ← A k.1 (P.encrypt k.1 m r)
  return decide (m ∈ guess.take q)

def adversary (dummy : M) (q : ℕ) (A : Attack PK C M) (pub : Fin 1 → PK) : OracleComp (Env M C) Bool := do
  let m ← privateDraw (Games.uniform M)
  let c ← OracleComp.lift (query (spec:=Env M C) (.inr ()) ((0 : Fin 1),dummy,m))
  let guess ← privateDraw (repair [] (A (pub 0) c))
  return decide (m ∈ guess.take q)

private def branch (P : ExplicitPKE PK SK C M R) (dummy : M) (q : ℕ) (A : Attack PK C M) (b : Bool) : ProbComp Bool := do
  let k ← P.keygen
  let m ← Games.uniform M
  let r ← $ᵗ R
  let guess ← repair [] (A k.1 (P.encrypt k.1 (if b then m else dummy) r))
  return decide (m ∈ guess.take q)

private theorem play_adversary (P : ExplicitPKE PK SK C M R) (pub : Fin 1 → PK) (b : Bool)
    (dummy : M) (q : ℕ) (A : Attack PK C M) :
    play (cpaHandler (STBaseIND.plain (STU.ofFrodo P)) pub b) (adversary dummy q A pub) (Hist.empty : Hist 1 1 Unit) =
      (do let m ← (liftM (Games.uniform M) : PublicComp STBaseIND.Trivial M)
          let r ← liftM ($ᵗ R)
          let v ← liftM (repair [] (A (pub 0) (P.encrypt (pub 0) (if b then m else dummy) r)))
          return (decide (m ∈ v.take q),first)) := by
  unfold adversary
  rw [play_draw]
  congr 1; funext m
  rw [STChallenge.play_challenge _ _ _ _ _ _ _ (by decide)]
  simp only [STBaseIND.plain,STU.ofFrodo,PKE.enc,STU.Base.enc,bind_assoc,pure_bind,play_draw]
  rfl

theorem closed (P : ExplicitPKE PK SK C M R) (dummy : M) (q : ℕ) (A : Attack PK C M) :
    runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy q A)) =
      STChallenge.bitGame (branch P dummy q A) := by
  have kg : (STBaseIND.plain (STU.ofFrodo P)).keygen = liftM P.keygen := rfl
  rw [STChallenge.rom_eq]
  simp only [Games.indCPA,drawKeys,bind_assoc,pure_bind,kg,play_adversary,STChallenge.bitGame,branch,
    STChallenge.close_bind,STChallenge.close_coin,STChallenge.close_pure]
  rfl

private theorem branch_ok (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (q : ℕ) (A : Attack PK C M) (b : Bool) : probFailure (branch P dummy q A b) = 0 := by
  simp [branch,probFailure_bind_eq_tsum,repair_total,Games.uniform,total]

theorem complete (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (q : ℕ) (A : Attack PK C M) :
    probFailure (runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy q A))) = 0 := by
  rw [closed]
  simp [STChallenge.bitGame,probFailure_bind_eq_tsum,branch_ok P total,Games.uniform]

private theorem repaired (P : ExplicitPKE PK SK C M R) (dummy : M) (q : ℕ) (A : Attack PK C M) :
    searchAdvantage (recover q P A) ≤ searchAdvantage (branch P dummy q A true) := by
  apply ENNReal.toReal_mono probOutput_ne_top
  apply lift_le; intro k
  apply lift_le; intro m
  apply lift_le; intro r
  simp only [probOutput_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum (fun v => mul_le_mul_right' (repair_larger [] _ v) _)

private theorem guessing (P : ExplicitPKE PK SK C M R) (dummy : M) (q : ℕ) (A : Attack PK C M) :
    searchAdvantage (branch P dummy q A false) ≤ (q : ℝ) / (Fintype.card M : ℝ) := by
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro k
  let p := ($ᵗ R) >>= fun r => repair [] (A k.1 (P.encrypt k.1 dummy r))
  change (probOutput (Games.uniform M >>= fun m => ($ᵗ R) >>= fun r =>
    repair [] (A k.1 (P.encrypt k.1 dummy r)) >>= fun v => pure (decide (m ∈ v.take q))) true).toReal ≤ _
  have swap := STChance.output_comm (Games.uniform M) p (fun m v => pure (decide (m ∈ v.take q))) true
  simp only [p,bind_assoc] at swap
  rw [swap]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro r
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro v
  rw [UCCAAverage.uniform_mass]
  classical
  unfold DeferredSampling.mean
  apply div_le_div_of_nonneg_right _ (by positivity)
  have count : (∑ x : M, (if x ∈ v.take q then (1 : ℝ) else 0)) = (v.take q).toFinset.card := by
    rw [Finset.sum_boole]
    have eq : Finset.univ.filter (fun x => x ∈ v.take q) = (v.take q).toFinset := by ext; simp
    simp [eq]
  simpa only [probOutput_pure,eq_comm (a:=true),decide_eq_true_eq,apply_ite ENNReal.toReal,ENNReal.toReal_one,
    ENNReal.toReal_zero,count,Nat.cast_le] using
      (show ((v.take q).toFinset.card : ℝ) ≤ q by
         exact_mod_cast (List.toFinset_card_le _).trans (List.length_take_le _ _))

/-- A list of at most `q` guesses costs at most `q / |M|` against an independent message. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (q : ℕ) (A : Attack PK C M) :
    searchAdvantage (recover q P A) ≤
      indAdvantage (runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy q A)))
        (complete P total dummy q A) + (q : ℝ) / (Fintype.card M : ℝ) := by
  let tr := branch P dummy q A
  have ok : probFailure (bitGame tr) = 0 := (closed P dummy q A) ▸ complete P total dummy q A
  have h := STChallenge.bit_game_bound tr ok
  simp only [Games.indAdvantage_eq] at h ⊢
  rw [closed]
  exact (repaired P dummy q A).trans (h.trans (add_le_add_right (guessing P dummy q A) _))

end
end Frodo.Security.Figure5RevealListIND
