import SecurityProofs.Figure5.EarlierFinal

/-! One honest challenge in the stopped all-oracle program. A previously
allocated G₂ row costs a message/salt guess. Otherwise the fresh prekey is
independent of the salt, encryption coins, and every prior F input. -/
namespace Frodo.Security.Figure5EarlierFinal
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5CrossReject
open Figure5G2Tracked (Covers PairSuffix possible possible_risk put_one put_two)
open DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1100000
variable {D R K SS X Y C M S Z PK SK : Type}
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype K] [Nonempty K] [Fintype SS] [Nonempty SS] [Fintype Z] [Nonempty Z] [DecidableEq C] [DecidableEq S]

private theorem uniformScore [Fintype X] [Nonempty X] (f : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) :
    score (liftOriginal (liftM (Games.uniform X)) >>= f) gc fc hid = mean (fun x => score (f x) gc fc hid) := by
  rw [draw]; exact UCCAAverage.uniform_mass _ _

private theorem read1 (a : Bits) (f : D → Program D R K SS X) (gc : GCache D R K) (fc : FCache SS)
    (hid rows : Finset Bits) (cov : Covers gc rows) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ d g, Covers g rows → score (f d) g fc hid ≤ b) :
    score (liftOriginal (originalQuery .G₁ a) >>= f) gc fc hid ≤ b := by
  change (win (match gc .G₁ a with
    | some v => observe early (f v) gc fc hid
    | none => ($ᵗ D) >>= fun v => observe early (f v) (gc.cacheQuery .G₁ a v) fc hid)).toReal ≤ b
  cases eq : gc .G₁ a with
  | some v => exact next v gc cov
  | none => exact STChance.bounded_continuation _ _ _ hb (fun y => next y _ (put_one gc rows a y cov))

private theorem read2 (a : Bits) (f : R×K → Program D R K SS X) (gc : GCache D R K) (fc : FCache SS)
    (hid : Finset Bits) :
    score (liftOriginal (originalQuery .G₂ a) >>= f) gc fc hid = match gc .G₂ a with
    | some v => score (f v) gc fc hid
    | none => mean (fun v : R×K => score (f v) (gc.cacheQuery .G₂ a v) fc hid) := by
  change (win (match gc .G₂ a with
    | some v => observe early (f v) gc fc hid
    | none => ($ᵗ (R×K)) >>= fun v => observe early (f v) (gc.cacheQuery .G₂ a v) fc hid)).toReal = _
  cases eq : gc .G₂ a with
  | some => rfl
  | none => exact uniform_then _ _

private theorem hidden (a : Bits) (f : SS → Program D R K SS X) (gc : GCache D R K) (fc : FCache SS)
    (hid fs : Finset Bits) (fcov : FCovers fc fs) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ z, score (f z) gc fc (insert a hid) ≤ b) :
    score (Figure5Game.hidden a >>= f) gc fc hid ≤ (if a ∈ hid ∪ fs then 1 else 0) + b := by
  change (win (if a ∈ hid then pure true else if (fc () a).isSome then pure true else
    (($ᵗ SS) >>= fun y => observe early (f y) gc fc (insert a hid)))).toReal ≤ _
  by_cases present : a ∈ hid
  · simp [present,hb]
  · rw [if_neg present]
    by_cases live : (fc () a).isSome
    · simp [live,fcov a live,hb]
    · rw [if_neg live]
      apply (STChance.bounded_continuation _ _ b hb next).trans
      exact le_add_of_nonneg_left (by split <;> norm_num)

/-- Both earlier ordinary F addresses and earlier honest challenge F
addresses are charged by one split between cached and fresh G₂ rows. -/
theorem challenge (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (binds : Figure5PriorInputs.Binds w) (pk : PK)
    (f : (C×S)×SS → Program D R K SS X) (gc : GCache D R K) (fc : FCache SS)
    (hid rows fs : Finset Bits) (cov : Covers gc rows) (fcov : FCovers fc fs) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ c s k z g r, Covers g r → r.card ≤ rows.card+1 →
      score (f ((c,s),z)) g fc (insert (Figure5ChallengeRepeat.finish w c s k) hid) ≤ b) :
    score (Figure5ChallengeRepeat.encQuery P w pk f) gc fc hid ≤
      (rows.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) +
      ((hid ∪ fs).card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) + b := by
  unfold Figure5ChallengeRepeat.encQuery
  rw [uniformScore]; simp_rw [uniformScore]
  let old := hid ∪ fs
  let indicator := fun m s => if possible w rows (m,s) then (1:ℝ) else 0
  let fresh := fun m s => mean (fun v : R×K => Figure5PriorInputs.test w old (P.encrypt pk m v.1) s v.2)
  have fresh_nn (m : M) (s : S) : 0 ≤ fresh m s := by
    unfold fresh mean
    exact div_nonneg (Finset.sum_nonneg (fun _ _ => by unfold Figure5PriorInputs.test; split <;> norm_num)) (by positivity)
  have summed : mean (fun m => mean (fun s => indicator m s + fresh m s + b)) ≤
      (rows.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) +
      (old.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) + b := by
    have h := (mean_le _ (fun _ : M => (old.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K))
      (fun m => Figure5PriorInputs.fresh P w binds pk m old)).trans_eq (mean_const _)
    simp_rw [UCCAAverage.mean_add,mean_const]
    exact add_le_add_left (add_le_add (possible_risk w pair rows) h) b
  apply le_trans _ summed
  apply mean_le; intro m; apply mean_le; intro s
  have nn : 0 ≤ indicator m s + fresh m s + b :=
    add_nonneg (add_nonneg (by dsimp only [indicator]; split <;> norm_num) (fresh_nn m s)) hb
  apply read1 _ _ gc fc hid rows cov _ nn
  intro d g covered
  let a := Figure5Public.addr w m s d
  rw [read2]
  change (match g .G₂ a with | some v => _ | none => _) ≤ _
  cases eq : g .G₂ a with
  | some v =>
    have pos : possible w rows (m,s) := ⟨d,covered a (by simp [eq])⟩
    change _ ≤ (if possible w rows (m,s) then 1 else 0) + fresh m s + b
    rw [if_pos pos]; unfold score
    exact (ENNReal.toReal_mono (by norm_num : (1:ℝ≥0∞) ≠ ⊤) probOutput_le_one).trans
      (by rw [ENNReal.toReal_one]; linarith [fresh_nn m s])
  | none =>
    apply le_trans (b:=fresh m s + b) _ (by
      apply add_le_add_left; exact le_add_of_nonneg_left (by dsimp [indicator]; split <;> norm_num))
    rw [show fresh m s+b = mean (fun v : R×K => Figure5PriorInputs.test w old (P.encrypt pk m v.1) s v.2+b) from
      (URepeated.mean_plus ..).symm]
    apply mean_le; intro v
    apply hidden _ _ _ fc hid fs fcov b hb; intro z
    exact next _ _ _ z _ (insert a rows) (put_two g rows a v covered) (Finset.card_insert_le ..)

end
end Frodo.Security.Figure5EarlierFinal
