import SecurityProofs.Figure5.G2CollisionTracked
import SecurityProofs.Figure5.PriorInputs

/-! Risk of a repeated honest final input in the stopped Figure 5 game.
The G₂-hit case can result from a previous public, decapsulation, or challenge
query. A fresh G₂ row contributes an independent prekey. -/
namespace Frodo.Security.Figure5G2Tracked
open Games OracleComp OracleSpec DeferredSampling Figure5Game Figure5GameROM Figure5GameStage
  Figure5ChallengeRepeat URepeated Figure5G2Collision
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK C M S D K Z R SK SS X : Type}

def PairSuffix (w : Wire PK C M S D K Z) :=
  ∀ {m m' s s' d d'}, Figure5Public.addr w m s d = Figure5Public.addr w m' s' d' → (m,s) = (m',s')

def possible (w : Wire PK C M S D K Z) (old : Finset Bits) (z : M×S) : Prop :=
  ∃ d, Figure5Public.addr w z.1 z.2 d ∈ old

private def pickAddress (w : Wire PK C M S D K Z) (old : Finset Bits) (z : M×S) : Bits :=
  if h : possible w old z then Figure5Public.addr w z.1 z.2 h.choose else []

theorem possible_risk [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    (w : Wire PK C M S D K Z) (unique : PairSuffix w) (old : Finset Bits) :
    mean (fun m => mean (fun s => if possible w old (m,s) then (1:ℝ) else 0)) ≤
      (old.card:ℝ) / ((Fintype.card M:ℝ)*Fintype.card S) := by
  let src := Finset.univ.filter (possible w old)
  have inj : Set.InjOn (pickAddress w old) (src : Set (M×S)) := by
    intro x hx y hy eq
    have px := (Finset.mem_filter.mp hx).2
    have py := (Finset.mem_filter.mp hy).2
    simp only [pickAddress,dif_pos px,dif_pos py] at eq
    exact unique eq
  have sub : src.image (pickAddress w old) ⊆ old := by
    intro a ha
    obtain ⟨z,hz,rfl⟩ := Finset.mem_image.mp ha
    have h := (Finset.mem_filter.mp hz).2
    simpa only [pickAddress,dif_pos h] using h.choose_spec
  have sz := Finset.card_le_card sub
  rw [Finset.card_image_of_injOn inj] at sz
  rw [← mean_prod (fun z : M×S => if possible w old z then (1:ℝ) else 0)]
  simpa [mean,src,← Finset.sum_filter,Fintype.card_prod] using
    div_le_div_of_nonneg_right (by exact_mod_cast sz : (src.card:ℝ) ≤ old.card)
      (by positivity : 0 ≤ (Fintype.card M:ℝ)*Fintype.card S)

open private hidden_bound uniformScore from SecurityProofs.Figure5.ChallengeRepeat
variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [Fintype SS] [Nonempty SS] [Fintype Z] [Nonempty Z] [DecidableEq C] [DecidableEq S]

/-- In every continuation the cover of queried G₂ addresses increases by at
most one. The public G₁ digest may match another key's digest. -/
theorem challenge (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pair : PairSuffix w) (sk : Figure5PriorInputs.Binds w) (pk : PK)
    (f : (C×S)×SS → Program D R K SS X) (gc : GCache D R K) (fc : FCache SS)
    (hid rows : Finset Bits) (cov : Covers gc rows) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ c s k z g cache r, Covers g r → r.card ≤ rows.card+1 →
      score (f ((c,s),z)) g cache (insert (finish w c s k) hid) ≤ b) :
    score (encQuery P w pk f) gc fc hid ≤ (rows.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) +
      (hid.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) + b := by
  unfold encQuery
  rw [uniformScore]
  simp_rw [uniformScore]
  let indicator := fun m s => if possible w rows (m,s) then (1:ℝ) else 0
  let fresh := fun m s => mean (fun v : R×K => Figure5PriorInputs.test w hid (P.encrypt pk m v.1) s v.2)
  have fresh_nn (m : M) (s : S) : 0 ≤ fresh m s := by
    unfold fresh mean
    exact div_nonneg (Finset.sum_nonneg (fun _ _ => by unfold Figure5PriorInputs.test; split <;> norm_num)) (by positivity)
  have summed : mean (fun m => mean (fun s => indicator m s + fresh m s + b)) ≤
      (rows.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) +
      (hid.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) + b := by
    have hs := possible_risk w pair rows
    have hf := (mean_le _ (fun _ : M => (hid.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K))
      (fun m => Figure5PriorInputs.fresh P w sk pk m hid)).trans_eq (mean_const _)
    simp_rw [UCCAAverage.mean_add,mean_const]
    exact add_le_add_left (add_le_add hs hf) b
  apply le_trans _ summed
  apply mean_le; intro m; apply mean_le; intro s
  have nn : 0 ≤ indicator m s + fresh m s + b :=
    add_nonneg (add_nonneg (by dsimp only [indicator]; split <;> norm_num) (fresh_nn m s)) hb
  apply first_read _ _ gc fc hid rows cov _ nn
  intro d g covered
  let a := Figure5Public.addr w m s d
  change score (rawTwo a _) g fc hid ≤ _
  rw [two_cases]
  cases eq : g .G₂ a with
  | some v =>
    have pos : possible w rows (m,s) := ⟨d,covered a (by simp [eq])⟩
    change _ ≤ (if possible w rows (m,s) then 1 else 0) + fresh m s + b
    rw [if_pos pos]
    unfold score
    exact (ENNReal.toReal_mono (by norm_num : (1:ℝ≥0∞) ≠ ⊤) probOutput_le_one).trans
      (by rw [ENNReal.toReal_one]; linarith [fresh_nn m s])
  | none =>
    apply le_trans (b:=fresh m s + b) _ (by
      apply add_le_add_left; exact le_add_of_nonneg_left (by dsimp [indicator]; split <;> norm_num))
    rw [show fresh m s+b = mean (fun v : R×K => Figure5PriorInputs.test w hid (P.encrypt pk m v.1) s v.2+b) from
      (URepeated.mean_plus ..).symm]
    apply mean_le; intro v
    apply hidden_bound _ _ _ _ _ b hb
    intro z
    exact next _ _ _ z _ fc (insert a rows) (put_two g rows a v covered) (Finset.card_insert_le ..)

end
end Frodo.Security.Figure5G2Tracked
