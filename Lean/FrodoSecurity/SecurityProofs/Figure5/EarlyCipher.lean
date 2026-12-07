import SecurityProofs.Figure5.MaskReplay
import SecurityProofs.Figure5.PriorInputsROM
import SecurityProofs.Figure5.MessageCodec

/-! Probability that a new honest ciphertext matches an earlier
decapsulation query. A cached derivation address costs a message/salt
guess. With fresh encryption coins, injectivity in the plaintext gives
the same denominator for a collision of complete ciphertexts. -/
namespace Frodo.Security.Figure5EarlyCipher
open Games OracleComp OracleSpec DeferredSampling JointROM UCCAAverage
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]

abbrev H (D R K SS : Type) := hashSpec D R K SS
abbrev win (p : ProbComp Bool) := (probOutput p true).toReal
abbrev test (old : Finset (C×S)) (ct : C×S) : ℝ := if ct ∈ old then 1 else 0

private theorem count (f : M×S → C×S) (inj : Function.Injective f) (old : Finset (C×S)) :
    mean (fun v => test old (f v)) ≤ (old.card:ℝ) / ((Fintype.card M:ℝ)*Fintype.card S) := by
  let pre := Finset.univ.filter (fun z => f z ∈ old)
  have sub : pre.image f ⊆ old := by
    intro x hx
    obtain ⟨v,hv,rfl⟩ := Finset.mem_image.mp hx
    exact (Finset.mem_filter.mp hv).2
  have n := Finset.card_le_card sub
  rw [Finset.card_image_of_injective _ inj] at n
  have eq : mean (fun v => test old (f v)) = (pre.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
    simp [mean,test,pre,← Finset.sum_filter,Fintype.card_prod]
  exact eq.le.trans (div_le_div_of_nonneg_right (by exact_mod_cast n) (by positivity))

theorem fresh (P : ExplicitPKE PK SK C M R) (pk : PK) (inj : ∀ r, Function.Injective (fun m => P.encrypt pk m r))
    (old : Finset (C×S)) :
    mean (fun m => mean (fun s => mean (fun v : R×K => test old (P.encrypt pk m v.1,s)))) ≤
      (old.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  simp_rw [← mean_prod (fun ms : M×S => mean (fun v : R×K => test old (P.encrypt pk ms.1 v.1,ms.2)))]
  rw [mean_comm]
  apply (mean_le _ (fun _ => _) _).trans_eq (mean_const _)
  intro v
  apply count
  intro x y eq
  exact Prod.ext (inj v.1 (congrArg Prod.fst eq)) (congrArg (fun z : C×S => z.2) eq)

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def checked (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (gc : List Bool → Option (R×K)) (old : Finset (C×S)) (d : D) (m : M) (s : S) : ProbComp Bool := do
  let v ← Figure5PriorInputs.answer (gc (addr w m s d))
  return decide ((P.encrypt pk m v.1,s) ∈ old)

private theorem cell (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (gc : List Bool → Option (R×K)) (gs : Finset (List Bool)) (old : Finset (C×S))
    (covers : ∀ a, (gc a).isSome → a ∈ gs) (d : D) (m : M) (s : S) :
    win (checked P w pk gc old d m s) ≤
      (if addr w m s d ∈ gs then 1 else 0) + mean (fun v : R×K => test old (P.encrypt pk m v.1,s)) := by
  by_cases inside : addr w m s d ∈ gs
  · rw [if_pos inside]
    apply (ENNReal.toReal_mono (by norm_num : (1:ℝ≥0∞) ≠ ⊤) probOutput_le_one).trans
    simp only [ENNReal.toReal_one,le_add_iff_nonneg_right]
    unfold mean
    exact div_nonneg (Finset.sum_nonneg fun _ _ => by unfold test; split <;> norm_num) (by positivity)
  · have miss : gc (addr w m s d) = none := by
      cases eq : gc _ with
      | none => rfl
      | some v => exact (inside (covers _ (by simp [eq]))).elim
    simp only [if_neg inside,zero_add,checked,miss,Figure5PriorInputs.answer,win,uniform_then]
    apply mean_le; intro v
    simp [test,probOutput_pure,apply_ite ENNReal.toReal]

theorem conditional (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (sep : Figure5G2Collision.Separated w) (inj : ∀ r, Function.Injective (fun m => P.encrypt pk m r))
    (gc : List Bool → Option (R×K)) (gs : Finset (List Bool)) (old : Finset (C×S))
    (covers : ∀ a, (gc a).isSome → a ∈ gs) (d : D) :
    mean (fun m => mean (fun s => win (checked P w pk gc old d m s))) ≤
      ((gs.card:ℝ)+old.card)/((Fintype.card M:ℝ)*Fintype.card S) := by
  apply (mean_le _ _ (fun m => mean_le _ _ (fun s => cell P w pk gc gs old covers d m s))).trans
  simp_rw [mean_add]
  rw [add_div]
  exact add_le_add (Figure5G2Collision.risk w sep d gs) (fresh P pk inj old)

private def trial (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (old : Finset (C×S)) : PublicComp (H D R K SS) Bool := do
  let d ← hquery .G₁ (w.pk pk)
  let m ← liftM (uniform M)
  let s ← liftM (uniform S)
  let v ← hquery .G₂ (addr w m s d)
  return decide ((P.encrypt pk m v.1,s) ∈ old)

private theorem given (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (c : (H D R K SS).QueryCache) (old : Finset (C×S)) (d : D) (m : M) (s : S) :
    win (close c (hquery .G₂ (addr w m s d) >>= fun v => pure (decide ((P.encrypt pk m v.1,s) ∈ old)))) =
      win (checked P w pk (c .G₂) old d m s) := by
  cases e : c .G₂ (addr w m s d) with
  | some v => erw [hit_step (H:=H D R K SS) c .G₂ _ v e]; simp [close,checked,Figure5PriorInputs.answer,e]
  | none =>
    erw [miss_step (H:=H D R K SS) c .G₂ _ e]; simp [close,checked,Figure5PriorInputs.answer,e]

open private Figure5PriorInputs.pass from SecurityProofs.Figure5.PriorInputsROM

private theorem given_digest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (sep : Figure5G2Collision.Separated w) (inj : ∀ r, Function.Injective (fun m => P.encrypt pk m r))
    (c : (H D R K SS).QueryCache) (gs : Finset (List Bool)) (old : Finset (C×S))
    (covers : ∀ a, (c .G₂ a).isSome → a ∈ gs) (d : D) :
    win (close c (do
      let m ← liftM (uniform M)
      let s ← liftM (uniform S)
      let v ← hquery .G₂ (addr w m s d)
      return decide ((P.encrypt pk m v.1,s) ∈ old))) ≤
      ((gs.card:ℝ)+old.card)/((Fintype.card M:ℝ)*Fintype.card S) := by
  unfold win
  rw [Figure5PriorInputs.pass,uniform_mass]
  simp_rw [Figure5PriorInputs.pass,uniform_mass]
  change mean (fun m => mean (fun s => win _)) ≤ _
  calc
    _ = mean (fun m => mean (fun s => win (checked P w pk (c .G₂) old d m s))) := by
      apply congrArg mean; funext m
      apply congrArg mean; funext s
      exact given P w pk c old d m s
    _ ≤ _ := conditional P w pk sep inj (c .G₂) gs old covers d

variable [Fintype D] [Nonempty D] [Fintype SS] [Nonempty SS] [Fintype Z] [Nonempty Z]
private instance fin (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
private instance ne (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

open private ROMExt.covered ROMExt.reachable ROMExt.covered_mean from SecurityProofs.Shared.ROMExt
open private Figure5DecapGuessROM.atTable Figure5DecapGuessROM.asTables from SecurityProofs.Figure5.DecapGuessROM

private theorem trial_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (c : (H D R K SS).QueryCache) (old : List (C×S)) :
    win (close c ((saltedFO P w).encaps pk >>= fun e => pure (decide (e.1 ∈ old)))) =
    win (close c (trial P w pk old.toFinset)) := by
  let a : PublicComp (H D R K SS) Bool := (saltedFO P w).encaps pk >>= fun e => pure (decide (e.1 ∈ old))
  let b : PublicComp (H D R K SS) Bool := trial P w pk old.toFinset
  let sc : ROMExt.Cover (H D R K SS) := fun i => ROMExt.reachable a.run i ∪ ROMExt.reachable b.run i
  have ca : ROMExt.covered sc a := fun i x mem => Finset.mem_union_left _ mem
  have cb : ROMExt.covered sc b := fun i x mem => Finset.mem_union_right _ mem
  change (probOutput (close c a) true).toReal = (probOutput (close c b) true).toReal
  rw [ROMExt.covered_mean a sc ca,ROMExt.covered_mean b sc cb]; apply congrArg mean; funext t
  simp only [Figure5DecapGuessROM.atTable]
  let T := Figure5DecapGuessROM.asTables (ROMExt.complete sc c t)
  have fix {Y : Type} (x : ProbComp Y) : fixedTable T (liftM x) = x := UChallengeGame.unif_forward _ _
  change win (fixedTable T a) = win (fixedTable T b)
  simp only [a,b,saltedFO,trial,sfoEncAt,fixed_bind,fix,fixed_g1,fixed_g2,fixed_pure,fixed_f,
    bind_assoc,pure_bind,addr,List.mem_toFinset]
  repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [fixed_f] | rw [pure_bind]
  apply congrArg win
  apply congrArg ((uniform M).bind); funext m
  apply congrArg ((uniform S).bind); funext s
  repeat' first | rw [fixed_g2] | rw [fixed_f] | rw [pure_bind]

theorem encaps_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (sep : Figure5G2Collision.Separated w) (inj : ∀ r, Function.Injective (fun m => P.encrypt pk m r))
    (c : (H D R K SS).QueryCache) (gs : Finset (List Bool)) (old : List (C×S))
    (covers : ∀ a, (c .G₂ a).isSome → a ∈ gs) :
    win (close c ((saltedFO P w).encaps pk >>= fun e => pure (decide (e.1 ∈ old)))) ≤
      ((gs.card:ℝ)+old.length)/((Fintype.card M:ℝ)*Fintype.card S) := by
  rw [trial_law]; unfold trial
  suffices bound : _ ≤ ((gs.card:ℝ)+old.toFinset.card)/((Fintype.card M:ℝ)*Fintype.card S) by
    exact bound.trans (div_le_div_of_nonneg_right (add_le_add_right (by exact_mod_cast List.toFinset_card_le old) _) (by positivity))
  cases eq : c .G₁ (w.pk pk) with
  | some d =>
    erw [hit_step (H:=H D R K SS) c .G₁ _ d eq]
    exact given_digest P w pk sep inj c gs old.toFinset covers d
  | none =>
    erw [miss_step (H:=H D R K SS) c .G₁ _ eq]
    apply STChance.bounded_continuation _ _ _ (by positivity)
    intro d
    exact given_digest P w pk sep inj (c.cacheQuery .G₁ (w.pk pk) d) gs old.toFinset covers d

end
end Frodo.Security.Figure5EarlyCipher
