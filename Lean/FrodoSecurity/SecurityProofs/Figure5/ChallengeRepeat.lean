import SecurityProofs.Figure5.GameSelected
import SecurityProofs.Figure5.DecapExclusion
import SecurityProofs.AppendixC.URepeated
import SecurityProofs.AppendixC.UCCAAverage

/-! First repeated honest final-hash inputs in the actual adaptive Figure 5
experiment. A second use of a bound address requires the new salt to be one
already present in the Figure 4 challenge history. -/
namespace Frodo.Security.Figure5ChallengeRepeat
open OracleComp OracleSpec Games Figure5Game Figure5GameROM Figure5GameStage URepeated DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
abbrev Bits := List Bool
abbrev FCache (SS : Type) := UChallenge.Cache Bits SS
variable {D R K SS X Y Z : Type} [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

def score (p : Program D R K SS X) (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) :=
  (probOutput (watchTree ((simulateQ labels p).run' gc).run fc hid) true).toReal

private theorem step (i : (ℕ ⊕ HashIndex) ⊕ Unit) (a : (Marked D R K SS).domain i)
    (f : (Marked D R K SS).range i → Program D R K SS X) (gc : GCache D R K) :
    (simulateQ labels (OracleComp.lift (query (spec:=Marked D R K SS) i a) >>= f)).run' gc =
    ((labels.impl (query i a)).run gc >>= fun (y,g) => (simulateQ labels (f y)).run' g) := by
  simp only [simulateQ_bind,simulateQ_query,Function.comp_def,StateT.run'_eq,StateT.run_bind,map_bind]
  rw [show simulateQ labels (OracleComp.lift (query (spec:=Marked D R K SS) i a)) = _ from simulateQ_query labels (query i a)]

private theorem coin_program (d : ProbComp X) (f : X → Program D R K SS Y) (gc : GCache D R K) :
    (simulateQ labels (liftOriginal (liftM d) >>= f)).run' gc =
      ((liftM d : UChallenge.Prog Bits SS X) >>= fun y => (simulateQ labels (f y)).run' gc) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => simp [liftOriginal,StateT.run'_eq,StateT.run_failure']
  | query_bind n a k ih =>
    change (simulateQ labels (((OracleComp.lift (query (spec:=Marked D R K SS) (.inl (.inl n)) a)) >>= fun x =>
      liftOriginal (liftM (k x))) >>= f)).run' gc = _
    rw [bind_assoc,step]
    change (((UChallenge.coin n a >>= fun v => pure (v,gc)) >>= _) : UChallenge.Prog Bits SS Y) = _
    simp only [bind_assoc,pure_bind]
    change (UChallenge.coin n a >>= _) = ((UChallenge.coin n a >>= fun x => liftM (k x)) >>= _)
    rw [bind_assoc]
    exact congrArg (fun co => UChallenge.coin n a >>= co) (funext ih)

private theorem draw (d : ProbComp X) (f : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) :
    score (liftOriginal (liftM d) >>= f) gc fc hid =
      (probOutput (d >>= fun x => watchTree ((simulateQ labels (f x)).run' gc).run fc hid) true).toReal := by
  unfold score; rw [coin_program,first_draw]

private theorem ordinaryF (a : Bits) (f : SS → Program D R K SS X)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ y fc', score (f y) gc fc' hid ≤ b) :
    score (OracleComp.lift (query (spec:=Marked D R K SS) (.inl (.inr .F)) a) >>= f) gc fc hid ≤ b := by
  unfold score; rw [step]
  change (probOutput (watchTree (((UChallengeGame.label (.inl a) >>= fun v => pure (v,gc)) >>= _).run) fc hid) true).toReal ≤ _
  simp only [bind_assoc,pure_bind]
  change (probOutput (firstTree true (.roll (.query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (.inr ()) (.inl a)) _) fc hid) true).toReal ≤ _
  rw [firstTree]
  by_cases hit : a ∈ hid
  · simpa [hit] using hb
  · rw [if_neg hit]; cases h : fc () a with
    | some y => exact hf _ _
    | none => exact STChance.bounded_continuation _ _ _ hb (fun y => hf _ _)

private theorem cachedBound (i : GIndex) (a : (GSpec D R K).domain i)
    (f : (GSpec D R K).range i → Program D R K SS X)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (b : ℝ)
    (hb : 0 ≤ b) (hf : ∀ y g, score (f y) g fc hid ≤ b) :
    (probOutput (watchTree (((cached (H:=((Bits ⊕ Bits) →ₒ SS)) i a).run gc >>=
      fun (y,g) => (simulateQ labels (f y)).run' g).run) fc hid) true).toReal ≤ b := by
  cases h : gc i a with
  | some y =>
    have hrun : (cached (H:=((Bits ⊕ Bits) →ₒ SS)) i a).run gc = pure (y, gc) := by
      change (match gc i a with | some v => pure (v, gc) | none => _) = _; rw [h]
    rw [hrun, pure_bind]
    exact hf y gc
  | none =>
    have hrun : (cached (H:=((Bits ⊕ Bits) →ₒ SS)) i a).run gc =
        (liftM ($ᵗ ((GSpec D R K).range i)) >>= fun v => pure (v, gc.cacheQuery i a v)) := by
      change (match gc i a with | some v => pure (v, gc) | none => _) = _; rw [h]
    rw [hrun, bind_assoc]
    simp only [pure_bind, watchTree, first_draw]
    exact STChance.bounded_continuation _ _ _ hb (fun y => hf _ _)

/-- An ordinary original Figure 5 subprogram can stop the repetition observer
at an ordinary overlap, or resume it in updated caches and unchanged hidden history. -/
theorem ordinary (p : PublicComp (hashSpec D R K SS) X) (f : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ x gc' fc', score (f x) gc' fc' hid ≤ b) :
    score (liftOriginal p >>= f) gc fc hid ≤ b := by
  induction p using OracleComp.inductionOn generalizing gc fc with
  | pure x => simpa [liftOriginal] using hf x gc fc
  | failure => simpa [liftOriginal,score,StateT.run'_eq,StateT.run_failure',watchTree,firstTree] using hb
  | query_bind i a k ih =>
    change score ((OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) a) >>= fun v => liftOriginal (k v)) >>= f) _ _ _ ≤ _
    rw [bind_assoc]
    rcases i with n | (⟨⟩ | ⟨⟩ | ⟨⟩)
    · change score (liftOriginal (liftM (OracleComp.lift (query (spec:=unifSpec) n a))) >>= _) _ _ _ ≤ _
      rw [draw]; exact STChance.bounded_continuation _ _ _ hb (fun y => ih y _ _)
    · unfold score; rw [step]; exact cachedBound .G₁ a (fun y => liftOriginal (k y) >>= f) gc fc hid b hb (fun y g => ih y g fc)
    · unfold score; rw [step]; exact cachedBound .G₂ a (fun y => liftOriginal (k y) >>= f) gc fc hid b hb (fun y g => ih y g fc)
    · exact ordinaryF a (fun y => liftOriginal (k y) >>= f) gc fc hid b hb (fun y c => ih y gc c)

variable {PK SK C M Salt S : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

abbrev finish (w : Wire PK C M Salt D K S) (c : C) (s : Salt) (k : K) : Bits :=
  w.ct c ++ w.salt s ++ w.key k

/-- Only the salt field of an honest final-hash input needs to be recoverable. -/
def bindsSalt (w : Wire PK C M Salt D K S) : Prop :=
  ∀ c s k c' s' k', finish w c s k = finish w c' s' k' → s = s'

theorem profile_binds (p : Frodo.KEM.Profile) : bindsSalt (Figure5Profile.wire p) := by
  intro c s k c' s' k' eq
  exact congrArg (fun z => z.2.1) (Figure5Wire.finish_address_inj p
    (a₁:=(c,s,k)) (a₂:=(c',s',k')) eq)

/-- A mathematical projection used to count collisions. The participant
continues to use the original byte string. -/
def saltOf (w : Wire PK C M Salt D K S) (a : Bits) : Salt :=
  if h : ∃ s, ∃ c k, finish w c s k = a then h.choose else Classical.choice ‹Nonempty Salt›

theorem saltOf_finish (w : Wire PK C M Salt D K S) (binds : bindsSalt w) (c : C) (s : Salt) (k : K) :
    saltOf w (finish w c s k) = s := by
  have h : ∃ t, ∃ c' k', finish w c' t k' = finish w c s k := ⟨s,c,k,rfl⟩
  rw [saltOf,dif_pos h]
  obtain ⟨c',k',eq⟩ := h.choose_spec
  exact binds _ _ _ _ _ _ eq

private theorem uniformScore [Fintype X] [Nonempty X] (f : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) :
    score (liftOriginal (liftM (Games.uniform X)) >>= f) gc fc hid =
      mean (fun x => score (f x) gc fc hid) := by
  rw [draw]
  exact UCCAAverage.uniform_mass _ _

private theorem hidden_bound (a : Bits) (f : SS → Program D R K SS X)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ y, score (f y) gc fc (insert a hid) ≤ b) :
    score (hidden a >>= f) gc fc hid ≤ (if a ∈ hid then 1 else 0) + b := by
  unfold score Figure5Game.hidden; rw [step]
  change (probOutput (watchTree (((UChallengeGame.label (.inr a) >>= fun v => pure (v,gc)) >>= _).run) fc hid) true).toReal ≤ _
  simp only [bind_assoc,pure_bind]
  change (probOutput (firstTree true (.roll (.query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (.inr ()) (.inr a)) _) fc hid) true).toReal ≤ _
  rw [firstTree]
  by_cases hit : a ∈ hid
  · simp [hit,hb]
  · simp only [if_neg hit,zero_add]
    split
    · simpa using hb
    · exact STChance.bounded_continuation _ _ _ hb hf

def encQuery (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK)
    (f : (C × Salt) × SS → Program D R K SS X) : Program D R K SS X := do
  let m ← liftOriginal (liftM (Games.uniform M))
  let s ← liftOriginal (liftM (Games.uniform Salt))
  let d ← liftOriginal (originalQuery .G₁ (w.pk pk))
  let rk ← liftOriginal (originalQuery .G₂ (w.digest d ++ w.msg m ++ w.salt s))
  let c := P.encrypt pk m rk.1
  let z ← hidden (finish w c s rk.2)
  f ((c,s),z)

/-- The risk at an issued challenge is the number of distinct salts among
the earlier marked addresses, divided by the size of the salt space. -/
theorem challenge_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binds : bindsSalt w)
    (pk : PK) (f : (C × Salt) × SS → Program D R K SS X)
    (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ c s k z gc' fc', score (f ((c,s),z)) gc' fc' (insert (finish w c s k) hid) ≤ b) :
    score (encQuery P w pk f) gc fc hid ≤ ((hid.image (saltOf w)).card : ℝ)/Fintype.card Salt + b := by
  unfold encQuery
  rw [uniformScore]
  apply (mean_le _ (fun _ : M => ((hid.image (saltOf w)).card : ℝ)/Fintype.card Salt + b) _).trans_eq (mean_const _)
  intro m; rw [uniformScore]
  let vals := hid.image (saltOf w)
  have avg : mean (fun s : Salt => if s ∈ vals then (1:ℝ) else 0) = (vals.card:ℝ)/Fintype.card Salt := by
    simp [mean,← Finset.sum_filter]
  rw [←avg,←mean_plus]
  apply mean_le; intro s
  have bn : 0 ≤ (if s ∈ vals then (1:ℝ) else 0) + b := by split <;> linarith
  apply ordinary _ _ _ _ _ _ bn; intro d gc' fc'
  apply ordinary _ _ _ _ _ _ bn; intro rk gc'' fc''
  apply (hidden_bound _ _ _ _ _ b hb (fun z => hf _ _ _ z _ _)).trans
  apply add_le_add_left
  by_cases hit : finish w (P.encrypt pk m rk.1) s rk.2 ∈ hid
  · have h := Finset.mem_image_of_mem (saltOf w) hit
    rw [saltOf_finish w binds] at h
    rw [if_pos hit,if_pos (show s ∈ vals from h)]
  · rw [if_neg hit]; split <;> norm_num

end
end Frodo.Security.Figure5ChallengeRepeat
