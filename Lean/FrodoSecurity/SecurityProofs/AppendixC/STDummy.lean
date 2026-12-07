import SecurityProofs.AppendixC.SaltGuess

/-! Full-tape bounds for Figure 7's shared (message,salt) hash. All users'
challenge slots occupy a single address space. Ordinary addresses include the
hash evaluations made by a simulated plaintext check. -/
namespace Frodo.Security.STDummy
open OracleComp DeferredSampling SaltCollision Finset
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {I M S X : Type} [Fintype I] [Fintype S] [Fintype M] [Nonempty S] [Nonempty M]

def fiber (salts : I → S) (s : S) : Finset I := univ.filter fun i => salts i = s

def overload (width : Nat) (salts : I → S) : Prop :=
  ∃ s, width < (fiber salts s).card

def repeated (salts : I → S) (messages : I → M) : Prop :=
  ¬ Function.Injective (fun i => (messages i,salts i))

def guessed (salts : I → S) (messages : I → M) (qs : Finset (M × S)) : Prop :=
  ∃ i, (messages i,salts i) ∈ qs

private theorem mean_filter {A : Type} [Fintype A] (p : A → Prop) :
    mean (fun a => if p a then (1:ℝ) else 0) = ((univ.filter p).card : ℝ)/Fintype.card A := by
  simp [mean,← sum_filter]

private def row (I : Type) [Fintype I] : Fin (Fintype.card I) ≃ I := (Fintype.equivFin I).symm

private def flat (I : Type) [Fintype I] : Slot 1 (Fintype.card I) ≃ I where
  toFun i := row I i.2
  invFun i := (0,(row I).symm i)
  left_inv i := by ext <;> simp
  right_inv i := by simp

private def reindex (I Y : Type) [Fintype I] : (I → Y) ≃ Tape 1 (Fintype.card I) Y :=
  Equiv.arrowCongr (flat I).symm (Equiv.refl Y)

theorem overload_bound (width : Nat) :
    mean (fun salts : I → S => if overload width salts then (1:ℝ) else 0) ≤
      ((Fintype.card I).choose (width+1) : ℝ)/(Fintype.card S:ℝ)^width := by
  let n := Fintype.card I
  let e := reindex I S
  have size (s : I → S) (v : S) :
      (fiber s v).card = (univ.filter (fun j : Fin n => e s (0,j) = v)).card := by
    apply Finset.card_bij' (fun i _ => (row I).symm i) (fun i _ => row I i)
    · intro i hi
      simpa [fiber,e,reindex,flat] using hi
    · intro i hi
      simpa [fiber,e,reindex,flat] using hi
    · simp
    · simp
  have same (s : I → S) : overload width s ↔ SaltMultiplicity.occurs width (e s) := by
    constructor
    · rintro ⟨v,h⟩
      exact ⟨0,v,(size s v) ▸ h⟩
    · rintro ⟨j,v,h⟩
      have eq : j = 0 := Subsingleton.elim _ _
      subst j
      exact ⟨v,(size s v).symm ▸ h⟩
  simp_rw [same]
  rw [DeferredSampling.mean_reindex e (fun f => if SaltMultiplicity.occurs width f then (1:ℝ) else 0),mean_filter]
  have hT : (0:ℝ) < Fintype.card (Tape 1 n S) := by exact_mod_cast Fintype.card_pos
  have hs : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ hT (pow_pos hs width)).mpr
  have hoc := SaltMultiplicity.overloaded_count 1 n width S
  simp only [one_mul] at hoc
  exact_mod_cast hoc

private def join : ((I → S) × (I → M)) ≃ Tape 1 (Fintype.card I) (M × S) where
  toFun x i := (x.2 (flat I i),x.1 (flat I i))
  invFun y := (fun i => (y ((flat I).symm i)).2,fun i => (y ((flat I).symm i)).1)
  left_inv := by rintro ⟨s,m⟩; simp
  right_inv := by intro y; funext i; simp

theorem repeated_bound :
    mean (fun s : I → S => mean (fun m : I → M => if repeated s m then (1:ℝ) else 0)) ≤
      ((Fintype.card I).choose 2 : ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  let e := join (I:=I) (S:=S) (M:=M)
  let n := Fintype.card I
  have same (z : (I → S) × (I → M)) : repeated z.1 z.2 ↔ e z ∈ bad 1 n (M × S) := by
    rw [repeated, mem_bad]
    constructor
    · intro h
      simp only [Function.Injective,not_forall] at h
      obtain ⟨i,j,eq,ne⟩ := h
      let a := (row I).symm i
      let b := (row I).symm j
      have ht (t : I) : e z (0,(row I).symm t) = (z.2 t,z.1 t) := by simp [e,join,flat]
      have n : a ≠ b := fun he => ne ((row I).symm.injective he)
      rcases lt_or_gt_of_ne n with h | h
      · exact ⟨0,a,b,h,(ht i).trans (eq.trans (ht j).symm)⟩
      · exact ⟨0,b,a,h,(ht j).trans (eq.symm.trans (ht i).symm)⟩
    · rintro ⟨j,a,b,h,equal⟩ hi
      exact h.ne ((row I).injective (hi equal))
  rw [← mean_prod (fun z : (I → S) × (I → M) => if repeated z.1 z.2 then (1:ℝ) else 0)]
  simp_rw [same]
  rw [DeferredSampling.mean_reindex e (fun f => if f ∈ bad 1 n (M × S) then (1:ℝ) else 0)]
  dsimp only [n] at *
  simp only [mean, ← sum_filter, sum_const, nsmul_eq_mul, mul_one, filter_mem_eq_inter, univ_inter]
  simpa [SaltCollision.probability] using birthday_bound 1 n M S

private def swapped (qs : Finset (M × S)) : Finset (S × M) := qs.map (Equiv.prodComm M S).toEmbedding

private theorem guess_hit (s : I → S) (m : I → M) (qs : Finset (M × S)) :
    decide (guessed s m qs) =
      SaltGuess.hit m (SaltGuess.candidates (fiber s) (swapped qs)) univ := by
  simp only [SaltGuess.hit,mem_univ,true_and]
  apply decide_eq_decide.mpr
  constructor
  · rintro ⟨i,hi⟩
    refine ⟨(i,m i),mem_biUnion.mpr ⟨(s i,m i),?_,mem_image.mpr ⟨i,by simp [fiber],rfl⟩⟩,rfl⟩
    exact mem_map.mpr ⟨(m i,s i),hi,rfl⟩
  · rintro ⟨⟨i,v⟩,hp,eq⟩
    obtain ⟨⟨r,w⟩,hq,hin⟩ := mem_biUnion.mp hp
    obtain ⟨l,hl,he⟩ := mem_image.mp hin
    obtain ⟨⟨m',s'⟩,hmem,hr⟩ := mem_map.mp hq
    change (s',m') = (r,w) at hr
    have hs := congrArg Prod.fst hr
    have hm := congrArg Prod.snd hr
    have hi := congrArg Prod.fst he
    have hv := congrArg Prod.snd he
    refine ⟨i,?_⟩
    convert hmem using 1
    ext
    · exact eq.trans (hv.symm.trans hm.symm)
    · exact (congrArg s hi.symm).trans ((mem_filter.mp hl).2.trans hs.symm)

variable [SelectableType (I → M)]
private theorem guesses_given (s : I → S) (p : ProbComp X) (Q : X → Finset (M × S))
    (q width : Nat) (budget : ∀ x, (Q x).card ≤ q) :
    (probOutput (do let m ← $ᵗ (I → M); let x ← p
                    return decide (guessed s m (Q x))) true).toReal ≤
      (q:ℝ)*width/Fintype.card M + (if overload width s then 1 else 0) := by
  split_ifs with bad
  · have one : ∀ t : ProbComp Bool, (probOutput t true).toReal ≤ 1 := fun t =>
      (ENNReal.toReal_mono (by simp) (probOutput_le_one (oa:=t) (x:=true))).trans_eq ENNReal.toReal_one
    exact (one _).trans (le_add_of_nonneg_left (by positivity))
  · simp only [add_zero]
    simp_rw [guess_hit]
    apply SaltGuess.fixed_bound (I:=I) p (fiber s) (fun x => swapped (Q x)) (fun _ _ => univ) q width
    · intro x; simpa [swapped] using budget x
    · intro x a ha; exact Nat.le_of_not_lt (fun h => bad ⟨a.1,h⟩)

variable [SelectableType (I → S)]

/-- The transcript can use every salt, the public hash table, and independent
encryption randomness. The private message tape is read only by the final test. -/
def game (transcript : (I → S) → ProbComp X) (queries : (I → S) → X → Finset (M × S)) :
    ProbComp Bool := do
  let s ← $ᵗ (I → S)
  let m ← $ᵗ (I → M)
  let x ← transcript s
  return decide (guessed s m (queries s x) ∨ repeated s m)

private theorem union_bound (p : ProbComp X) (a : X → Prop) (b : Prop) :
    (probOutput (p >>= fun x => pure (decide (a x ∨ b))) true).toReal ≤
      (probOutput (p >>= fun x => pure (decide (a x))) true).toReal + (if b then 1 else 0) := by
  by_cases h : b
  · simp only [if_pos h]
    have one : ∀ t : ProbComp Bool, (probOutput t true).toReal ≤ 1 := fun t =>
      (ENNReal.toReal_mono (by simp) probOutput_le_one).trans_eq ENNReal.toReal_one
    exact (one _).trans (le_add_of_nonneg_left ENNReal.toReal_nonneg)
  · simp [h]

/-- Uniform full tapes cover all possible visited slots, including adaptively
chosen challenges to different users. Each public address costs one guess. -/
theorem bound (p : (I → S) → ProbComp X) (Q : (I → S) → X → Finset (M × S))
    (q width : Nat) (budget : ∀ s x, (Q s x).card ≤ q) :
    (probOutput (game p Q) true).toReal ≤
      (q:ℝ)*width/Fintype.card M +
      ((Fintype.card I).choose (width+1):ℝ)/(Fintype.card S:ℝ)^width +
      ((Fintype.card I).choose 2:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  let guess := (q:ℝ)*width/Fintype.card M
  let bad := fun s : I → S => if overload width s then (1:ℝ) else 0
  let rep := fun (s : I → S) (m : I → M) => if repeated s m then (1:ℝ) else 0
  let hit := fun (s : I → S) (m : I → M) => (probOutput ((p s) >>= fun x =>
    pure (decide (guessed s m (Q s x)))) true).toReal
  unfold game
  rw [uniform_then]
  simp_rw [uniform_then]
  calc
    _ ≤ mean (fun s => mean (fun m => hit s m + rep s m)) :=
      mean_le _ _ (fun s => mean_le _ _ (fun m => union_bound (p s) _ _))
    _ = mean (fun s => mean (hit s)) + mean (fun s => mean (rep s)) := by
      simp_rw [DeferredSampling.mean_add_pointwise]
    _ ≤ mean (fun s => guess + bad s) + mean (fun s => mean (rep s)) := by
      apply add_le_add _ le_rfl
      apply mean_le
      intro s
      have h := guesses_given s (p s) (Q s) q width (budget s)
      rw [uniform_then] at h
      exact h
    _ = (guess + mean bad) + mean (fun s => mean (rep s)) := by
      rw [DeferredSampling.mean_add_pointwise,mean_const]
    _ ≤ _ := add_le_add (add_le_add le_rfl (overload_bound (I:=I) (S:=S) width))
      (repeated_bound (I:=I) (M:=M) (S:=S))

/-- The shared Figure 7 address space has u·cap slots and includes the public
hash queries issued by plaintext-check simulation. -/
theorem slots_bound {u cap : Nat} [SelectableType (Slot u cap → S)]
    [SelectableType (Slot u cap → M)] (p : (Slot u cap → S) → ProbComp X)
    (Q : (Slot u cap → S) → X → Finset (M × S)) (qG qP width : Nat)
    (budget : ∀ s x, (Q s x).card ≤ qG + qP) :
    (probOutput (game p Q) true).toReal ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      ((u*cap).choose (width+1):ℝ)/(Fintype.card S:ℝ)^width +
      ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  simpa [Slot] using bound p Q (qG+qP) width budget

end
end Frodo.Security.STDummy
