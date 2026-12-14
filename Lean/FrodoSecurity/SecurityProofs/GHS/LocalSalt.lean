import SecurityProofs.AppendixC.STDummy

/-! Distinct public keys restrict a guessed hash address to one user's salt
fiber. A repeated hidden address also requires two slots of the same user. -/
namespace Frodo.Security.GHS.LocalSalt
open OracleComp DeferredSampling SaltCollision Finset
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK M S X : Type} {u cap : ℕ} [Fintype S] [Nonempty S] [Fintype M] [Nonempty M]

abbrev guessed (pub : Fin u → PK) (s : Tape u cap S) (m : Tape u cap M)
    (qs : Finset ((PK × M) × S)) :=
  STDummy.guessed s (fun i => (pub i.1,m i)) qs

abbrev repeated (pub : Fin u → PK) (s : Tape u cap S) (m : Tape u cap M) :=
  STDummy.repeated s (fun i => (pub i.1,m i))

private def fiber (pub : Fin u → PK) (s : Tape u cap S) (a : PK × S) : Finset (Slot u cap) :=
  univ.filter fun i => (pub i.1,s i) = a

private theorem fiber_le (pub : Fin u → PK) (inj : Function.Injective pub)
    (s : Tape u cap S) (width : ℕ) (ok : ¬ SaltMultiplicity.occurs width s) (a : PK × S) :
    (fiber pub s a).card ≤ width := by
  by_cases h : (fiber pub s a).Nonempty
  · obtain ⟨i,hi⟩ := h
    have e : (pub i.1,s i) = a := (mem_filter.mp hi).2
    refine (card_le_card ?_).trans (SaltGuess.tagged_le s width ok (i.1,a.2))
    rintro ⟨j,k⟩ hk
    have key : (pub j,s (j,k)) = a := (mem_filter.mp hk).2
    have same : j = i.1 := inj (congrArg Prod.fst (key.trans e.symm))
    subst j
    exact mem_map.mpr ⟨k,mem_filter.mpr ⟨mem_univ _,congrArg Prod.snd key⟩,rfl⟩
  · simp [not_nonempty_iff_eq_empty.mp h]

private def rotate (qs : Finset ((PK × M) × S)) : Finset ((PK × S) × M) :=
  qs.image (fun a => ((a.1.1,a.2),a.1.2))

private theorem guess_hit (pub : Fin u → PK) (s : Tape u cap S) (m : Tape u cap M)
    (qs : Finset ((PK × M) × S)) :
    decide (guessed pub s m qs) =
      SaltGuess.hit m (SaltGuess.candidates (fiber pub s) (rotate qs)) univ := by
  let : DecidableEq (Slot u cap) := Classical.typeDecidableEq _
  simp only [SaltGuess.hit,mem_univ,true_and]
  apply decide_eq_decide.mpr
  constructor
  · rintro ⟨i,hi⟩
    refine ⟨(i,m i),mem_biUnion.mpr ⟨((pub i.1,s i),m i),?_,
      mem_image.mpr ⟨i,by simp [fiber],rfl⟩⟩,rfl⟩
    exact mem_image.mpr ⟨((pub i.1,m i),s i),hi,rfl⟩
  · rintro ⟨⟨i,v⟩,hp,hv⟩
    obtain ⟨a,ha,hin⟩ := mem_biUnion.mp hp
    obtain ⟨⟨⟨k,w⟩,t⟩,hmem,rfl⟩ := mem_image.mp ha
    obtain ⟨l,hl,e⟩ := mem_image.mp hin
    change (l,w) = (i,v) at e
    obtain ⟨rfl,rfl⟩ := Prod.mk.inj e
    change m l = w at hv
    have hs : (pub l.1,s l) = (k,t) := (mem_filter.mp hl).2
    obtain ⟨rfl,rfl⟩ := Prod.mk.inj hs
    exact ⟨l,by simpa only [hv] using hmem⟩

private def join : (Tape u cap S × Tape u cap M) ≃ Tape u cap (M × S) where
  toFun z i := (z.2 i,z.1 i)
  invFun t := (fun i => (t i).2,fun i => (t i).1)
  left_inv _ := rfl
  right_inv _ := rfl

theorem repeated_bound (pub : Fin u → PK) (inj : Function.Injective pub) :
    mean (fun s : Tape u cap S => mean (fun m : Tape u cap M =>
      if repeated pub s m then (1:ℝ) else 0)) ≤
      (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) := by
  let e := join (u:=u) (cap:=cap) (M:=M) (S:=S)
  have same (z : Tape u cap S × Tape u cap M) :
      repeated pub z.1 z.2 ↔ e z ∈ bad u cap (M × S) := by
    rw [repeated, STDummy.repeated, mem_bad]
    constructor
    · intro h
      simp only [Function.Injective,not_forall] at h
      obtain ⟨⟨i,j⟩,⟨k,l⟩,eq,ne⟩ := h
      have keys : i = k := inj (congrArg (fun a => a.1.1) eq)
      subst k
      have hl : j ≠ l := fun he => ne (by rw [he])
      have equal : e z (i,j) = e z (i,l) := congrArg (fun a => (a.1.2,a.2)) eq
      rcases lt_or_gt_of_ne hl with hj | hj
      · exact ⟨i,j,l,hj,equal⟩
      · exact ⟨i,l,j,hj,equal.symm⟩
    · rintro ⟨i,j,k,hjk,equal⟩ hi
      have eq : (i,j) = (i,k) := hi (congrArg (fun a => ((pub i,a.1),a.2)) equal)
      exact hjk.ne (congrArg Prod.snd eq)
  rw [← mean_prod (fun z : Tape u cap S × Tape u cap M =>
    if repeated pub z.1 z.2 then (1:ℝ) else 0)]
  simp_rw [same]
  let f := fun t => if t ∈ bad u cap (M × S) then (1:ℝ) else 0
  have changeTape : mean (fun z => f (e z)) = mean f := by
    unfold mean
    rw [e.sum_comp,Fintype.card_congr e]
  refine changeTape.trans_le ?_
  simp only [f,mean,← sum_filter,sum_const,nsmul_eq_mul,mul_one,filter_mem_eq_inter,univ_inter]
  exact birthday_bound u cap M S

variable [SelectableType (Tape u cap S)] [SelectableType (Tape u cap M)]

def game (pub : Fin u → PK) (transcript : Tape u cap S → ProbComp X)
    (queries : Tape u cap S → X → Finset ((PK × M) × S)) : ProbComp Bool := do
  let s ← $ᵗ (Tape u cap S)
  let m ← $ᵗ (Tape u cap M)
  let x ← transcript s
  return decide (guessed pub s m (queries s x) ∨ repeated pub s m)

private theorem mean_add {Y : Type} [Fintype Y] (f g : Y → ℝ) :
    mean (fun y => f y + g y) = mean f + mean g := by
  simp only [mean, sum_add_distrib, add_div]

/-- The transcript can use the full salt tape, including unused slots.
Its dependence on private messages is confined to the final test. -/
theorem slots_bound (pub : Fin u → PK) (inj : Function.Injective pub)
    (p : Tape u cap S → ProbComp X) (Q : Tape u cap S → X → Finset ((PK × M) × S))
    (qG qP width : Nat) (budget : ∀ s x, (Q s x).card ≤ qG + qP) :
    (probOutput (game pub p Q) true).toReal ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      (u:ℝ)*cap.choose (width+1)/(Fintype.card S:ℝ)^width +
      (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) := by
  have guesses := SaltGuess.with_overload p (fiber pub) (fun s x => rotate (Q s x))
    (fun _ _ _ => univ) (qG+qP) width width (fun s x => card_image_le.trans (budget s x))
    (fun s ok _ a _ => fiber_le pub inj s width ok a.1)
  apply le_trans _ (add_le_add guesses (repeated_bound (S:=S) (M:=M) (cap:=cap) pub inj))
  unfold game SaltGuess.game SaltGuess.fixed
  simp only [uniform_then, ← mean_add]
  apply mean_le
  intro s
  apply mean_le
  intro m
  by_cases h : repeated pub s m
  · rw [ite_eq_left h]
    have one : ∀ t : ProbComp Bool, (probOutput t true).toReal ≤ 1 := fun t =>
      (ENNReal.toReal_mono (by simp) probOutput_le_one).trans_eq ENNReal.toReal_one
    exact (one _).trans (le_add_of_nonneg_left ENNReal.toReal_nonneg)
  · simp [h,guess_hit]

end
end Frodo.Security.GHS.LocalSalt
