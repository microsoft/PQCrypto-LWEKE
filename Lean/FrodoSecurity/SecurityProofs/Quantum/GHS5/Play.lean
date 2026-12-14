import SecurityProofs.Quantum.GHS5.Registers

/-! Evaluate a reversible controller at fixed challenge tapes, one retained
transcript sector at a time. All identities apply to unnormalized states. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open QuantumChallengeCell (switchCell act_apply cellGate_at)
open Finset
open private Rewind.Online.Circuit.project_part from SecurityProofs.Quantum.RewindObserve
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

attribute [local instance 2000] Classical.typeDecidableEq
attribute [local instance 2100] instDecidableEqFin

variable {J I H PK M R C S K Z : Type} [Fintype J] [Fintype I] [Fintype H]
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
  {enc : PK → M → R → C} {pk : J → PK}

/-- Splitting by an immutable cell preserves the acceptance mass even
before averaging the tape of messages and salts. -/
theorem play_observe {h : Z → Log J} (B : Online.Circuit Z S K enc pk h)
    (w : Serial.Coins J PK M C S K) (b : Bool) (l : Log J) (a : Online.Tape J S K C)
    (z : R) (tape : J → M × S) (v : Ket (PK × M × S) R Z) (p : Z → I)
    (keep : B.Retains p) :
    (B.tree w b l a).play pk z false tape v =
      ∑ i, (B.tree w b l a).play pk z false tape (part (fun x => p x.1) i v) := by
  induction B generalizing l a v with
  | done E =>
    simp only [Online.Circuit.tree, Online.Tree.play, part_accept]
  | localGate U rest ih =>
    simp only [Online.Circuit.tree, Online.Tree.play, keep.1]
    exact ih l a _ keep.2
  | query o rest ih =>
    simp only [Online.Circuit.tree, Online.Tree.play, keep.1]
    exact ih l a _ keep.2
  | request pick fresh rest ih =>
    simp only [Online.Circuit.tree, Online.Tree.play]
    conv_rhs => rw [sum_comm]
    apply sum_congr rfl
    intro j _
    cases j with
    | none =>
      simp only [Rewind.Online.Circuit.project_part]
      exact ih _ _ _ keep
    | some j =>
      by_cases old : j ∈ slots l
      · simp [old, Online.Tree.play, QROM.acceptMass]
      simp only [if_neg old, Online.Tree.play, Bool.false_eq_true, ↓reduceIte,
        Rewind.Online.Circuit.project_part]
      conv_rhs => rw [sum_comm]
      apply sum_congr rfl
      intro r _
      refine (ih (some j :: l) (Function.update a j (Online.Circuit.answer enc pk w b j (tape j) r))
        (honest (pk j,tape j) z r (project pick (some j) v)) keep).trans ?_
      apply sum_congr rfl
      intro i _
      apply congrArg (Online.Tree.play pk z false tape _)
      exact (Online.Circuit.honest_part (pk j,tape j) z r p i (project pick (some j) v)).symm

theorem play_zero {A : Type} [Fintype A] (T : Online.Tree J PK A R Z)
    (pk : J → PK) (z : R) (tape : J → A) :
    T.play pk z false tape 0 = 0 := by
  obtain ⟨lo,hi⟩ := T.play_prob pk z false tape 0
  exact le_antisymm (by simpa using hi) lo

private theorem switch_put {X : Type} [Fintype X] (x : X) (m : H) (v : Ket X R Z) :
    switchCell x (put m v) = put m (switchCell x v) := by
  ext ⟨⟨i,e⟩,d⟩
  by_cases h : i = m <;> simp [switchCell,act_apply,cellGate_at,h]

theorem honest_put {X : Type} [Fintype X] (x : X) (z r : R) (m : H) (v : Ket X R Z) :
    honest x z r (put m v) = put m (honest x z r v) := by
  rw [honest,honest,←switch_put]
  apply congrArg (switchCell x)
  ext ⟨⟨i,e⟩,d⟩
  by_cases h : i = m <;> simp [switch_put,h]

private theorem project_put (choice : H → Option J) (m : H) (j : Option J)
    (v : Ket (PK × M × S) R Z) :
    Online.project (fun x : H × Z => choice x.1) j (put m v) =
      if choice m = j then put m v else 0 := by
  ext ⟨⟨i,e⟩,d⟩
  by_cases h : i = m <;> by_cases h' : choice m = j <;> simp [Online.project,h,h']

/-- The selected request is deterministic on a single transcript. A
skipped request still extends the log and an old request rejects. -/
theorem request_put [eqJ : DecidableEq J] {h : H × Z → Log J} (choice : H → Option J)
    (fresh : ∀ x : H × Z, ∀ j, choice x.1 = some j → j ∉ issued h x)
    (rest : Online.Circuit (H × Z) S K enc pk (extend h (fun x => choice x.1)))
    (w : Serial.Coins J PK M C S K) (b : Bool) (l : Log J) (a : Online.Tape J S K C)
    (z : R) (tape : J → M × S) (m : H) (v : Ket (PK × M × S) R Z) :
    ((Online.Circuit.request (h:=h) (fun x => choice x.1) fresh rest).tree w b l a).play
        pk z false tape (put m v) =
      match choice m with
      | none => (rest.tree w b (none::l) a).play pk z false tape (put m v)
      | some j => if j ∈ slots l then 0 else
          ∑ y, (rest.tree w b (some j::l)
            (Function.update a j (Online.Circuit.answer enc pk w b j (tape j) y))).play
              pk z false tape (put m (honest (pk j,tape j) z y v)) := by
  have eq : eqJ = Classical.typeDecidableEq J := Subsingleton.elim _ _
  subst eqJ
  rw [Online.Circuit.tree, Online.Tree.play, sum_eq_single (choice m)]
  · rw [project_put, if_pos rfl]
    cases choice m with
    | none => rfl
    | some j =>
      by_cases old : j ∈ slots l
      · simp [old, Online.Tree.play, QROM.acceptMass]
      · simp only [if_neg old, Online.Tree.play, Bool.false_eq_true, ↓reduceIte, honest_put]
  · intro j _ ne
    rw [project_put, if_neg (Ne.symm ne), play_zero]
  · simp

theorem compute_put (enc : PK → M → R → C) (pk : J → PK) (h : H → Log J)
    (U : H → Unitary Z) (a : Online.Tape J S K C) (m : H) (v : Ket (PK × M × S) R Z) :
    (Control.compute enc pk h (fun i _ => U i) (fun _ _ _ _ => rfl)).apply a (put m v) =
      put m (Sequence.compute (U m) v) := by
  ext ⟨⟨i,e⟩,d⟩
  rw [Control.compute_apply,put_at]
  by_cases eq : i = m
  · subst i
    simp only [put_at, if_true]
    rfl
  · have zero : ((WithLp.equiv 2 _).symm (fun b => put m v ((i,b),d)) : State Z) = 0 := by
      ext b
      simp [eq]
    rw [if_neg eq,zero,map_zero]
    rfl

theorem compute_keeps {n : ℕ} {L : Type} [Fintype L] (enc : PK → M → R → C) (pk : J → PK)
    (h : (Fin n → L) → Log J) (U : (Fin n → L) → Unitary Z) (a : Online.Tape J S K C)
    (j : Fin n) :
    Keeps j ((Control.compute enc pk h (fun i _ => U i) (fun _ _ _ _ => rfl)).apply a) := by
  intro k v
  ext ⟨⟨i,e⟩,d⟩
  erw [Control.compute_apply,part_apply,Control.compute_apply]
  by_cases eq : i j = k
  · simp only [part_apply,filterCell,if_pos eq]
    erw [if_pos eq]
  · have zero : ((WithLp.equiv 2 _).symm
        (fun b => part (fun w => filterCell j w.1) k v ((i,b),d)) : State Z) = 0 := by
      ext b
      simp [filterCell,eq]
    rw [show filterCell j ((i,e),d).1 = i j from rfl,if_neg eq,zero,map_zero]
    rfl

theorem accept_put {X Y : Type} [Fintype X] [Fintype Y] (E : H → Finset Z)
    (m : H) (v : Ket X Y Z) :
    QROM.acceptMass ((univ.filter (fun x : H × Z => x.2 ∈ E x.1)) ×ˢ univ) (put m v) =
      QROM.acceptMass (E m ×ˢ univ) v := by
  simp only [QROM.acceptMass,sum_product,sum_filter,Fintype.sum_prod_type]
  rw [sum_eq_single m]
  · simp only [put_at,if_true]
    rw [←sum_filter]
    simp
  · intro i _ ne
    simp [ne]
  · simp

end
end Frodo.Security.GHS5.Compile
