import SecurityProofs.Quantum.GHS5.Valid
import SecurityProofs.Quantum.GHS5.Rate

/-! Every honest GHS challenge fixes the encryption coins at one address
on its branch. Exclusion by public key makes the corresponding ciphertext
ineligible for extraction. A repeated address uses no additional space. -/
namespace Frodo.Security.GHS5.Plan
open QuantumExtract
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

-- Match the equality on the abstract address type used by Tree.Valid.
local instance (priority := 2000) : DecidableEq (PK × M × S) :=
  LinearOrder.toDecidableEq

/-- The number of drawn addresses and remaining slots for any salt
never exceeds its original slot multiplicity bound. -/
private def room (salt : Slot u c → S) (F : Finset (PK × M × S))
    (slots : Finset (Slot u c)) :=
  ∀ s, (F.filter fun x => x.2.2 = s).card +
    (slots.filter fun j => salt j = s).card ≤ peak salt

private theorem draw_room (salt : Slot u c → S) (F : Finset (PK × M × S))
    (slots : Finset (Slot u c)) (bound : room salt F slots)
    (j : Slot u c) (hj : j ∈ slots) (p : PK) (m : M) :
    room salt (insert (p,m,salt j) F) (slots.erase j) := by
  intro s
  have cap := bound s
  rw [Finset.filter_insert,Finset.filter_erase]
  by_cases eq : salt j = s
  · rw [if_pos eq]
    have used : j ∈ slots.filter (fun i => salt i = s) := Finset.mem_filter.mpr ⟨hj,eq⟩
    have remove := Finset.card_erase_add_one used
    have add := Finset.card_insert_le (p,m,salt j) (F.filter fun x => x.2.2 = s)
    omega
  · rw [if_neg eq,Finset.erase_eq_of_notMem (by simp [eq])]
    exact cap

private def issued (P : STU.Base PK SK C M R) (pk : Fin u → PK) (z : R)
    (l : History u C S) (a : PK × M × S) (o : Option R) : Prop :=
  ∃ j, pk j = a.1 ∧ (j,P.enc a.1 a.2.1 (o.getD z),a.2.2) ∈ l

private theorem valid_history (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (a : Plan u c PK M R C S K Z) (l : History u C S)
    (slots : Finset (Slot u c)) (g h d : ℕ) (cap : a.Bounded slots g h d)
    {ε : ℝ} (spread : ∀ i, Spread P (pk i) ε) (F : Finset (PK × M × S))
    (p : PK × M × S → Option R → Prop) (bound : room salt F slots)
    (support : ∀ x ∈ F, ∀ o, p x o → issued P pk z l x o) :
    Tree.Valid (failureSet P pk sk) ε (peak salt) (a.compile P pk sk z salt w b true l)
      F p g d := by
  induction a generalizing l slots g h d F p with
  | done => trivial
  | gate _ _ ih => exact ih l slots g h d cap F p bound support
  | readG _ _ ih => exact ⟨cap.1,ih l slots (g-1) h d cap.2 F p bound support⟩
  | readH _ _ ih => exact ih l slots g (h-1) d cap.2 F p bound support
  | observe _ _ ih => exact fun o => ih o l slots g h d (cap o) F p bound support
  | challenge j t ih =>
    rw [compile]
    intro r
    let ct := P.enc (pk j.1) (w.2.1 j) r
    let next := (j.1,ct,salt j) :: l
    refine ⟨issued P pk z next,?_,ih _ next (slots.erase j) g h d (cap.2 _) _ _
      (draw_room salt F slots bound j cap.1 (pk j.1) (w.2.1 j)) (fun _ _ _ e => e)⟩
    intro x hx o prev new
    rcases Finset.mem_insert.mp hx with rfl | old
    · refine ⟨j.1,rfl,?_⟩
      rw [new rfl]
      exact List.mem_cons_self
    · obtain ⟨k,eq,mem⟩ := support x old o (prev old)
      exact ⟨k,eq,List.mem_cons_of_mem _ mem⟩
  | decap i ct s t ih =>
    rw [compile]
    split
    · trivial
    next allowed =>
      refine ⟨cap.1,request_small _ _ _ _ _ _ (spread i),?_,?_,?_,
        fun o => ih _ l slots g h (d-1) (cap.2 _) F p bound support⟩
      · intro x y hit bad
        simp only [request,fibers,fiber,Finset.mem_filter,Prod.mk.injEq] at hit
        have same : x.1 = pk i := hit.2.2.1
        simp only [request,decide_eq_true_eq] at bad
        apply Finset.mem_filter.mpr
        exact ⟨Finset.mem_univ _,i,same.symm,by rw [same]; exact bad⟩
      · refine ⟨F.filter (fun x => x.2.2 = s),?_,(Nat.le_add_right _ _).trans (bound s)⟩
        intro x hx off
        exact request_away _ _ _ _ _ _ _ (fun e => off (Finset.mem_filter.mpr ⟨hx,e⟩))
      · intro x hx o valid hit
        obtain ⟨j,eq,mem⟩ := support x hx o valid
        cases o with
        | none => contradiction
        | some y =>
          simp only [request,fibers,inFiber,Option.elim_some,decide_eq_true_eq,
            fiber,Finset.mem_filter,Prod.mk.injEq] at hit
          refine allowed ⟨j,?_,eq.trans hit.2.2.1⟩
          rw [←hit.2.1,←hit.2.2.2]
          exact mem

theorem valid (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (a : Plan u c PK M R C S K Z) (g h d : ℕ) (cap : a.Bounded Finset.univ g h d)
    {ε : ℝ} (spread : ∀ i, Spread P (pk i) ε) :
    Tree.Valid (failureSet P pk sk) ε (peak salt) (a.compile P pk sk z salt w b true [])
      ∅ (fun _ _ => True) g d := by
  refine valid_history P pk sk z salt w b a [] _ g h d cap spread ∅ _ ?_ (by simp)
  intro s
  simpa using peak_cap salt s

end
end Frodo.Security.GHS5.Plan
