import SecurityProofs.Quantum.GHS5.Registers
import SecurityProofs.Quantum.GHS5.Schedule

/-! Track the legal requests for each classical history. In the online
circuit the slot names are logged separately from the reply table. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

variable [NeZero c]
local notation "Memory" => Mem n Z PK M S C K
local notation "Node" => CPA u c PK M R C S K Z
local notation "Cell" => Token Z PK M S C K
local notation "Book" => Log (Slot u c)
local notation "Replies" => Online.Tape (Slot u c) S K C
local notation "Input" => Ket (PK × M × S) R Z

def copies (pk : Fin u → PK) (j : Slot u c) := pk j.1

def legal (pk : Fin u → PK) : List (Slot u c) → Replies → Node → Prop
  | _,_,.done _ => True
  | l,a,.gate _ t | l,a,.readG _ t | l,a,.readH _ t => legal pk l a t
  | l,a,.observe _ t => ∀ o, legal pk l a (t o)
  | l,a,.readKey _ t => ∀ o, legal pk l a (t o)
  | l,a,.challenge j t => j ∉ l ∧ ∀ o, legal pk (j::l)
      (Function.update a j (o.2.1,o.2.2,o.1)) (t o)
  | l,a,.extract i ct s t =>
      (ct,pk i,s) ∉ l.map (labels (copies pk) a) ∧ ∀ o, legal pk l a (t o)

def issuedList (l : List (Slot u c)) (a : Replies) : History u C S :=
  l.map fun j => (j.1,(a j).2.2,(a j).1)

theorem bounded_legal (pk : Fin u → PK) (t : Node)
    (l : List (Slot u c)) (a : Replies) (free : Finset (Slot u c)) (g h d : ℕ)
    (cap : CPA.Bounded pk t (issuedList l a) free g h d)
    (fresh : ∀ j ∈ free, j ∉ l) : legal pk l a t := by
  induction t generalizing l a free g h d with
  | done => trivial
  | gate _ _ ih => exact ih l a free g h d cap fresh
  | readG _ _ ih => exact ih l a free (g-1) h d cap.2 fresh
  | readH _ _ ih => exact ih l a free g (h-1) d cap.2 fresh
  | observe _ _ ih => exact fun o => ih o l a free g h d (cap o) fresh
  | readKey _ _ ih => exact fun o => ih o l a free g (h-1) d (cap.2 o) fresh
  | challenge j t ih =>
    have newSlot := fresh j cap.1
    refine ⟨newSlot, fun o => ih o (j::l) _ (free.erase j) g h d ?_ ?_⟩
    · have same (r : S × K × C) : issuedList l (Function.update a j r) = issuedList l a := by
        apply List.map_congr_left
        intro k mem
        have ne : k ≠ j := by rintro rfl; exact newSlot mem
        simp only [Function.update_of_ne ne]
      rw [show issuedList (j::l) (Function.update a j (o.2.1,o.2.2,o.1)) =
          (j.1,o.1,o.2.1) :: issuedList l a from by
            change (_,_,_) :: issuedList l _ = _
            rw [same,Function.update_self]]
      exact cap.2 o
    · intro k mem
      obtain ⟨diff,m⟩ := Finset.mem_erase.mp mem
      exact fun e => (List.mem_cons.mp e).elim diff (fresh k m)
  | extract i ct s t ih =>
    refine ⟨?_,fun o => ih o l a free g h (d-1) (cap.2.2 o) fresh⟩
    intro bad
    obtain ⟨j,mem,tag⟩ := List.mem_map.mp bad
    obtain ⟨hct,tail⟩ := Prod.mk.inj tag
    obtain ⟨hp,hs⟩ := Prod.mk.inj tail
    apply cap.1
    refine ⟨j.1,List.mem_map.mpr ⟨j,mem,?_⟩,hp⟩
    change (j.1,(a j).2.2,(a j).1) = _
    rw [hct,hs]

def choice (l : Book) : Node → Option (Slot u c)
  | .challenge j _ => if j ∈ slots l then none else some j
  | _ => none

theorem choice_fresh (l : Book) (t : Node) (j : Slot u c) (eq : choice l t = some j) :
    j ∉ slots l := by
  cases t <;> simp only [choice] at eq <;> try contradiction
  split at eq
  · contradiction
  · cases eq; assumption

def advance : CPA.Phase → Node → Cell → Node
  | .work, .gate _ t, _ => t
  | .work, .observe _ t, some (.inl z) => t z
  | .work, .challenge _ t, some (.inr (.inr (.inl a))) => t a
  | .work, .extract _ _ _ t, some (.inr (.inl x)) => t x
  | .oracle, .readG _ t, _ => t
  | .oracle, .readH _ t, _ => t
  | .oracle, .readKey _ t, some (.inr (.inr (.inr k))) => t k
  | _, t, _ => t

def gate : Node → Unitary Z
  | .gate U _ => U
  | _ => LinearIsometryEquiv.refl ℂ (State Z)

def event : Node → Finset Z
  | .done E => E
  | _ => ∅

def tick (i : Fin n) (p : CPA.Phase) (t : Memory → Node) (m : Memory) :=
  advance p (t m) (m i)

def logStep (h : Memory → Book) (t : Memory → Node) (m : Memory) :=
  choice (h m) (t m) :: h m

theorem log_free {j : Fin n} {h : Memory → Book} {t : Memory → Node}
    (fh : Free j h) (ft : Free j t) : Free j (logStep h t) := by
  intro m y
  rw [logStep,fh,ft]; rfl

theorem tick_free {i j : Fin n} {p : CPA.Phase} {t : Memory → Node}
    (diff : j ≠ i) (ft : Free j t) : Free j (tick i p t) := by
  intro m y
  rw [tick,ft,Function.update_of_ne (Ne.symm diff)]
  rfl

end
end Frodo.Security.GHS5.Compile
