import SecurityProofs.Quantum.GHS5.CPA
import SecurityProofs.Quantum.GHS5.Screen

/-! Combined public G/H depth for the reduction in Theorem 5. A parallel
round consists of consecutive ports whose writes commute and leave every
other address fixed. A classical hash on an extracted plaintext takes one
additional round. Extraction and challenges have their own interfaces. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
noncomputable section
set_option maxHeartbeats 150000
set_option maxRecDepth 4000

variable {PK M R C S K Z : Type} {u c : ℕ} [Fintype Z]

inductive Lane (PK M R C S K Z : Type) where
  | g (p : Port (PK × M × S) R Z)
  | h (p : Port (PK × M × C × S) K Z)

namespace Lane

def address : Lane PK M R C S K Z → Z → (PK × M × S) ⊕ (PK × M × C × S)
  | .g p, z => .inl (p.address z)
  | .h p, z => .inr (p.address z)

def write : Lane PK M R C S K Z → Option (R ⊕ K) → Equiv.Perm Z
  | .g p, some (.inl r) => p.write r
  | .h p, some (.inr k) => p.write k
  | _, _ => Equiv.refl Z

def Independent (p q : Lane PK M R C S K Z) : Prop :=
  ∀ a b z, p.address (q.write b z) = p.address z ∧
    q.address (p.write a z) = q.address z ∧
    p.write a (q.write b z) = q.write b (p.write a z)

def answer (G : PK × M × S → Option R) (H : Hash PK M C S K) :
    (PK × M × S) ⊕ (PK × M × C × S) → Option (R ⊕ K)
  | .inl x => (G x).map Sum.inl
  | .inr x => some (.inr (H x))

omit [Fintype Z] in
/-- On each ordinary-basis table, all addresses can be sampled from the
initial basis label. This includes zero writes at blank G cells. -/
theorem simultaneous (G : PK × M × S → Option R) (H : Hash PK M C S K)
    (ps : List (Lane PK M R C S K Z)) (ok : ps.Pairwise Independent) (z : Z) :
    ps.foldl (fun w p => p.write (answer G H (p.address w)) w) z =
      ps.foldl (fun w p => p.write (answer G H (p.address z)) w) z := by
  suffices aux : ∀ w : Z, (∀ p ∈ ps, p.address w = p.address z) →
      ps.foldl (fun v p => p.write (answer G H (p.address v)) v) w =
        ps.foldl (fun v p => p.write (answer G H (p.address z)) v) w from
    aux z (fun _ _ => rfl)
  induction ps with
  | nil => exact fun _ _ => rfl
  | cons p ps ih =>
    intro w stable
    obtain ⟨indep,rest⟩ := List.pairwise_cons.mp ok
    rw [List.foldl_cons,List.foldl_cons,stable p (by simp)]
    apply ih rest
    intro q mem
    exact ((indep q mem _ none w).2.1).trans (stable q (List.mem_cons_of_mem _ mem))

omit [Fintype Z] in
/-- Independent controlled writes commute for every joint table, even when
two ports read the same cell. -/
theorem commute (G : PK × M × S → Option R) (H : Hash PK M C S K)
    (p q : Lane PK M R C S K Z) (indep : Independent p q) (z : Z) :
    let step := fun (r : Lane PK M R C S K Z) w => r.write (answer G H (r.address w)) w
    step p (step q z) = step q (step p z) := by
  obtain ⟨fixp,fixq,comm⟩ := indep (answer G H (p.address z)) (answer G H (q.address z)) z
  dsimp only
  rw [fixp,fixq,comm]

def source : Lane PK M R C S K Z → Plan u c PK M R C S K Z → Plan u c PK M R C S K Z
  | .g p => .readG p
  | .h p => .readH p

def target : Lane PK M R C S K Z → CPA u c PK M R C S K Z → CPA u c PK M R C S K Z
  | .g p => .readG p
  | .h p => .readH p

end Lane

inductive Plan.Layers : Plan u c PK M R C S K Z → ℕ → ℕ → Prop where
  | done {E n w} : Layers (.done E) n w
  | gate {U t n w} : Layers t n w → Layers (.gate U t) n w
  | round (ps : List (Lane PK M R C S K Z)) {t n w} :
      ps ≠ [] → ps.Pairwise Lane.Independent → ps.length ≤ w → 0 < n →
      Layers t (n-1) w → Layers (ps.foldr Lane.source t) n w
  | observe {l t n w} : (∀ o, Layers (t o) n w) → Layers (.observe l t) n w
  | challenge {j t n w} : (∀ o, Layers (t o) n w) → Layers (.challenge j t) n w
  | decap {i ct s t n w} : (∀ o, Layers (t o) n w) → Layers (.decap i ct s t) n w

inductive CPA.Layers : CPA u c PK M R C S K Z → ℕ → ℕ → Prop where
  | done {E n w} : Layers (.done E) n w
  | gate {U t n w} : Layers t n w → Layers (.gate U t) n w
  | round (ps : List (Lane PK M R C S K Z)) {t n w} :
      ps ≠ [] → ps.Pairwise Lane.Independent → ps.length ≤ w → 0 < n →
      Layers t (n-1) w → Layers (ps.foldr Lane.target t) n w
  | observe {l t n w} : (∀ o, Layers (t o) n w) → Layers (.observe l t) n w
  | challenge {j t n w} : (∀ o, Layers (t o) n w) → Layers (.challenge j t) n w
  | extract {i ct s t n w} : (∀ o, Layers (t o) n w) → Layers (.extract i ct s t) n w
  | readKey {x t n w} : 0 < w → 0 < n → (∀ k, Layers (t k) (n-1) w) →
      Layers (.readKey x t) n w

namespace Plan

/-- Every bounded input plan admits the serial schedule. -/
theorem serial_layers (A : Plan u c PK M R C S K Z) (slots : Finset (Slot u c))
    (g h d n : ℕ) (cap : A.Bounded slots g h d) (room : g + h ≤ n) :
    A.Layers n 1 := by
  induction A generalizing slots g h d n with
  | done => exact .done
  | gate _ _ ih => exact .gate (ih slots g h d n cap room)
  | readG p t ih =>
    obtain ⟨pos,next⟩ := cap
    exact .round [.g p] (by simp) (by simp) le_rfl (by omega)
      (ih slots (g-1) h d (n-1) next (by omega))
  | readH p t ih =>
    obtain ⟨pos,next⟩ := cap
    exact .round [.h p] (by simp) (by simp) le_rfl (by omega)
      (ih slots g (h-1) d (n-1) next (by omega))
  | observe _ _ ih => exact .observe fun o => ih o slots g h d n (cap o) room
  | challenge j t ih => exact .challenge fun o => ih o (slots.erase j) g h d n (cap.2 o) room
  | decap _ _ _ _ ih => exact .decap fun o => ih o slots g h (d-1) n (cap.2 o) room

private theorem tail_cap (ps : List (Lane PK M R C S K Z)) (t : Plan u c PK M R C S K Z)
    (slots : Finset (Slot u c)) (g h d : ℕ) (cap : Bounded (ps.foldr Lane.source t) slots g h d) :
    ∃ g' h', Bounded t slots g' h' d := by
  induction ps generalizing g h with
  | nil => exact ⟨g,h,cap⟩
  | cons p ps ih =>
    cases p with
    | g _ => exact ih (g-1) h cap.2
    | h _ => exact ih g (h-1) cap.2

private theorem batch_eq (ps : List (Lane PK M R C S K Z)) (t : Plan u c PK M R C S K Z)
    (pk : Fin u → PK) (l : History u C S) :
    (ps.foldr Lane.source t).toCPA pk l = ps.foldr Lane.target (t.toCPA pk l) := by
  induction ps with
  | nil => rfl
  | cons p ps ih => cases p <;> simp only [List.foldr_cons,Lane.source,Lane.target,toCPA,ih]

theorem toCPA_layers (pk : Fin u → PK) (A : Plan u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d n w N W : ℕ)
    (cap : A.Bounded slots g h d) (layers : A.Layers n w)
    (depth : n + d ≤ N) (width : w ≤ W) (pos : 0 < W) :
    CPA.Layers (A.toCPA pk l) N W := by
  induction layers generalizing l slots g h d N with
  | done => rw [toCPA]; exact .done
  | gate _ ih =>
    rw [toCPA]
    exact .gate (ih l slots g h d N cap depth width)
  | round ps nonempty indep size count _ ih =>
    obtain ⟨g',h',next⟩ := tail_cap ps _ slots g h d cap
    rw [batch_eq]
    exact .round ps nonempty indep (size.trans width) (by omega)
      (ih l slots g' h' d (N-1) next (by omega) width)
  | observe _ ih =>
    rw [toCPA]
    exact .observe fun o => ih o l slots g h d N (cap o) depth width
  | challenge _ ih =>
    rw [toCPA]
    exact .challenge fun o => ih o _ _ g h d N (cap.2 o) depth width
  | decap _ ih =>
    obtain ⟨paid,next⟩ := cap
    rw [toCPA]
    split
    · exact .done
    · apply CPA.Layers.extract
      intro a
      cases a with
      | none => exact ih none l slots g h (d-1) N (next _) (by omega) width
      | some a =>
        exact .readKey pos (by omega) fun k =>
          ih (some k) l slots g h (d-1) (N-1) (next _) (by omega) width

end Plan

def Adversary.Layers (A : Adversary u c PK M R C S K Z) (n w : ℕ) : Prop :=
  ∀ pk, (A.plan pk).Layers n w

def CPA.Adversary.Layers (B : CPA.Adversary u c PK M R C S K Z) (n w : ℕ) : Prop :=
  ∀ pk, (B.plan pk).Layers n w

theorem Adversary.screen_layers (A : Adversary u c PK M R C S K Z) {n w : ℕ}
    (layers : A.Layers n w) : A.screen.Layers n w := by
  intro pk
  simp only [screen]
  split
  · exact layers pk
  · exact .done

theorem Adversary.toCPA_layers (A : Adversary u c PK M R C S K Z) (g h d depth width : ℕ)
    (cap : A.Bounded g h d) (layers : A.Layers depth width) :
    A.toCPA.Layers (depth+d) (max 1 width) :=
  fun pk => Plan.toCPA_layers pk (A.plan pk) [] Finset.univ g h d depth width _ _
    (cap pk) (layers pk) le_rfl (le_max_right _ _) (by omega)

theorem Adversary.toCPA_same_width (A : Adversary u c PK M R C S K Z) (g h d depth width : ℕ)
    (cap : A.Bounded g h d) (layers : A.Layers depth width) (pos : 0 < width) :
    A.toCPA.Layers (depth+d) width := by
  simpa only [max_eq_right (show 1 ≤ width by omega)] using A.toCPA_layers g h d depth width cap layers

theorem Adversary.toCPA_serial (A : Adversary u c PK M R C S K Z) (g h d : ℕ)
    (cap : A.Bounded g h d) : A.toCPA.Layers (g+h+d) 1 :=
  A.toCPA_same_width g h d (g+h) 1 cap
    (fun pk => Plan.serial_layers _ _ g h d _ (cap pk) le_rfl) (by decide)

end
end Frodo.Security.GHS5
