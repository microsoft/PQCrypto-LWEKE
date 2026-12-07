import SecurityProofs.Quantum.ExtractQuery

/-! Coherent RO and extraction operations on the full compressed database.
A direct sum over the query address and untouched cells is a change of
computational-basis coordinates. The extractor writes the least address of
a matching occupied cell, or none if there is no match. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture
open private norm_piLp_le_mul from SecurityProofs.Quantum.ExtractQuery
open scoped Classical
noncomputable section
variable {X Y A E W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false

abbrev Block (X Y : Type) := (x : X) × ({j : X // j ≠ x} → Option Y)

def table (b : Block X Y) (o : Option Y) (j : X) : Option Y :=
  if eq : j=b.1 then o else b.2 ⟨j,eq⟩

/-- Splitting off the addressed coordinate neither duplicates nor omits any
basis state of the full table and address register. -/
def tableEquiv : Block X Y × Option Y ≃ X × (X → Option Y) where
  toFun := fun ⟨b,o⟩ => (b.1,table b o)
  invFun := fun ⟨x,d⟩ => (⟨x,fun j => d j.val⟩, d x)
  left_inv := by
    rintro ⟨⟨x,r⟩,o⟩
    simp [table]
    funext j
    simp [j.property]
  right_inv := by
    rintro ⟨x,d⟩
    simp only [Prod.mk.injEq,true_and]
    funext j
    by_cases eq : j=x <;> simp_all [table]

def fiber (f : X → Y → T) (t : T) (x : X) : Finset Y :=
  Finset.univ.filter fun y => f x y = t

def first (s : Finset X) : Option X := if h : s.Nonempty then some (s.min' h) else none

def extraction (S : X → Finset Y) (d : X → Option Y) : Option X :=
  first (Finset.univ.filter fun x => inFiber (S x) (d x))

private def others (S : X → Finset Y) (b : Block X Y) : Finset X :=
  Finset.univ.filter fun j => inFiber (S j) (table b none j)

private theorem database_split (S : X → Finset Y) (b : Block X Y) (o : Option Y) :
    extraction S (table b o) = if inFiber (S b.1) o then
      first (insert b.1 (others S b)) else first (others S b) := by
  unfold extraction
  by_cases hit : inFiber (S b.1) o = true
  · rw [if_pos hit]
    congr 1
    ext j
    by_cases eq : j=b.1
    · subst j; simp [table,hit]
    · simp [others,table,eq]
  · rw [if_neg hit]
    congr 1
    ext j
    by_cases eq : j=b.1
    · subst j; simp [others,table,inFiber] at hit ⊢; exact hit
    · simp [others,table,eq]

abbrev Registers (A E W : Type) := A × E × W
abbrev World (X Y A E W : Type) [Fintype Y] :=
  PiLp 2 (fun _ : Block X Y => Joint Y (Registers A E W))

/-- The ordinary response writes only the answer register. The extractor
writes its own response register. Other registers can contain arbitrary
private work and can be entangled with both. -/
def writeAnswer (a : Equiv.Perm A) : Equiv.Perm (Registers A E W) :=
  a.prodCongr (Equiv.refl _)

def writeResult (e : Equiv.Perm E) : Equiv.Perm (Registers A E W) :=
  (Equiv.refl A).prodCongr (e.prodCongr (Equiv.refl W))

def readRO (answer : Y → Equiv.Perm A) (v : World X Y A E W) : World X Y A E W :=
  (WithLp.equiv 2 _).symm fun b =>
    compressed (fun o => writeAnswer (o.elim (Equiv.refl A) answer)) (v b)

def readExt (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (v : World X Y A E W) : World X Y A E W :=
  (WithLp.equiv 2 _).symm fun b =>
    raw (fun o => writeResult (out (extraction S (table b o)))) (v b)

private theorem ext_block (S : X → Finset Y) (out : Option X → Equiv.Perm E) (b : Block X Y)
    (v : Joint Y (Registers A E W)) :
    raw (fun o => writeResult (out (extraction S (table b o)))) v =
      record (S b.1) (writeResult (out (first (insert b.1 (others S b)))))
        (writeResult (out (first (others S b)))) v := by
  unfold record
  apply congrArg (fun law : Option Y → Equiv.Perm (Registers A E W) => raw law v)
  funext o
  rw [database_split]
  split <;> rfl

private theorem query_extraction_of_record_bound (S : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (S x).card / (Fintype.card Y : ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (out : Option X → Equiv.Perm E) (v : World X Y A E W)
    (c : ℝ) (hc : 0 ≤ c)
    (recordBound : ∀ (s : Finset Y) (ans : Option Y → Equiv.Perm (Registers A E W))
      (a b : Equiv.Perm (Registers A E W)),
      (∀ o z, (ans o).symm ((if inFiber s o then a else b).symm z) =
        (if inFiber s o then a else b).symm ((ans o).symm z)) →
      ∀ u : Joint Y (Registers A E W),
        ‖compressed ans (record s a b u) - record s a b (compressed ans u)‖ ≤
          (c * Real.sqrt ((s.card : ℝ) / Fintype.card Y)) * ‖u‖) :
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      (c * Real.sqrt ε) * ‖v‖ := by
  apply norm_piLp_le_mul _ _ (mul_nonneg hc (Real.sqrt_nonneg _))
  intro b
  let ans := fun o : Option Y => writeAnswer (E:=E) (W:=W) (o.elim (Equiv.refl A) answer)
  let yes := writeResult (A:=A) (W:=W) (out (first (insert b.1 (others S b))))
  let no := writeResult (A:=A) (W:=W) (out (first (others S b)))
  have comm (o : Option Y) (z : Registers A E W) :
      (ans o).symm ((if inFiber (S b.1) o then yes else no).symm z) =
        (if inFiber (S b.1) o then yes else no).symm ((ans o).symm z) := by split <;> rfl
  change ‖compressed ans (raw (fun o => writeResult (out (extraction S (table b o)))) (v b)) -
    raw (fun o => writeResult (out (extraction S (table b o)))) (compressed ans (v b))‖ ≤ _
  rw [ext_block,ext_block]
  exact (recordBound (S b.1) ans yes no comm (v b)).trans
    (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (cap b.1)) hc)
      (norm_nonneg _))

/-- One ordinary compressed RO query and one classical-target extraction
write approximately commute at every input state. Setting S x to the
preimages of t under f x yields the GHS/DFMS factor 8√(2Γ/|Y|). -/
theorem query_extraction_prob (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (out : Option X → Equiv.Perm E) (v : World X Y A E W) :
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      (8*Real.sqrt 2 * Real.sqrt ε)*‖v‖ := by
  exact query_extraction_of_record_bound S ε cap answer out v _ (by positivity) compressed_record

theorem query_extraction (S : X → Finset Y) (Γ : ℕ) (cap : ∀ x, (S x).card ≤ Γ)
    (answer : Y → Equiv.Perm A) (out : Option X → Equiv.Perm E) (v : World X Y A E W) :
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      (8*Real.sqrt 2 * Real.sqrt ((Γ:ℝ)/Fintype.card Y))*‖v‖ :=
  query_extraction_prob S _ (fun x => div_le_div_of_nonneg_right
    (Nat.cast_le.mpr (cap x)) (Nat.cast_nonneg _)) answer out v

end
end Frodo.Security.QuantumExtract
