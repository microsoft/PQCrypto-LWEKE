import SecurityProofs.Quantum.SparseRegister

/-! Figure 5 extraction from sparse registers. The counter advances only when
the cheap digest and salt tests pass and the seeded re-encryption runs. -/
namespace Frodo.Security.QuantumSparseStorage
open QuantumDecapInstrument QuantumExtract
set_option linter.unusedSectionVars false
variable {X Y : Type} [LinearOrder X]

def counted (eligible : X → Bool) (test : X → Y → Bool) :
    List (Row X Y) → Option X × ℕ
  | [] => (none,0)
  | (_,none)::tail => counted eligible test tail
  | (x,some y)::tail =>
    if eligible x then
      if test x y then (some x,1)
      else let next := counted eligible test tail; (next.1,next.2+1)
    else counted eligible test tail

theorem counted_spec (l : List (Row X Y)) (eligible : X → Bool) (test : X → Y → Bool) :
    (counted eligible test l).1 = scan (fun x y => eligible x && test x y) l ∧
    (counted eligible test l).2 ≤ l.length := by
  induction l with
  | nil => exact ⟨rfl,le_rfl⟩
  | cons r t ih =>
    rcases r with ⟨x,_|y⟩
    · simp [counted,scan,ih.1]; omega
    · cases h : eligible x <;> cases b : test x y <;> simp [counted,scan,h,b,ih.1] <;> omega

section FrodoProfile
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates
open Frodo.KEM (Profile)
open scoped Classical
variable {p : Profile} [LinearOrder (Derive p)]
noncomputable section

/-- One record scan using the Figure 5 public-key re-encryption and exact
challenge-ciphertext refusal. Only a digest/salt match triggers encryption. -/
def recover (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch ct : Cipher p)
    (r : Register (Derive p) (Pair p)) : Option (Derive p) × ℕ :=
  if ct=ch then (none,0)
  else counted (fun x => decide (x.1=d ∧ x.2.2=ct.2))
    (fun x y => decide ((pke p pr).encrypt pk x.2.1 y.1 = ct.1)) r.val

theorem recover_correct (pr : Ietf.Primitives) (pk : Pub p) (d : Field p)
    (ch ct : Cipher p) (db : Figure5ExtractQuery.Database p) :
    (recover pr pk d ch ct (encode db)).1 = selected pr pk d ch ct db ∧
    (recover pr pk d ch ct (encode db)).2 ≤ (Sparse.live db).card := by
  classical
  by_cases e : ct=ch
  · simp [recover,selected,e]
  · simp only [recover,selected,if_neg e]
    obtain ⟨out,le⟩ := counted_spec (rows db) (fun x => decide (x.1=d ∧ x.2.2=ct.2))
      (fun x y => decide ((pke p pr).encrypt pk x.2.1 y.1=ct.1))
    refine ⟨out.trans (scan_correct db _ _ ?_),le.trans_eq (rows_length db)⟩
    intro x y; simp [Figure5ExtractGates.fiber,and_assoc]

/-- Every nonzero branch of a q-limited state returns exactly the full-table
extractor's answer, using at most q re-encryptions. -/
theorem recover_supported {Z : Type} [Fintype Z] (pr : Ietf.Primitives) (pk : Pub p)
    (d : Field p) (ch ct : Cipher p) {q : ℕ} {v : Sequence.Ket (Derive p) (Pair p) Z}
    (cap : Sparse.limited q v) (db : Figure5ExtractQuery.Database p) (z : Z)
    (active : Sequence.compress v db z ≠ 0) :
    (recover pr pk d ch ct (encode db)).1 = selected pr pk d ch ct db ∧
    (recover pr pk d ch ct (encode db)).2 ≤ q := by
  obtain ⟨out,tests⟩ := recover_correct pr pk d ch ct db
  exact ⟨out,tests.trans (le_of_not_gt (fun over => active (cap db z over)))⟩

theorem recover_prepared {Z : Type} [Fintype Z] (pr : Ietf.Primitives) (pk : Pub p)
    (d : Field p) (ch ct : Cipher p) (T : Sparse.Preparation (Derive p) (Pair p) Z)
    (db : Figure5ExtractQuery.Database p) (z : Z) (active : Sequence.compress (Sparse.prepared T) db z ≠ 0) :
    (recover pr pk d ch ct (encode db)).1 = selected pr pk d ch ct db ∧
    (recover pr pk d ch ct (encode db)).2 ≤ Sparse.cost T :=
  recover_supported pr pk d ch ct (Sparse.prepared_limited T) db z active

end
end FrodoProfile
end Frodo.Security.QuantumSparseStorage
