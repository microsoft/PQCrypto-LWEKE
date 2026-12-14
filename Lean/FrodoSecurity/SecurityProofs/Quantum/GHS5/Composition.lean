import SecurityProofs.Quantum.GHS5.Adversary
import SecurityProofs.Quantum.GHS5.JointTheorem

/-! GHS Theorem 5 followed by the sequential version of Theorem 6.
The CPA adversary, the public schedule, and both left-or-right reductions
are constructed from the CCA adversary. No game equivalence is assumed. -/
namespace Frodo.Security.GHS5
open QuantumPuncture Rewind
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 3000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
  [NeZero u] [NeZero c] [Nonempty PK] [Nonempty C] [Nonempty Z]

/-- Both PKE adversaries use the very same compiled circuit. The full
schedule uses two query ports for each adaptive oracle round. -/
def rewindCost (enc : PK → M → R → C) (keys : PMF (Fin u → PK))
    (B : CPA.Adversary u c PK M R C S K Z) (ps : List CPA.Phase)
    (rounds L : ℕ) (pos : 0 < L) : ℝ :=
  let E := Compile.online enc B ps
  let q := 2*rounds
  Online.Adversary.overhead (Slot u c) M S R rounds +
    min (2*q*LeftRight.advantage keys enc (E.reduction E.serial .once) +
          8*q*(q*Public.tau (Slot u c) S) / Fintype.card M)
        (4*LeftRight.advantage keys enc (E.reduction E.serial (.amplified L pos)) +
          16*((4*(L:ℝ)^2-1)/3)*(q*Public.tau (Slot u c) S) / Fintype.card M)

theorem cpa_rewind (enc : PK → M → R → C) (B : CPA.Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : B.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase, ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h) ≤ L^2),
      cpa enc keys z B ≤ rewindCost enc (keys.map pub) B ps (g+h) L pos := by
  obtain ⟨ps,counts,same⟩ := Compile.compile_cpa enc B g h d cap
  refine ⟨ps,?_⟩
  intro keys z L pos size
  rw [same keys z]
  exact (Compile.online enc B ps).sequential (keys.map pub) z (g+h) (2*(g+h)) L pos
    (by omega) (fun pk => (counts pk).1.le) (fun pk => (counts pk).2.le) fit large

/-- Public-key exclusion. The schedule is chosen before the key law,
the spread parameter, and the amplification length. -/
theorem composed (P : STU.Base PK SK C M R) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase, ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (ε : ℝ) (_ : 0 ≤ ε) (_ : ε ≤ 1) (_ : SpreadOn P keys ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+d) ≤ L^2),
      SolverBound P z A (g+u*c) d d ∧
      cca P keys z A true ≤ rewindCost P.enc (keys.map pub) A.toCPA ps (g+h+d) L pos +
        findFailure P keys z A + jointPrice ε g d (tau u c S) := by
  obtain ⟨ps,result⟩ := cpa_rewind (SK:=SK) P.enc A.toCPA g (h+d) d
    (A.toCPA_bounded g h d cap) fit large
  refine ⟨ps,?_⟩
  intro keys z ε lo hi spread L pos size
  have bound := result keys z L pos (by omega)
  rw [←Nat.add_assoc] at bound
  refine ⟨solver_bound P z A cap,?_⟩
  exact (joint_bound P keys z A g h d cap ε lo hi spread).trans
    (add_le_add (add_le_add bound le_rfl) le_rfl)

/-- For exclusion by user identity, the public-key collision screen
costs half the probability of any repeated key. -/
theorem composed_user (P : STU.Base PK SK C M R) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase, ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (ε : ℝ) (_ : 0 ≤ ε) (_ : ε ≤ 1) (_ : SpreadOn P keys ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+d) ≤ L^2),
      SolverBound P z A.screen (g+u*c) d d ∧
      cca P keys z A false ≤ rewindCost P.enc (keys.map pub) A.screen.toCPA ps (g+h+d) L pos +
        findFailure P keys z A.screen + jointPrice ε g d (tau u c S) + collision keys / 2 := by
  obtain ⟨ps,result⟩ := composed P A.screen g h d (A.screen_bounded cap) fit large
  refine ⟨ps,?_⟩
  intro keys z ε lo hi spread L pos size
  obtain ⟨budget,bound⟩ := result keys z ε lo hi spread L pos size
  exact ⟨budget,(user_gap P keys z A).trans (add_le_add bound le_rfl)⟩

end
end Frodo.Security.GHS5
