import SecurityProofs.Quantum.GHS5.FFP
import SecurityProofs.Quantum.LimitedGates

/-! Table dependence of the public failure finder. Coherent H queries
raise the amplitude degree by one. Classical H answers in encapsulation
and simulated decapsulation each select just one continuation. -/
namespace Frodo.Security.GHS5.FFP
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open QuantumLimitedTables
open private successAt from SecurityProofs.Quantum.GHS5.FFP
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [Fintype K] [LinearOrder (PK × M × S)]

section
variable {X A I : Type} [LinearOrder X] [Fintype X] [Fintype I]

private theorem read_degree (p : Port X R Z) (n : ℕ)
    (v : (A → K) → Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => Sequence.query p (v H)) :=
  fun i => deg ((queryPerm p).symm i)

private theorem cut_degree (x : X) (f : Option R → I) (i : I)
    (n : ℕ) (v : (A → K) → Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => cut x f (v H) i) := by
  rintro ⟨j,db⟩
  by_cases h : f (db x) = i
  · simp only [cut,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_true]
    exact deg _
  · simp only [cut,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_false]
    exact constant _ _

private theorem ext_degree (F : X → Finset R) (o : Option X)
    (n : ℕ) (v : (A → K) → Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => extPart F (v H) o) := by
  rintro ⟨j,db⟩
  apply basis_degree
  intro d k
  by_cases h : QuantumExtract.extraction F d = o
  · simp only [recordBranch,h,if_true]
    exact change_degree (X:=X) (R:=R) (Z:=Z) n v deg (k,d)
  · simp only [recordBranch,h,if_false]
    exact constant _ _

private theorem observe_degree (l : Z → Z) (o : Z)
    (n : ℕ) (v : (A → K) → Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => Measured.visible l (v H) o) := by
  rintro ⟨j,db⟩
  by_cases h : l j = o
  · simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_true]
    exact deg _
  · simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_false]
    exact constant _ _

private theorem submit_degree (x : X) (z : R) (fail : R → Bool)
    (n : ℕ) (v : (A → K) → Ket X R Z) (deg : Degrees n v) :
    Local A K (2*n) (fun H => (successAt x z fail (v H) : ℂ)) := by
  have bound := mass_degree (I:=Z × DB X R) n Finset.univ _ (cut_degree x (fun o => fail (o.getD z)) true n v deg)
  simpa only [successAt,PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X R => ℂ),QROM.acceptMass] using bound

end

private theorem variable_degree (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (m : Slot u c → M) (k : Slot u c → K) (b : Bool)
    (t : Plan u c PK M R C S K Z) (l : History u C S)
    (slots : Finset (Slot u c)) (g h d : ℕ) (cap : t.Bounded slots g h d)
    (n : ℕ) (v : Hash PK M C S K → Ket (PK × M × S) R Z) (deg : Degrees n v) :
    Local (PK × M × C × S) K (2*(n+h)+slots.card+d) (fun H =>
      (run P pk sk z (solver P.enc pk z salt (H,m,k) b t l) (v H) : ℂ)) := by
  induction t generalizing l slots g h d n v with
  | done =>
    simp only [solver,run,Complex.ofReal_zero]
    exact constant _ _
  | gate U t ih =>
    exact ih l slots g h d cap n _ (compute_degree (X:=PK × M × S) (R:=R) (Z:=Z) n U v deg)
  | readG p t ih =>
    exact ih l slots (g-1) h d cap.2 n _ (read_degree p n v deg)
  | readH p t ih =>
    obtain ⟨pos,rest⟩ := cap
    apply widen (ih l slots g (h-1) d rest (n+1) _
      (port_degree (X:=PK × M × S) (R:=R) (Z:=Z) n p id v deg))
    omega
  | observe f t ih =>
    simp only [solver,run,Complex.ofReal_sum]
    apply QuantumLimitedTables.sum
    intro j _
    exact ih j l slots g h d (cap j) n _ (observe_degree f j n v deg)
  | challenge j t ih =>
    obtain ⟨mem,rest⟩ := cap
    have pos := Finset.card_pos.mpr ⟨j,mem⟩
    simp only [solver,run,Complex.ofReal_sum]
    apply QuantumLimitedTables.sum
    intro y _
    let a := (pk j.1,m j,salt j)
    let ct := P.enc (pk j.1) (m j) y
    let tail := fun r => t (ct,salt j,if b then r else k j)
    let next := (j.1,ct,salt j)::l
    let w := fun H => cut a (fun o => o.getD z) (v H) y
    have dw := cut_degree a (fun o => o.getD z) y n v deg
    have pick := choose_cell (2*(n+h)+(slots.erase j).card+d)
      (pk j.1,m j,ct,salt j)
      (fun r H => (run P pk sk z (solver P.enc pk z salt (H,m,k) b (tail r) next) (w H) : ℂ))
      (fun r => ih (ct,salt j,if b then r else k j) next (slots.erase j) g h d (rest _) n w dw)
    apply widen pick
    rw [Finset.card_erase_of_mem mem]
    omega
  | decap i ct s t ih =>
    obtain ⟨pos,rest⟩ := cap
    by_cases bad : Plan.forbidden true pk l i ct s
    · simp only [solver,if_pos bad,run,Complex.ofReal_zero]
      exact constant _ _
    simp only [solver,if_neg bad,run,Complex.ofReal_sum]
    apply QuantumLimitedTables.sum
    intro a _
    have branch := ext_degree (fibers P.enc (pk i) ct s) a n v deg
    cases a with
    | none =>
      apply widen (ih none l slots g h (d-1) (rest none) n _ branch)
      omega
    | some a =>
      simp only [run,Complex.ofReal_sum]
      apply QuantumLimitedTables.sum
      intro yes _
      let r := request P (pk i) (sk i) ct s z
      let w := fun H => cut r.x r.verify (extPart r.S (v H) (some a)) yes
      have dw : Degrees n w := cut_degree r.x r.verify yes n _ branch
      by_cases ok : ((r.answer yes).map fun x => x.2.1).map (fun m' => (pk i,m',s)) = some a
      · dsimp only [r] at ok
        simp only [if_pos ok,Plan.outcome]
        have pick := choose_cell (2*(n+h)+slots.card+(d-1)) (pk i,a.2.1,ct,s)
          (fun y H => (run P pk sk z (solver P.enc pk z salt (H,m,k) b (t (some y)) l) (w H) : ℂ))
          (fun y => ih (some y) l slots g h (d-1) (rest _) n w dw)
        apply widen pick
        omega
      · dsimp only [r] at ok
        simp only [if_neg ok,run,success]
        apply widen (submit_degree (pk i,a.2.1,a.2.2) z
          (fun y => decide (P.dec (sk i) (P.enc (pk i) a.2.1 y) ≠ some a.2.1)) n w dw)
        omega

/-- Bound the table dependence of the FFP solver's success probability.
G reads, including the final FFP check, introduce no H dependence. -/
theorem solver_degree (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (m : Slot u c → M) (k : Slot u c → K) (b : Bool)
    (t : Plan u c PK M R C S K Z) (l : History u C S) (slots : Finset (Slot u c))
    (g h d : ℕ) (cap : t.Bounded slots g h d) (v : Ket (PK × M × S) R Z) :
    Local (PK × M × C × S) K (2*h+slots.card+d) (fun H =>
      (run P pk sk z (solver P.enc pk z salt (H,m,k) b t l) v : ℂ)) := by
  simpa only [Nat.zero_add] using
    variable_degree P pk sk z salt m k b t l slots g h d cap 0 (fun _ => v) (fun _ => constant _ _)

end
end Frodo.Security.GHS5.FFP
