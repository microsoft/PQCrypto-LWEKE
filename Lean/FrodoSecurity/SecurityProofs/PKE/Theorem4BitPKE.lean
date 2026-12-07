import SecurityProofs.PKE.Theorem4BitReduction

/-! Bit-circuit instantiations of both ordinary decision-LWE games for
the general, normalized single-challenge IND-CPA FrodoPKE theorem. -/
namespace Frodo.Security.NormalForm.BitCircuit
open Frodo.Algebraic LWEBridge NormalGame
noncomputable section
set_option linter.unusedSectionVars false

def bitTest (d n m : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool)
    (Y : Mtx (RingQ d) n n) (b₀ : Col (RingQ d) n) (z : Mtx (RingQ d) m n × Col (RingQ d) m) : PMF Bool :=
  invoke d n m test ((preprocess n m d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2)))

def gap (χ : PMF (RingQ d)) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :=
  |Hybrid.win (sourceReal χ (bitTest d n m test))-Hybrid.win (sourceIdeal (bitTest d n m test))|

/-- The decision procedures consume 2n and 2n+8 rows. Each uses its own
preprocessing circuit and calls the corresponding hybrid test at most once. -/
theorem theorem3_to_uniform (d n : ℕ) (χ : PMF (Z (d+1))) (A : PKE.Adversary (d+1) n Msg St)
    (enc : Msg → Mat (d+1) 8 8) :
    let Bc := columnTest (d+1) n (PKE.columnDistinguisher (law χ) A enc)
    let Br := rowTest (d+1) n (PKE.rowDistinguisher (law χ) A enc)
    2*|Hybrid.win (PKE.indCpaGame (law χ) A enc)-1/2| ≤ 64*gap χ Bc+64*gap χ Br ∧
      (preprocess n n d).size ≤ preprocessBudget n n d ∧
      (preprocess n (n+8) d).size ≤ preprocessBudget n (n+8) d := by
  intro Bc Br
  have h := PKE.normalized_classical_bound (law χ) A enc
  rw [column_adv,row_adv] at h
  have c := (circuit_theorem4 d n n χ Bc).2
  have r := (circuit_theorem4 d n (n+8) χ Br).2
  change _ ≤ 4*gap χ Bc at c
  change _ ≤ 4*gap χ Br at r
  change _ ≤ 16*|Hybrid.win (normalReal χ Bc)-Hybrid.win (normalIdeal Bc)|+
    16*|Hybrid.win (normalReal χ Br)-Hybrid.win (normalIdeal Br)| at h
  exact ⟨by linarith,preprocess_size ..,preprocess_size ..⟩

end
end Frodo.Security.NormalForm.BitCircuit
