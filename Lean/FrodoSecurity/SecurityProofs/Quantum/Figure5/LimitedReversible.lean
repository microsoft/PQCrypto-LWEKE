import SecurityProofs.Quantum.LimitedBitCost
import SecurityProofs.Quantum.Figure5.LimitedTester
import SecurityProofs.Quantum.SparseReversible

/-! Reversible realization of each binary-field Horner layer used by the
ordinary PKE tester. Input wires are retained and the gate scratch is clean.
A fresh register holds the result passed to the next layer. -/
namespace Frodo.Security.QuantumLimitedBitCost
open NormalForm.BitCircuit QuantumSparseStorage.Reversible
open Frodo Figure5Profile Figure5LimitedEncoding
open scoped BigOperators
noncomputable section
set_option linter.unusedSectionVars false
variable {m : ℕ} {K : Type} [Field K] [Algebra B K]
abbrev Inputs (m : ℕ) := (Fin m ⊕ Fin m) ⊕ Fin m
private def lut (op : B→B→B) (a b _ : Bool) := Figure5LimitedEncoding.bit.symm (op (Figure5LimitedEncoding.bit a) (Figure5LimitedEncoding.bit b))

private def formula : Term m → Expr (Inputs m)
  | .left i => .var (.inl (.inl i))
  | .right j => .var (.inl (.inr j))
  | .constant c => .bit (Figure5LimitedEncoding.bit.symm c)
  | .xor a b => .lut (lut (·+·)) (formula a) (formula b) (.bit false)
  | .and a b => .lut (lut (·*·)) (formula a) (formula b) (.bit false)

private def wires (x y coeff : Word m) : Inputs m → Bool :=
  Sum.elim (Sum.elim (Figure5LimitedEncoding.bit.symm ∘ x) (Figure5LimitedEncoding.bit.symm ∘ y)) (Figure5LimitedEncoding.bit.symm ∘ coeff)

private theorem formula_eval (t : Term m) (x y coeff : Word m) :
    (formula t).eval (wires x y coeff)=Figure5LimitedEncoding.bit.symm (t.eval x y) := by
  induction t with
  | left | right | constant => rfl
  | xor _ _ a b | and _ _ a b => simp [formula,Expr.eval,a,b,Term.eval,lut]

private theorem formula_size (t : Term m) : (formula t).size=t.size := by
  induction t with
  | left | right | constant => rfl
  | xor _ _ a b | and _ _ a b => simp [formula,Expr.size,Term.size,a,b]

def layer (basis : Module.Basis (Fin m) B K) (k : Fin m) : Expr (Inputs m) :=
  .lut (lut (·+·)) (.var (.inr k)) (formula (multiply basis k)) (.bit false)

theorem layer_eval (basis : Module.Basis (Fin m) B K) (x y c : Word m) (k : Fin m) :
    (layer basis k).eval (wires x y c) =
      Figure5LimitedEncoding.bit.symm (c k+basis.equivFun (basis.equivFun.symm x*basis.equivFun.symm y) k) := by
  simp only [layer,Expr.eval,formula_eval,lut,Equiv.apply_symm_apply,multiply_correct]
  change Figure5LimitedEncoding.bit.symm (Figure5LimitedEncoding.bit (Figure5LimitedEncoding.bit.symm (c k))+_) = _
  rw [Equiv.apply_symm_apply]

theorem clean_layer (basis : Module.Basis (Fin m) B K) (x y c : Word m) (k : Fin m) (dst : Bool) :
    (clean (layer basis k)).eval (wires x y c) (dst,(layout (layer basis k)).zero) =
      (dst ^^ Figure5LimitedEncoding.bit.symm (c k+basis.equivFun (basis.equivFun.symm x*basis.equivFun.symm y) k),
        (layout (layer basis k)).zero) := by rw [clean_eval,layer_eval]

def reversibleGates (basis : Module.Basis (Fin m) B K) (n : ℕ) := n*layerCost (layer basis)

theorem reversible_count (basis : Module.Basis (Fin m) B K) (n : ℕ) :
    reversibleGates basis n=n*(6*m^3+2*m^2+3*m) := by
  unfold reversibleGates layerCost
  simp only [clean_cost,layer,Expr.size,formula_size,multiply_size,Finset.sum_const,
    Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_id]
  ring

theorem budget_count (p : KEM.Profile) (B₀ : QROM.Budget) :
    reversibleGates (Figure5LimitedEncoding.basis p) (Figure5LimitedHash.seedSize B₀) =
      4*(B₀.q+B₀.qF+B₀.qD)*(6*(Figure5LimitedEncoding.bits p)^3+
        2*(Figure5LimitedEncoding.bits p)^2+3*Figure5LimitedEncoding.bits p) :=
  reversible_count _ _

end
end Frodo.Security.QuantumLimitedBitCost
