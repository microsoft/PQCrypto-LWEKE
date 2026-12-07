import SecurityProofs.AppendixC.Lemma2Law
import SecurityProofs.AppendixC.USimulation

namespace Frodo.Security.Lemma2Model
open OracleComp OracleSpec Games USimulation
open scoped Classical
noncomputable section
abbrev Index := ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit))

def gCost : Index → ℕ
  | .inl (.inr (.inl ())) => 1
  | _ => 0

def pCost : Index → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

def challengeCost : Index → ℕ
  | .inr (.inl ()) => 1
  | _ => 0

/-- The strategy obeys the budgets on its entire query tree. -/
theorem counts (Salt : Type) (pk : Fin 1 → Unit) :
    Within gCost (search Salt pk) 0 ∧ Within pCost (search Salt pk) 1 ∧
      Within challengeCost (search Salt pk) 1 :=
  ⟨⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩,
   ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩,
   ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩⟩

/-- With one challenge, two possible messages, zero public G calls, and a
uniformly independent base ciphertext, the printed right side is below 3/4. -/
theorem printed_rhs {ι : Type} {H : OracleSpec ι} [DecidableEq ι] [H.DecidableEq]
    [∀ i, SelectableType (H.range i)] (bits : ℕ) (hbits : 3 ≤ bits)
    (B : (Fin 1 → Unit) → OracleComp (PublicOracles H ++ₒ cpaSpec 1 Bool Bool) Bool)
    (ok : probFailure (Games.runROM (Games.indCPA (asPKE H) 1 1 B)) = 0) :
    (0:ℝ)*(1/2) + 6*0/2 + 1/2^bits + 1/2 +
      2*Games.indAdvantage (Games.runROM (Games.indCPA (asPKE H) 1 1 B)) ok < 3/4 := by
  rw [ind_zero]
  have pow : (2:ℝ)^3 ≤ 2^bits := pow_le_pow_right₀ (by norm_num) hbits
  have h : (1:ℝ)/2^bits ≤ 1/2^3 := one_div_le_one_div_of_le (by positivity) pow
  norm_num at h ⊢
  linarith

end
end Frodo.Security.Lemma2Model
