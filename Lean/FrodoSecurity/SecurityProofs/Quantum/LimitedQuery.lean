import SecurityProofs.Quantum.LimitedTables
import SecurityProofs.Quantum.SearchOracle

/-! Exact finite polynomial method for adaptive measured quantum queries.
A path with total matrix-entry dependency q has probability of degree at
most 2q in the table entries. The proof preserves outcome-dependent control. -/
namespace Frodo.Security.QuantumLimitedTables
open Figure5MixtureSecurity SHAKEMatrix
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 180000
variable {X Y I : Type} [DecidableEq X]

/-- A finite sum of functions, each depending on at most d addresses. -/
inductive Local (X Y : Type) (d : ℕ) : ((X→Y) → ℂ) → Prop where
  | entry (s : Finset X) (size : s.card ≤ d) (f : (s→Y)→ℂ) :
      Local X Y d (fun H => f (fun x => H x))
  | add {f g} : Local X Y d f → Local X Y d g → Local X Y d (fun H => f H+g H)

theorem constant (d : ℕ) (z : ℂ) : Local X Y d (fun _ => z) :=
  Local.entry ∅ (by simp) (fun _ => z)

theorem widen {n m : ℕ} {f : (X→Y)→ℂ} (h : Local X Y n f) (le : n≤m) : Local X Y m f := by
  induction h with
  | entry s size w => exact .entry s (size.trans le) w
  | add _ _ a b => exact .add a b

theorem sum {J : Type} (s : Finset J) (n : ℕ) (f : J→(X→Y)→ℂ) (h : ∀i∈s, Local X Y n (f i)) :
    Local X Y n (fun H => ∑ i ∈s,f i H) := by
  classical
  induction s using Finset.induction_on with
  | empty => simpa using (constant (X:=X) (Y:=Y) n 0)
  | @insert a s ha ih =>
    simpa [Finset.sum_insert ha] using Local.add (h a (by simp)) (ih (fun i hi => h i (by simp [hi])))

theorem conj {n : ℕ} {f : (X→Y)→ℂ} (hf : Local X Y n f) :
    Local X Y n (fun H => star (f H)) := by
  induction hf with
  | entry s size w => exact .entry s size (fun z => star (w z))
  | add _ _ a b => simpa only [star_add] using Local.add a b

theorem prod {n m : ℕ} {f g : (X→Y)→ℂ} (hf : Local X Y n f) (hg : Local X Y m g) :
    Local X Y (n+m) (fun H => f H*g H) := by
  induction hf with
  | entry s nle F =>
    induction hg with
    | entry t mle G =>
      apply Local.entry (s∪t) ((Finset.card_union_le ..).trans (Nat.add_le_add nle mle))
        (fun u => F (fun a => u ⟨a,Finset.mem_union_left t a.2⟩) * G (fun a => u ⟨a,Finset.mem_union_right s a.2⟩))
    | add _ _ a b => simpa only [mul_add] using Local.add a b
  | add _ _ a b => simpa only [add_mul] using Local.add a b

/-- Restriction to a set includes event correlations between all its addresses. -/
def SameMarginals [Fintype X] [Fintype Y] (μ ν : PMF (X→Y)) (d : ℕ) :=
  ∀ s : Finset X, s.card≤d → μ.map (fun H => fun x : s => H x)=ν.map (fun H => fun x : s => H x)

open private QuantumSearchOracle.mean_map from SecurityProofs.Quantum.SearchOracle

theorem same_score [Fintype X] [Fintype Y] (μ ν : PMF (X→Y)) (d : ℕ) (eq : SameMarginals μ ν d)
    (f : (X→Y)→ℂ) (bound : Local X Y d f) : mean μ (fun H => (f H).re)=mean ν (fun H => (f H).re) := by
  induction bound with
  | entry s size F =>
    let r := fun (H : X→Y) => fun x : s => H x
    let v := fun x : s→Y => (F x).re
    exact (QuantumSearchOracle.mean_map μ r v).symm.trans ((congrArg (fun law => mean law v) (eq s size)).trans
      (QuantumSearchOracle.mean_map ν r v))
  | add _ _ a b => simp only [Complex.add_re,mean_add,a,b]

variable [Fintype I]

/-- Finite instruments with arbitrary outcome-dependent continuation. An
entry K(H,o,a,i) is the amplitude from basis i to a with outcome o. -/
inductive Circuit (X Y I : Type) : Type 1 where
  | done (E : Finset I)
  | step {O : Type} [Fintype O] (K : (X→Y) → O → I → I → ℂ) (tail : O → Circuit X Y I)

/-- The matrix element of the acceptance effect after propagating it
backward through the instrument. -/
def effect : Circuit X Y I → (X→Y) → I → I → ℂ
  | .done E,_,i,j => if i=j ∧ i∈E then 1 else 0
  | @Circuit.step _ _ _ O _ K t,H,i,j =>
    ∑ o : O,∑ a : I,∑ b : I,star (K H o a i)*K H o b j*effect (t o) H a b

def cost : Circuit X Y I → ℕ → Prop
  | .done _,_ => True
  | @Circuit.step _ _ _ _ _ K t,q => ∃ d ≤ q, (∀ o a i, Local X Y d (fun H => K H o a i)) ∧ ∀ o, cost (t o) (q-d)

theorem effect_local (C : Circuit X Y I) (q : ℕ) (cap : cost C q) (i j : I) :
    Local X Y (2*q) (fun H => effect C H i j) := by
  induction C generalizing q i j with
  | done E => exact constant _ _
  | @step O _ K tail ih =>
    obtain ⟨d,bd,entry,sub⟩ := cap
    apply sum;intro o _
    apply sum;intro a _
    apply sum;intro b _
    apply widen (prod (prod (conj (entry o a i)) (entry o b j)) (ih o (q-d) (sub o) a b))
    omega

theorem probability_equal [Fintype X] [Fintype Y] (μ ν : PMF (X→Y)) (C : Circuit X Y I)
    (q : ℕ) (cap : cost C q) (marginals : SameMarginals μ ν (2*q)) (i : I) :
    mean μ (fun H => (effect C H i i).re) = mean ν (fun H => (effect C H i i).re) :=
  same_score μ ν (2*q) marginals _ (effect_local C q cap i i)

/-- The initial density matrix may contain arbitrary coherent superpositions. -/
def expectation (C : Circuit X Y I) (ρ : I → I → ℂ) (H : X→Y) : ℝ :=
  (∑ i : I,∑ j : I,ρ j i * effect C H i j).re

theorem instrument_equal [Fintype X] [Fintype Y] (μ ν : PMF (X→Y)) (C : Circuit X Y I)
    (q : ℕ) (cap : cost C q) (marginals : SameMarginals μ ν (2*q)) (ρ : I→I→ℂ) :
    mean μ (expectation C ρ)=mean ν (expectation C ρ) := by
  apply same_score μ ν _ marginals
  apply sum; intro i _
  apply sum; intro j _
  simpa only [Nat.zero_add] using prod (constant (X:=X) (Y:=Y) 0 (ρ j i)) (effect_local C q cap i j)

open private SHAKEMatrix.flat_snd from SecurityProofs.Shared.SHAKEMatrix
private theorem uniform_restrict [Fintype X] [Fintype Y] [Nonempty Y] (s : Finset X) :
    (flat (X→Y)).map (fun H => fun x : s => H x)=flat (s→Y) := by
  classical
  let split := (Equiv.piEquivPiSubtypeProd (fun x : X => x∈s) (fun _ => Y)).trans (Equiv.prodComm ..)
  change (flat (X→Y)).map (Prod.snd ∘ split)=flat (s→Y)
  rw [←PMF.map_comp, flat_equiv, SHAKEMatrix.flat_snd]

theorem seeded_equivalent {K : Type} [Field K] [Fintype K] [Fintype X] [Fintype Y] [Nonempty Y]
    (code : X ↪ K) (decode : K→Y) (balanced : (flat K).map decode=flat Y) (C : Circuit X Y I)
    (q : ℕ) (cap : cost C q) (ρ : I→I→ℂ) :
    mean (flat (Fin (2*q) → K)) (fun seed => expectation C ρ (fun x => decode (read code seed x))) =
      mean (flat (X→Y)) (expectation C ρ) := by
  let draw := fun seed : Fin (2*q) → K => fun x : X => decode (read code seed x)
  let seed := flat (Fin (2*q) → K)
  apply (QuantumSearchOracle.mean_map seed draw (expectation C ρ)).symm.trans
  apply instrument_equal _ _ C q cap _ ρ
  intro s small
  rw [PMF.map_comp,uniform_restrict]
  exact uniform_project code decode balanced _ s small

end
end Frodo.Security.QuantumLimitedTables
