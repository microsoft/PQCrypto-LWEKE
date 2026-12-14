import SecurityProofs.Quantum.GHS5.Degree
import SecurityProofs.Quantum.GHS5.Theorem5
import SecurityProofs.Quantum.RewindReplace

/-! Replace the full private H table of the failure finder by the evaluation
of one random polynomial throughout the entire interaction. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 230000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
variable [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
open Figure5MixtureSecurity SHAKEMatrix

open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix
open QuantumLimitedTables (Local same_score)

private theorem exchange {I J : Type} [Fintype I] [Fintype J]
    (μ : PMF I) (ν : PMF J) (f : I → J → ℝ) :
    mean μ (fun i => mean ν (f i)) = mean ν (fun j => mean μ (fun i => f i j)) := by
  unfold mean
  simp only [Finset.mul_sum]
  rw [Finset.sum_comm]
  exact Finset.sum_congr rfl fun _ _ => Finset.sum_congr rfl fun _ _ => mul_left_comm ..

private theorem independent {I J L : Type} [Fintype I] [Fintype J] [Fintype L]
    [Nonempty I] [Nonempty J] [Nonempty L] (f : I × J → L → ℝ) :
    mean (flat (I × J)) (fun w => mean (flat L) (f w)) =
      mean (flat J) fun j => mean (flat L) fun l => mean (flat I) fun i => f (i,j) l := by
  rw [←SHAKEMatrix.flat_pair]
  change mean ((flat I).bind fun i => (flat J).bind fun j => PMF.pure (i,j)) _ = _
  simp only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure]
  rw [exchange]
  exact congrArg (mean _) (funext fun _ => exchange ..)

variable {𝔽 : Type} [Field 𝔽] [Fintype 𝔽]

def seededFailure (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z)
    (code : (PK × M × C × S) ↪ 𝔽) (decode : 𝔽 → K) (n : ℕ) :=
  (mean keys fun ks =>
    mean (flat ((Slot u c → M) × (Slot u c → K))) fun mk =>
    mean (flat (Slot u c → S)) fun salt =>
    mean (Rewind.Degree.polynomial code decode n) fun H =>
      auditTrial P ks z A (H,mk) salt true + auditTrial P ks z A (H,mk) salt false) / 2

private theorem replace {I : Type} [Fintype I] (n : ℕ) (code : I ↪ 𝔽)
    (decode : 𝔽 → K) (balanced : (flat 𝔽).map decode = flat K)
    (p : (I → K) → ℝ) (loc : Local I K n (fun H => (p H : ℂ))) :
    mean (flat (I → K)) p = mean (Rewind.Degree.polynomial code decode n) p :=
  same_score _ _ n (Rewind.Degree.polynomial_marginals code decode balanced n) _ loc

private theorem seeded_mean {I J L : Type} [eqI : DecidableEq I] [Fintype I] [Fintype J] [Fintype L]
    [Nonempty J] [Nonempty L] (n : ℕ) (code : I ↪ 𝔽)
    (decode : 𝔽 → K) (balanced : (flat 𝔽).map decode = flat K)
    (p : (I → K) × J → L → Bool → ℝ)
    (loc : ∀ j l b, Local I K n (fun H => (p (H,j) l b : ℂ))) :
    (mean (flat ((I → K) × J)) fun w => mean (flat L) fun l => p w l true + p w l false) =
      (mean (flat J) fun j => mean (flat L) fun l =>
        mean (Rewind.Degree.polynomial code decode n) fun H =>
          p (H,j) l true + p (H,j) l false) := by
  have eq : eqI = Classical.typeDecidableEq I := Subsingleton.elim _ _
  subst eqI
  refine (independent (fun w l => p w l true + p w l false)).trans ?_
  refine congrArg (mean (flat J)) (funext fun j => ?_)
  refine congrArg (mean (flat L)) (funext fun l => ?_)
  refine replace n code decode balanced (fun H => p (H,j) l true + p (H,j) l false) ?_
  simp only [Complex.ofReal_add]
  exact Local.add (loc j l true) (loc j l false)

private theorem audit_local (P : STU.Base PK SK C M R) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ks : Keys u PK SK) (mk : (Slot u c → M) × (Slot u c → K))
    (salt : Slot u c → S) (b : Bool) :
    Local (PK × M × C × S) K (2*h+u*c+d)
      (fun H => (auditTrial P ks z A (H,mk) salt b : ℂ)) := by
  have slots : (Finset.univ : Finset (Slot u c)).card = u*c := by
    simp only [Finset.card_univ,Slot,Fintype.card_prod,Fintype.card_fin]
  have hloc := FFP.solver_degree P (pub ks) (sec ks) z salt mk.1 mk.2 b
    (A.plan (pub ks)) [] Finset.univ g h d (cap (pub ks)) (uniformTable (A.initial (pub ks)))
  rw [slots] at hloc
  exact hloc

theorem seeded_eq (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (code : (PK × M × C × S) ↪ 𝔽) (decode : 𝔽 → K) (balanced : (flat 𝔽).map decode = flat K) :
    findFailure P keys z A = seededFailure P keys z A code decode (2*h+u*c+d) := by
  unfold findFailure expectation seededFailure
  refine congrArg (fun x : ℝ => x / 2) ?_
  refine congrArg (mean keys) (funext fun ks => ?_)
  exact seeded_mean (2*h+u*c+d) code decode balanced (auditTrial P ks z A)
    (audit_local P z A g h d cap ks)

end
end Frodo.Security.GHS5
