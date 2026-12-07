import SecurityProofs.Quantum.ClassicalDecapStep

/-! A measured classical decapsulation interface interleaved with coherent
public computations. The caller can branch on the returned key and on its
own measurements. The extraction outcome is summed out privately. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 700000
set_option linter.unusedSectionVars false
variable {X Z Y : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Y] [Nonempty Y] {p : Profile}

inductive Tree (p : Profile) (X Z : Type) [Fintype X] [Fintype Z] : Type where
  | done (event : Finset (Z × DB X (G2Answer p)))
  | gate (U : Unitary Z) (tail : Tree p X Z)
  | read (port : Port X (G2Answer p) Z) (tail : Tree p X Z)
  | observe (label : Z → Z) (tail : Z → Tree p X Z)
  | decap (r : Request p X) (tail : Field p → Tree p X Z)

def visible (label : Z → Z) (v : Ket X Y Z) (o : Z) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun a => if label a.1=o then v a else 0

theorem visible_total (label : Z → Z) (v : Ket X Y Z) :
    ∑ o, ‖visible label v o‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro a _
  simp [visible,apply_ite]

theorem visible_sub (label : Z → Z) (u v : Ket X Y Z) (o : Z) :
    visible label (u-v) o = visible label u o - visible label v o := by
  ext a; by_cases h : label a.1=o <;> simp [visible,h]

def run (mode : Mode) (pr : Ietf.Primitives) : Tree p X Z → Ket X (G2Answer p) Z → ℝ
  | .done E,v => QROM.acceptMass E v
  | .gate U t,v => run mode pr t (compute U v)
  | .read P t,v => run mode pr t (Sequence.query P v)
  | .observe l t,v => ∑ o, run mode pr (t o) (visible l v o)
  | .decap r t,v => ∑ o : Option X × Field p, run mode pr (t o.2) (branch mode pr r v o.1 o.2)

def fail (pr : Ietf.Primitives) : Tree p X Z → Ket X (G2Answer p) Z → ℝ
  | .done _,_ => 0
  | .gate U t,v => fail pr t (compute U v)
  | .read P t,v => fail pr t (Sequence.query P v)
  | .observe l t,v => ∑ o, fail pr (t o) (visible l v o)
  | .decap r t,v => ∑ o : Option X × Field p,
      let w := branch .sim pr r v o.1 o.2
      if bad pr r o.1 then ‖w‖^2 else fail pr (t o.2) w

theorem run_bounds (mode : Mode) (pr : Ietf.Primitives) (tree : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    0 ≤ run mode pr tree v ∧ run mode pr tree v ≤ ‖v‖^2 := by
  induction tree generalizing v with
  | done E =>
    refine ⟨QROM.acceptMass_nonneg ..,?_⟩
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X (G2Answer p) => ℂ)]
    exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ E) fun i _ _ => sq_nonneg _
  | gate U t ih => simpa only [run,compute_norm] using ih (compute U v)
  | read P t ih => simpa only [run,LinearIsometryEquiv.norm_map] using ih (Sequence.query P v)
  | observe l t ih =>
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o _).1),(Finset.sum_le_sum (fun o _ => (ih o _).2)).trans_eq (visible_total l v)⟩
  | decap r t ih =>
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o.2 _).1),(Finset.sum_le_sum (fun (o : Option X × Field p) _ => (ih o.2 (branch mode pr r v o.1 o.2)).2)).trans_eq (branch_total ..)⟩

private theorem diff_sum {A : Type} [Fintype A] (f g : A → ℝ) :
    |(∑ i, f i) - ∑ i, g i| ≤ ∑ i, |f i-g i| := by
  rw [←Finset.sum_sub_distrib]; exact Finset.abs_sum_le_sum_abs _ _

/-- The mismatch test on a nonempty extracted address is calculated entirely
from the classical request and the classical private extractor result.
Consequently the middle/simulator hop charges a first mismatch linearly. -/
theorem stopped (pr : Ietf.Primitives) (tree : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    |run .middle pr tree v - run .sim pr tree v| ≤ fail pr tree v := by
  induction tree generalizing v with
  | done E => simp [run,fail]
  | gate U t ih => exact ih _
  | read P t ih => exact ih _
  | observe l t ih => exact (diff_sum _ _).trans (Finset.sum_le_sum fun o _ => ih o _)
  | decap r t ih =>
    let a := fun o : Option X × Field p => run .middle pr (t o.2) (branch .middle pr r v o.1 o.2)
    let b := fun o : Option X × Field p => run .sim pr (t o.2) (branch .sim pr r v o.1 o.2)
    let upper := fun x : Option X => ∑ k : Field p, if bad pr r x then ‖branch .sim pr r v x k‖^2
      else fail pr (t k) (branch .sim pr r v x k)
    have localGap (x : Option X) :
        |(∑ k, a (x,k))-(∑ k, b (x,k))| ≤ upper x := by
      by_cases h : bad pr r x
      · have a₀ := Finset.sum_nonneg (s:=Finset.univ) (fun k _ => (run_bounds .middle pr (t k) (branch .middle pr r v x k)).1)
        have b₀ := Finset.sum_nonneg (s:=Finset.univ) (fun k _ => (run_bounds .sim pr (t k) (branch .sim pr r v x k)).1)
        have hi (m : Mode) := (Finset.sum_le_sum (s:=Finset.univ) (fun k _ => (run_bounds m pr (t k) (branch m pr r v x k)).2)).trans_eq (branch_sum_key m pr r v x)
        simp only [upper,if_pos h,branch_sum_key,a,b]
        exact abs_le.mpr ⟨by linarith [hi .sim],by linarith [hi .middle]⟩
      · simp only [upper,if_neg h,a,b,same_good pr r x h]
        exact (diff_sum _ _).trans (Finset.sum_le_sum (fun k _ => ih k _))
    change |(∑ o, a o) - ∑ o, b o| ≤ _
    rw [Fintype.sum_prod_type,Fintype.sum_prod_type]
    unfold fail; rw [Fintype.sum_prod_type]; exact (diff_sum _ _).trans (Finset.sum_le_sum fun x _ => localGap x)

end
end Frodo.Security.QuantumDecapInstrument.Measured
