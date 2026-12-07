import SecurityProofs.Quantum.MeasuredReplySwap
import SecurityProofs.Quantum.MeasuredMarginal
import SecurityProofs.Quantum.ClassicalDecapCoupling

/-! Defer a private extraction across the remaining ordinary game, then
remove the records one at a time. All branch probabilities are unnormalized,
so the cost at any depth is weighted by the probability of reaching it. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence QROM
open Measured (Tree visible projected branch)
open Frodo.KEM (Profile)
open scoped Classical
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
noncomputable section
set_option maxHeartbeats 250000
set_option maxRecDepth 6500
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

private theorem add_step (q : ℕ) (hq : 0<q) (s n : ℝ) :
    (s*n)*n+((q-1:ℕ):ℝ)*s*n^2=(q:ℝ)*s*n^2 := by
  have e : (q:ℝ)=((q-1:ℕ):ℝ)+1 := by exact_mod_cast (by omega : q=(q-1)+1)
  conv_rhs => rw [e]
  ring

/-- Move a single extraction all the way to an ordinary adversary's terminal
measurement. Intermediate ordinary requests may depend on past real replies. -/
theorem slide (pr : Ietf.Primitives) (r : Request p X) (ε : ℝ)
    (cap : ∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε)
    (tree : Tree p X Z) (q : ℕ) (hq : queries tree q) (hv : visibleEnds tree)
    (v : Ket X (G2Answer p) Z) :
    |(∑ i, run pr true tree (projected pr r v i))-run pr true tree v| ≤
      (q:ℝ)*sharpScale ε*‖v‖^2 := by
  induction tree generalizing q v with
  | done E =>
    obtain ⟨V,rfl⟩ := hv
    simp only [run,if_true,visible_mass,sub_self,abs_zero]; positivity
  | gate U t ih =>
    simpa only [run,←project_gate,compute_norm] using ih q hq hv (compute U v)
  | observe l t ih =>
    simp only [run,←project_visible]
    rw [Finset.sum_comm]
    apply (Measured.diff_sum _ _).trans
    apply (Finset.sum_le_sum (fun o _ => ih o q (hq o) (hv o) (visible l v o))).trans_eq
    rw [←Finset.mul_sum,Measured.visible_total]
  | read P t ih =>
    let a := fun i => applyPort P (projected pr r v i)
    let b := projected pr r (applyPort P v)
    have ha : ∑ i, ‖a i‖^2=‖v‖^2 := by simp only [a,applyPort,LinearIsometryEquiv.norm_map,projected_total]
    have hb : ∑ i, ‖b i‖^2=‖v‖^2 := by simp only [b,projected_total,applyPort,LinearIsometryEquiv.norm_map]
    have exch := (ensemble pr (fun _ => t) a b ‖v‖ (norm_nonneg _) ha hb).trans
      (mul_le_mul_of_nonneg_right (query_swap pr r ε cap P v) (norm_nonneg v))
    have tail := ih (q-1) hq.2 hv (applyPort P v)
    simp only [applyPort,LinearIsometryEquiv.norm_map] at tail
    exact (abs_sub_le ..).trans ((add_le_add exch tail).trans_eq (add_step q hq.1 _ _))
  | decap a t ih =>
    let u := fun (o : Option X × Field p) => reply pr a o.2 (projected pr r v o.1)
    let w := fun (o : Option X × Field p) => projected pr r (reply pr a o.2 v) o.1
    have hu : ∑ o, ‖u o‖^2=‖v‖^2 := by simp only [Fintype.sum_prod_type,u,reply_total,projected_total]
    have hw : ∑ o, ‖w o‖^2=‖v‖^2 := by
      rw [Fintype.sum_prod_type,Finset.sum_comm]; simp only [w,projected_total,reply_total]
    have exch := (ensemble pr (fun (o : Option X × Field p) => t o.2) u w ‖v‖ (norm_nonneg _) hu hw).trans
      (mul_le_mul_of_nonneg_right (reply_swap pr r a ε cap v) (norm_nonneg v))
    have tail := (Measured.diff_sum (fun k => ∑ i, run pr true (t k) (projected pr r (reply pr a k v) i))
      (fun k => run pr true (t k) (reply pr a k v))).trans
      (Finset.sum_le_sum fun k _ => ih k (q-1) (hq.2 k) (hv k) (reply pr a k v))
    rw [←Finset.mul_sum,reply_total] at tail
    simp only [Fintype.sum_prod_type,u,w] at exch
    rw [Finset.sum_comm (f:=fun i k => run pr true (t k) (projected pr r (reply pr a k v) i))] at exch
    exact (abs_sub_le ..).trans ((add_le_add exch tail).trans_eq (add_step q hq.1 _ _))

/-- Insert every real-game extractor privately, allowing arbitrary branching
on public keys and on visible-register measurements. -/
theorem sharpErase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z) (q d : ℕ)
    (hq : queries tree q) (hd : Measured.budget tree d) (hv : visibleEnds tree)
    (cap : Measured.bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run pr true tree v-Measured.run .real pr tree v| ≤ (d:ℝ)*(q:ℝ)*sharpScale ε*‖v‖^2 := by
  induction tree generalizing q d v with
  | done E => simp only [run,Measured.run,if_true,sub_self,abs_zero]; positivity
  | gate U t ih => simpa only [run,Measured.run,compute_norm] using ih q d hq hd hv cap (compute U v)
  | read P t ih =>
    have h := ih (q-1) d hq.2 hd hv cap (applyPort P v)
    simp only [applyPort,LinearIsometryEquiv.norm_map] at h
    apply h.trans
    gcongr
    exact_mod_cast Nat.sub_le q 1
  | observe l t ih =>
    apply (Measured.diff_sum _ _).trans
    apply (Finset.sum_le_sum (fun o _ => ih o q d (hq o) (hd o) (hv o) (cap o) (visible l v o))).trans_eq
    rw [←Finset.mul_sum,Measured.visible_total]
  | decap r t ih =>
    have first := slide pr r ε cap.1 (.decap r t) q hq hv v
    rw [abs_sub_comm] at first
    let w := fun (o : Option X × Field p) => branch .real pr r v o.1 o.2
    have last := (Measured.diff_sum (fun o => run pr true (t o.2) (w o))
      (fun o => Measured.run .real pr (t o.2) (w o))).trans
      (Finset.sum_le_sum fun o _ => ih o.2 (q-1) (d-1) (hq.2 o.2) (hd.2 o.2) (hv o.2) (cap.2 o.2) (w o))
    rw [←Finset.mul_sum,show (∑ o, ‖w o‖^2)=‖v‖^2 from Measured.branch_total ..] at last
    have meet : (∑ o, run pr true (t o.2) (w o))=∑ i, run pr true (.decap r t) (projected pr r v i) := by
      rw [Fintype.sum_prod_type];rfl
    rw [meet] at last
    apply (abs_sub_le ..).trans ((add_le_add first last).trans ?_)
    have dpos : 0<d := hd.1
    have eq : (d:ℝ)=((d-1:ℕ):ℝ)+1 := by exact_mod_cast (by omega : d=(d-1)+1)
    have hq' : ((q-1:ℕ):ℝ)≤(q:ℝ) := by exact_mod_cast Nat.sub_le q 1
    conv_rhs => rw [eq]
    have c : 0 ≤ sharpScale ε := by positivity
    calc
      _ ≤ (q:ℝ)*sharpScale ε*‖v‖^2+((d-1:ℕ):ℝ)*(q:ℝ)*sharpScale ε*‖v‖^2 := by gcongr
      _ = _ := by ring

/-- The conventional commutator estimate gives the earlier, looser bound. -/
theorem erase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z) (q d : ℕ)
    (hq : queries tree q) (hd : Measured.budget tree d) (hv : visibleEnds tree)
    (cap : Measured.bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run pr true tree v-Measured.run .real pr tree v| ≤ (d:ℝ)*(q:ℝ)*Deferred.scale ε*‖v‖^2 := by
  apply (sharpErase pr ε tree q d hq hd hv cap v).trans
  unfold sharpScale Deferred.scale
  gcongr
  norm_num

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
