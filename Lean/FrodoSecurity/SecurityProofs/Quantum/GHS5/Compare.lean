import SecurityProofs.Quantum.GHS5.Witness
import SecurityProofs.Quantum.GHS5.Stability

/-! First disagreement in GHS Figure 15. Extraction can change a future
read, so both the accepted prefix and the final FFP verification are
estimated on the actual residual states. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
set_option maxRecDepth 4000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

namespace Tree
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open Measured (visible visible_total)

private theorem contract {E : Type} [NormedAddCommGroup E] (w : Bool → E) (b : Bool)
    {v : E} (h : ∑ a, ‖w a‖^2 = ‖v‖^2) :
    ‖w b‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  exact (Finset.single_le_sum (f := fun a => ‖w a‖^2)
    (fun _ _ => sq_nonneg _) (Finset.mem_univ b)).trans_eq h

/-- Follow the ST.Dec state on the surviving branch. On the other branch
use only the remaining Born mass. -/
private theorem survive {E : Type} [NormedAddCommGroup E]
    (p : Bool → E → ℝ) (q : E → ℝ) (hp : ∀ b, Stable (p b)) (hq : Stable q)
    (w : Bool → E) (v u : E) (b : Bool) (total : ∑ a, ‖w a‖^2 = ‖v‖^2)
    (bound : ‖u‖ ≤ ‖v‖) (c : ℝ) (hc : ‖w b-v‖ ≤ c*‖v‖) (hu : ‖u-v‖ ≤ c*‖v‖)
    (B : ℝ) (cont : |p b u - q u| ≤ B) :
    |(∑ a, p a (w a)) - q v| ≤ B + 8*c*‖v‖^2 := by
  have ha := contract w b total
  have drop : |(∑ a, p a (w a)) - p b (w b)| ≤ 2*c*‖v‖^2 := by
    have h₁ : 0 ≤ (∑ a, p a (w a)) - p b (w b) :=
      sub_nonneg.mpr (Finset.single_le_sum (f := fun a => p a (w a))
        (fun i _ => (hp i).nonneg _) (Finset.mem_univ b))
    rw [abs_of_nonneg h₁]
    have h₂ := Finset.single_le_sum (f := fun a => ‖w a‖^2 - p a (w a))
      (fun i _ => sub_nonneg.mpr ((hp i).mass _)) (Finset.mem_univ b)
    rw [Finset.sum_sub_distrib,total] at h₂
    have diff := (abs_le.mp ((abs_norm_sub_norm_le (w b) v).trans hc)).1
    have mul := mul_le_mul (show ‖v‖-‖w b‖ ≤ c*‖v‖ by linarith only [diff])
      (show ‖v‖+‖w b‖ ≤ 2*‖v‖ by linarith only [ha]) (by positivity)
      ((norm_nonneg _).trans hc)
    linarith only [mul,h₂]
  have left : |p b (w b) - p b u| ≤ (2*‖v‖)*(c*‖v‖+c*‖v‖) :=
    ((hp b).change _ _).trans (mul_le_mul (by linarith only [ha,bound])
      ((norm_sub_le_norm_sub_add_norm_sub _ v _).trans (add_le_add hc
        ((norm_sub_rev v u).le.trans hu))) (norm_nonneg _) (by positivity))
  have right : |q u - q v| ≤ (2*‖v‖)*(c*‖v‖) :=
    (hq.change _ _).trans (mul_le_mul (by linarith only [bound]) hu (norm_nonneg _) (by positivity))
  apply (abs_sub_le _ (p b (w b)) _).trans
  apply (add_le_add drop ((abs_sub_le _ (p b u) _).trans
    (add_le_add left ((abs_sub_le _ (q u) _).trans (add_le_add cont right))))).trans_eq
  ring

private theorem step (ε : ℝ) (e₀ : 0 ≤ ε) (e₁ : ε ≤ 1)
    (r : Request X Y) (cap : r.Small ε) (t : Option X → Tree X Y Z)
    (B : ℝ) (hB : 0 ≤ B)
    (ih : ∀ i w, |(t i).recorded w - (t i).sim w| ≤ (t i).ffp w + B * ‖w‖^2)
    (v : Ket X Y Z) (i : Option X) :
    let w := extPart r.S v i
    |(∑ b, (t (r.answer b)).recorded (cut r.x r.pred w b)) - (t i).sim w| ≤
      audit r (fun j => (t j).ffp) i w + (B + 2*sharpScale ε) * ‖w‖^2 := by
  intro w
  let p (b : Bool) := (t (r.answer b)).recorded
  let a := cut r.x r.pred w
  let c := Real.sqrt 2 * Real.sqrt ε
  have total : ∑ b, ‖a b‖^2 = ‖w‖^2 := cut_total ..
  have hp (b) : Stable (p b) := (stable _).1
  by_cases ok : i = none ∨ i = r.answer true
  · have good : r.answer i.isSome = i := by
      rcases ok with rfl|rfl
      · simp [Request.answer]
      · cases h : r.valid <;> simp [Request.answer,h]
    let u := match i with
      | none => w
      | some _ => cut r.x r.verify w true
    have close : ‖u-w‖ ≤ c * ‖w‖ ∧ ‖u‖ ≤ ‖w‖ ∧
        (t i).ffp u ≤ audit r (fun j => (t j).ffp) i w := by
      cases i with
      | none =>
        refine ⟨?_, le_rfl, le_rfl⟩
        simp only [u, sub_self, norm_zero]
        unfold c
        positivity
      | some j =>
        have eq := ok.resolve_left (by simp)
        refine ⟨r.verify_close ε cap v j eq, contract _ true (cut_total r.x r.verify w), ?_⟩
        have miss : r.answer false ≠ some j := by simp [Request.answer]
        simp only [audit, Fintype.sum_bool, if_pos eq.symm, if_neg miss]
        exact le_add_of_nonneg_right (sq_nonneg _)
    have h := ih i u
    have rest : |p i.isSome u - (t i).sim u| ≤
        audit r (fun j => (t j).ffp) i w + B * ‖w‖^2 := by
      simp only [p,good]
      exact h.trans (add_le_add close.2.2
        (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (norm_nonneg _) close.2.1 2) hB))
    apply (survive p _ hp (stable _).2 a w u i.isSome total close.2.1 c
      (r.pred_close ε cap v i ok) close.1 _ rest).trans_eq
    unfold sharpScale c
    ring
  · obtain _|j := i
    · exact (ok (.inl rfl)).elim
    have wrong : some j ≠ r.answer true := fun h => ok (.inr h)
    have f : ‖w‖^2 ≤ audit r (fun k => (t k).ffp) (some j) w + 2*ε*‖w‖^2 := by
      have e (b) : r.answer b ≠ some j := by
        cases b with
        | true => exact Ne.symm wrong
        | false => simp [Request.answer]
      simp only [audit,e,if_false]
      exact r.witness_bound ε cap v j wrong
    have low : 0 ≤ ∑ b, p b (a b) := Finset.sum_nonneg fun b _ => (hp b).nonneg _
    have high : (∑ b, p b (a b)) ≤ ‖w‖^2 :=
      (Finset.sum_le_sum fun b _ => (hp b).mass _).trans_eq total
    have simBounds := (stable (t (some j))).2
    have gap : |(∑ b, p b (a b)) - (t (some j)).sim w| ≤ ‖w‖^2 :=
      abs_le.mpr (by constructor <;> linarith only [low, high, simBounds.nonneg w, simBounds.mass w])
    apply gap.trans (f.trans (add_le_add le_rfl (mul_le_mul_of_nonneg_right _ (sq_nonneg _))))
    have small : ε ≤ Real.sqrt ε := by
      nlinarith [Real.sq_sqrt e₀,Real.sqrt_nonneg ε]
    have two : 1 ≤ Real.sqrt 2 := by
      rw [Real.le_sqrt (by norm_num) (by norm_num)]; norm_num
    unfold sharpScale
    nlinarith [mul_le_mul_of_nonneg_right two (Real.sqrt_nonneg ε)]

private theorem combine {I : Type} [Fintype I] (p q h : I → ℝ)
    (w : I → Ket X Y Z) (B : ℝ) (v : Ket X Y Z)
    (tot : ∑ i, ‖w i‖^2 = ‖v‖^2)
    (step : ∀ i, |p i-q i| ≤ h i + B*‖w i‖^2) :
    |(∑ i, p i) - ∑ i, q i| ≤ (∑ i, h i) + B*‖v‖^2 := by
  apply (Measured.diff_sum p q).trans
  apply (Finset.sum_le_sum fun i _ => step i).trans_eq
  rw [Finset.sum_add_distrib,←Finset.mul_sum,tot]

theorem comparison (ε : ℝ) (e₀ : 0 ≤ ε) (e₁ : ε ≤ 1)
    (t : Tree X Y Z) (g d : ℕ) (cap : Within ε t g d) (v : Ket X Y Z) :
    |recorded t v - sim t v| ≤ ffp t v + d * (2*sharpScale ε) * ‖v‖^2 := by
  induction t generalizing g d v with
  | done => simp only [recorded,sim,ffp,sub_self,abs_zero,zero_add]; unfold sharpScale; positivity
  | gate U t ih =>
    simpa only [recorded,sim,ffp,compute_norm] using ih g d cap (compute U v)
  | read P t ih =>
    simpa only [recorded,sim,ffp,LinearIsometryEquiv.norm_map] using
      ih (g-1) d cap.2 (Sequence.query P v)
  | observe l t ih =>
    rw [recorded,sim,ffp]
    exact combine _ _ _ _ _ _ (visible_total l v) (fun i => ih i g d (cap i) _)
  | draw x z t ih =>
    rw [recorded,sim,ffp]
    exact combine _ _ _ _ _ _ (cut_total x (fun o => o.getD z) v)
      (fun i => ih i (g-1) d (cap.2 i) _)
  | decap r t ih =>
    obtain ⟨pos,small,tail⟩ := cap
    have recBound := step ε e₀ e₁ r small t ((d-1:ℕ) * (2*sharpScale ε))
      (by unfold sharpScale; positivity) (fun i => ih i g (d-1) (tail i)) v
    have arith : (d:ℝ) * (2*sharpScale ε) =
        ((d-1:ℕ):ℝ) * (2*sharpScale ε) + 2*sharpScale ε := by
      rw [Nat.cast_sub pos,Nat.cast_one]
      ring
    rw [recorded,sim,ffp,arith]
    exact combine _ _ _ _ _ _ (ext_total r.S v) recBound

end Tree

end
end Frodo.Security.GHS5
