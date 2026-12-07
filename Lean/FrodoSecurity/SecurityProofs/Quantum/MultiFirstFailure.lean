import SecurityProofs.Quantum.MeasuredCCAComparison

/-! Replace decapsulation in one shared measured execution, with arbitrarily
interleaved requests to several honest keys. One compressed table serves all
keys and all challenge slots. The correctness cost is a union of *key* failure
sets; neither the extractors nor the comparison are run separately per slot. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Sequence Sequence.Growth Figure5Expansion ExtractableFrodoFailure Measured Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxRecDepth 6500
set_option maxHeartbeats 1000000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile} {u : ℕ}

/-- At each measured request the responder belongs to the fixed honest key
vector. The choice can depend on all earlier public measurements and replies. -/
def honestKeysTree (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) : Tree p X Z → Prop
  | .done _ => True
  | .gate _ t | .read _ t => honestKeysTree p base T a sk t
  | .observe _ t => ∀ k, honestKeysTree p base T a sk (t k)
  | .decap r t => (∃ j, honestKey p base T (a j) (sk j) r) ∧
      ∀ k, honestKeysTree p base T a sk (t k)

/-- One set of failing oracle cells for all receiver keys. It does not depend
on the adversarially chosen ciphertext or the issuance order of the slots. -/
def jointMarks (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) (x : X) : Finset (G2Answer p) :=
  Finset.univ.biUnion fun j => marks p base T (a j) (sk j) x

private theorem joint_rate (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) (x : X) :
    ((jointMarks p base T a sk x).card : ℝ) / Fintype.card (G2Answer p) ≤
      ∑ j, rate p T (sk j) := by
  have h : (jointMarks p base T a sk x).card ≤
      ∑ j, (marks p base T (a j) (sk j) x).card := Finset.card_biUnion_le
  calc
    _ ≤ ((↑(∑ j, (marks p base T (a j) (sk j) x).card) : ℝ)) /
          Fintype.card (G2Answer p) :=
      div_le_div_of_nonneg_right (by exact_mod_cast h) (by positivity)
    _ = _ := by
      push_cast
      rw [Finset.sum_div]
      exact Finset.sum_congr rfl fun j _ => address_rate p base T (a j) (sk j) _ x

private theorem full_bad (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) (r : Request p X)
    (hon : ∃ j, honestKey p base T (a j) (sk j) r)
    (v : Ket X (G2Answer p) Z) (t : Option X) (bad : Measured.bad (primitives p base T) r t) :
    stateMark (jointMarks p base T a sk) (projected (primitives p base T) r v t) =
      ‖projected (primitives p base T) r v t‖ := by
  obtain ⟨j,hj⟩ := hon
  obtain ⟨x,rfl,away⟩ := bad
  let pr := primitives p base T
  let w := projected pr r v (some x)
  have e : markedAmplitudes (jointMarks p base T a sk) (compress w) = compress w := by
    funext db z
    rw [show compress w = _ from compress_projected pr r v (some x)]
    by_cases sel : extraction (targetFiber pr r) db = some x
    · have sm := stored_witness p base T (a j) (sk j) r hj db x sel away
      have marked : MarkedDB.marked (jointMarks p base T a sk) db := by
        refine ⟨x,?_⟩
        cases hx : db x with
        | none => simp [hx,inFiber] at sm
        | some b =>
          have hm : b ∈ marks p base T (a j) (sk j) x := by simpa [hx,inFiber] using sm
          have member : b ∈ jointMarks p base T a sk x := by
            unfold jointMarks
            exact Finset.mem_biUnion.mpr ⟨j, Finset.mem_univ j, hm⟩
          simpa only [hx,inFiber,Option.elim_some,decide_eq_true_eq] using member
      simp [markedAmplitudes,marked]
    · simp [markedAmplitudes,recordBranch,sel]
  change Real.sqrt (bornWeight (markedAmplitudes _ (compress w))) = ‖w‖
  rw [e,compress_weight,Real.sqrt_sq (norm_nonneg _)]

/-- Stopped failure in a tree with one global mark for all keys. The premise
charges the *actual* reads (including simulator-internal reads in the caller's
lowering), not the claimed parallel depth or the number of challenge slots. -/
theorem joint_frozen (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p)
    (tree : Tree p X Z) (ok : honestKeysTree p base T a sk tree)
    (g d : ℕ) (cap : within tree g d) (v : Ket X (G2Answer p) Z) :
    let B := jointMarks (X := X) p base T a sk
    let c := 2 * Real.sqrt 2 * Real.sqrt (∑ j, rate p T (sk j))
    Real.sqrt (fail (primitives p base T) tree v) ≤ stateMark B v + ((g : ℝ) + d) * c * ‖v‖ := by
  intro B c
  let pr := primitives p base T
  let R := ∑ j, rate p T (sk j)
  have cpos : 0 ≤ c := by dsimp only [c]; positivity
  have bc (x : X) : ((B x).card : ℝ) / Fintype.card (G2Answer p) ≤ R := joint_rate p base T a sk x
  induction tree generalizing g d v with
  | done =>
    change Real.sqrt 0 ≤ _
    rw [Real.sqrt_zero]
    exact add_nonneg (Real.sqrt_nonneg _) (mul_nonneg (mul_nonneg (by positivity) cpos) (norm_nonneg _))
  | gate U t ih =>
    simpa only [fail,stateMark,mark_compute,compute_norm] using ih ok g d cap (compute U v)
  | read P t ih =>
    obtain ⟨pos,hcap⟩ := cap
    have h := ih ok (g-1) d hcap (Sequence.query P v)
    change Real.sqrt (fail pr t (Sequence.query P v)) ≤ _
    apply h.trans
    rw [LinearIsometryEquiv.norm_map]
    unfold stateMark
    rw [compress_transform P v _ (by funext db z; rfl)]
    have s := read_growth P B R bc (compress v)
    rw [magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _)] at s
    rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
    change _ ≤ _+c*‖v‖ at s
    linarith only [s]
  | observe l t ih =>
    have bound := sqrt_sum_bound (fun o => fail pr (t o) (visible l v o)) (fun o => stateMark B (visible l v o))
      (fun o => ‖visible l v o‖) (((g:ℝ)+d)*c) (mul_nonneg (by positivity) cpos)
      (fun o => fail_nonneg ..) (fun o => ih o (ok o) g d (cap o) (visible l v o))
    rw [mark_visible] at bound
    have n : ltwo (fun o => ‖visible l v o‖) = ‖v‖ := by rw [ltwo,visible_total,Real.sqrt_sq (norm_nonneg _)]
    exact bound.trans_eq (by rw [n])
  | decap r t ih =>
    obtain ⟨pos,hcap⟩ := cap
    obtain ⟨key,keys⟩ := ok
    let n := ((g : ℝ) + (d-1 : ℕ)) * c
    let v' := projected pr r v
    let w := fun a k => branch .sim pr r v a k
    let F := fun a k => if Measured.bad pr r a then ‖w a k‖^2 else fail pr (t k) (w a k)
    have nn : 0 ≤ n := mul_nonneg (by positivity) cpos
    change Real.sqrt (∑ o : Option X × Field p, F o.1 o.2) ≤ _
    rw [Fintype.sum_prod_type]
    have step (a' : Option X) : Real.sqrt (∑ k, F a' k) ≤ stateMark B (v' a') + (n+c)*‖v' a'‖ := by
      by_cases bad : Measured.bad pr r a'
      · simp only [F,if_pos bad,w,branch_sum_key,Real.sqrt_sq (norm_nonneg _)]
        rw [show stateMark B (v' a') = ‖v' a'‖ from full_bad p base T a sk r key v a' bad]
        exact le_add_of_nonneg_right (mul_nonneg (add_nonneg nn cpos) (norm_nonneg _))
      · simp only [F,if_neg bad]
        have b := sqrt_sum_bound (fun k => fail pr (t k) (w a' k)) (fun k => stateMark B (w a' k))
          (fun k => ‖w a' k‖) n nn (fun _ => fail_nonneg ..)
          (fun k => ih k (keys k) g (d-1) (hcap k) (w a' k))
        have nm : ltwo (fun k => ‖w a' k‖) = ‖v' a'‖ := norm_key ..
        rw [nm] at b
        have one : ltwo (fun k => stateMark B (w a' k)) ≤ stateMark B (v' a') + c*‖v' a'‖ :=
          mark_keys pr r B R bc v a'
        linarith only [b,one]
    have outer := sqrt_sum_bound (fun a' => ∑ k, F a' k) (fun a' => stateMark B (v' a'))
      (fun a' => ‖v' a'‖) (n+c) (add_nonneg nn cpos)
      (fun _ => Finset.sum_nonneg fun _ _ => ite_nonneg (sq_nonneg _) (fail_nonneg ..)) step
    have mm : ltwo (fun a' => stateMark B (v' a')) = stateMark B v := stateMark_projected ..
    have vv : ltwo (fun a' => ‖v' a'‖) = ‖v‖ := norm_projected ..
    rw [mm,vv] at outer
    exact outer.trans_eq (by dsimp [n]; rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]; ring)

/-- The honest failure rate after averaging the *single shared expansion
function* is the sum over receivers, even for correlated use of that function
and transcript-dependent requests. No independence between users' failures
is asserted or needed. -/
theorem joint_average (p : Profile) (base : Ietf.Primitives)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p)
    (tree : Table p → Tree p X Z) (g d : ℕ)
    (hon : ∀ T, honestKeysTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g d)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1) :
    mean (tableLaw p) (fun T => fail (primitives p base T) (tree T) (uniformTable (ψ T))) ≤
      8 * ((g:ℝ)+d)^2 * (u : ℝ) * (tableFailureMass p).toReal := by
  let R := fun T => ∑ j, rate p T (sk j)
  let C := 8*((g:ℝ)+d)^2
  have rate_mean : mean (tableLaw p) R = (u : ℝ) * (tableFailureMass p).toReal := by
    change (∑ T, (tableLaw p T).toReal * ∑ j, rate p T (sk j)) = _
    simp only [Finset.mul_sum]
    rw [Finset.sum_comm]
    change (∑ j : Fin u, mean (tableLaw p) (fun T => rate p T (sk j))) = _
    simp [mean_rate,nsmul_eq_mul]
  have pt (T : Table p) : fail (primitives p base T) (tree T) (uniformTable (ψ T)) ≤ C*R T := by
    have v := joint_frozen p base T a sk (tree T) (hon T) g d (caps T) (uniformTable (ψ T))
    dsimp only at v
    rw [stateMark,uniform_clean,uniform_norm,unit T,zero_add,mul_one] at v
    have sq := pow_le_pow_left₀ (Real.sqrt_nonneg _) v 2
    rw [Real.sq_sqrt (fail_nonneg ..)] at sq
    apply sq.trans_eq
    have hR : 0 ≤ R T := Finset.sum_nonneg fun j _ => rate_nonneg p T (sk j)
    change (((g : ℝ) + d) * (2 * Real.sqrt 2 * Real.sqrt (R T))) ^ 2 = _
    rw [mul_pow,mul_pow,Real.sq_sqrt hR,mul_pow,Real.sq_sqrt (by norm_num : (0:ℝ)≤2)]
    unfold C
    ring
  apply (mean_mono (tableLaw p) (fun T _ => pt T)).trans_eq
  rw [mean_scale,rate_mean]
  unfold C
  ring

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure

namespace Frodo.Security.QuantumDecapInstrument.MeasuredComparison
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Figure5Expansion
open Figure5ExpansionAtom ExtractableFrodoFailure Measured Figure5MixtureSecurity FirstFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 700000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {u : ℕ}

open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA

/-- Cost of the single shared real-to-extracted game transition for one bit.
`g` counts all ordinary G₂ reads in the lowered tree; `d` counts the
measured decapsulation instructions. The exceptional table event is global. -/
def jointBranchLoss (p : Profile) (u g d : ℕ) : ℝ :=
  (d : ℝ) * ((g + d : ℕ) : ℝ) * QuantumExtract.sharpScale (seedMass p) +
  (d : ℝ) * (4 * Real.sqrt (seedMass p)) +
  8 * ((g : ℝ) + d)^2 * (u : ℝ) * (tableFailureMass p).toReal + exceptionalBound p

private theorem joint_unrecorded_bounds (pr : Ietf.Primitives) {p : Profile} (tree : Tree p X Z)
    (v : Ket X (G2Answer p) Z) :
    0 ≤ MeasNoRecord.run pr true tree v ∧ MeasNoRecord.run pr true tree v ≤ ‖v‖^2 := by
  have nn (bit : Bool) : 0 ≤ MeasNoRecord.run pr bit tree v := by
    induction tree generalizing v with
    | done => exact QROM.acceptMass_nonneg ..
    | gate _ _ ih | read _ _ ih => exact ih _
    | observe _ _ ih | decap _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _
  exact ⟨nn true, (le_add_of_nonneg_right (nn false)).trans_eq (MeasNoRecord.conserve pr tree v)⟩

/-- No hybrid over the challenge slots is used. Every measured reply is
replaced in one game on the same table. There is no premise that programs or
requests are independent of the expansion table. -/
theorem joint_branch (p : Profile) (base : Ietf.Primitives)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) (tree : Table p → Tree p X Z)
    (g d : ℕ) (keys : ∀ T, honestKeysTree p base T a sk (tree T))
    (caps : ∀ T, within (tree T) g d) (vis : ∀ T, MeasNoRecord.visibleEnds (tree T))
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1) :
    let r := fun T => MeasNoRecord.run (primitives p base T) true (tree T) (uniformTable (ψ T))
    let s := fun T => Measured.run .sim (primitives p base T) (tree T) (uniformTable (ψ T))
    |mean (tableLaw p) r - mean (tableLaw p) s| ≤ jointBranchLoss p u g d := by
  intro r s
  let pr := primitives p base
  let v := fun T => (uniformTable (ψ T) : Ket X (G2Answer p) Z)
  let C := (d : ℝ) * ((g+d:ℕ):ℝ) * QuantumExtract.sharpScale (seedMass p) +
    (d:ℝ) * (4*Real.sqrt (seedMass p))
  have cpos : 0 ≤ C := by unfold C QuantumExtract.sharpScale; positivity
  have un (T : Table p) : ‖v T‖=1 := (uniform_norm (ψ T)).trans (unit T)
  have each (T : Table p) : |r T-s T| ≤ (C+fail (pr T) (tree T) (v T)) +
      if Bad p base T then 1 else 0 := by
    by_cases bad : Bad p base T
    · rw [if_pos bad]
      have hr := joint_unrecorded_bounds (pr T) (tree T) (v T)
      have hs := run_bounds .sim (pr T) (tree T) (v T)
      rw [un,one_pow] at hr hs
      change 0 ≤ r T ∧ r T ≤ 1 at hr
      change 0 ≤ s T ∧ s T ≤ 1 at hs
      have hn := fail_nonneg (pr T) (tree T) (v T)
      exact abs_le.mpr ⟨by linarith [hr.1,hs.2],by linarith [hr.2,hs.1]⟩
    · rw [if_neg bad,add_zero]
      have dd := within_budget _ g d (caps T)
      have well := good_bounded p base T bad (tree T)
      have er := MeasNoRecord.sharpErase (pr T) (seedMass p) (tree T) (g+d) d
        (Figure5MeasuredCCA.queries_of_within _ g d (caps T)) dd (vis T) well (v T)
      have co := comparison (pr T) (seedMass p) (by unfold seedMass; positivity)
        (tree T) d dd well (v T)
      simp only [un,one_pow,mul_one] at er co
      apply (abs_sub_le (r T) (Measured.run .real (pr T) (tree T) (v T)) (s T)).trans
      change |r T - _| + |_ - s T| ≤ _
      linarith only [er,co]
  apply (QuantumPuncture.mean_abs_diff (tableLaw p) r s).trans
  apply (mean_mono (tableLaw p) fun T _ => each T).trans
  rw [mean_add,mean_add,const_mean,Figure5Expansion.indicator_mean]
  have hf := joint_average p base a sk tree g d keys caps ψ unit
  have hb := bad_bound p base
  unfold jointBranchLoss
  linarith only [hf,hb]

/-- Difference of the real and simulated normalized distinguishing gaps.
This does not bind the subsequent simulated experiment to a CPA challenger. -/
theorem joint_normalized (p : Profile) (base : Ietf.Primitives)
    (a : Fin u → Ietf.Bytes 16) (sk : Fin u → Seed p) (tree : Bool → Table p → Tree p X Z)
    (g d : ℕ) (keys : ∀ bit T, honestKeysTree p base T a sk (tree bit T))
    (caps : ∀ bit T, within (tree bit T) g d) (vis : ∀ bit T, MeasNoRecord.visibleEnds (tree bit T))
    (ψ : Bool → Table p → State Z) (unit : ∀ bit T, ‖ψ bit T‖=1) :
    let r := fun bit => mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true
      (tree bit T) (uniformTable (ψ bit T)))
    let s := fun bit => mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T)
      (tree bit T) (uniformTable (ψ bit T)))
    |(r true-r false)-(s true-s false)| ≤ 2 * jointBranchLoss p u g d := by
  intro r s
  have point (bit : Bool) : |r bit-s bit| ≤ jointBranchLoss p u g d :=
    joint_branch p base a sk (tree bit) g d (keys bit) (caps bit) (vis bit) (ψ bit) (unit bit)
  rw [show r true-r false-(s true-s false)=(r true-s true)-(r false-s false) by ring]
  apply (abs_sub _ _).trans
  linarith only [point true,point false]

end
end Frodo.Security.QuantumDecapInstrument.MeasuredComparison
