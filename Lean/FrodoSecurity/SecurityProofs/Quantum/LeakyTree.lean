import SecurityProofs.Quantum.FirstFailureTree
import SecurityProofs.Quantum.ClassicalDecapCoupling
import SecurityProofs.Quantum.MeasuredQuerySwap

/-! Stopped first-failure induction with a second component measuring
nonphysical cells. Each private extraction can increase that component
once. All estimates are in the joint two-norm across classical branches. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Sequence Sequence.Growth Figure5Expansion ExtractableFrodoFailure Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 5500
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

private theorem three {I : Type} [Fintype I] (q m l n : I → ℝ) (c e : ℝ)
    (hc : 0≤c) (he : 0≤e) (hm : ∀ i, 0≤m i) (hl : ∀ i, 0≤l i) (hq : ∀ i, 0≤q i)
    (bound : ∀ i, Real.sqrt (q i) ≤ m i+c*l i+e*n i) :
    Real.sqrt (∑ i, q i) ≤ ltwo m+c*ltwo l+e*ltwo n := by
  have one := sqrt_sum_bound q (fun i => m i+c*l i) n e he hq bound
  exact one.trans (add_le_add_left (ltwo_bound _ m l c hc
    (fun i => add_nonneg (hm i) (mul_nonneg hc (hl i))) (fun _ => le_rfl)) _)

structure Laws (pr : Ietf.Primitives) (B : X → Finset (G2Answer p))
    (L : Ket X (G2Answer p) Z → ℝ) (a s ε : ℝ) : Prop where
  nn : ∀ v, 0≤L v
  gate : ∀ U v, L (compute U v)=L v
  read : ∀ P v, L (MeasNoRecord.applyPort P v)=L v
  observe : ∀ l v, ltwo (fun o => L (visible l v o))=L v
  keys : ∀ r v t, ltwo (fun k => L (branch .sim pr r v t k)) ≤ L (projected pr r v t)
  projected : ∀ r v, (∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε) →
    ltwo (fun t => L (Measured.projected pr r v t)) ≤ L v+s*‖v‖
  markRead : ∀ P v, stateMark B (MeasNoRecord.applyPort P v) ≤ stateMark B v+a*(L v+‖v‖)
  markKeys : ∀ r v t, ltwo (fun k => stateMark B (branch .sim pr r v t k)) ≤
    stateMark B (Measured.projected pr r v t)+a*(L (Measured.projected pr r v t)+‖Measured.projected pr r v t‖)

private def coeff (g d : ℕ) (a : ℝ) := ((g:ℝ)+d)*a

private theorem decap_step (p : Profile) (base : Ietf.Primitives) (T : Table p) (seed : Ietf.Bytes 16) (sk : Seed p)
    (r : Request p X) (hon : honestKey p base T seed sk r) (v : Ket X (G2Answer p) Z)
    (L : Ket X (G2Answer p) Z → ℝ) (a s ε c e : ℝ) (ha : 0≤a) (hc : 0≤c) (he : 0≤e)
    (laws : Laws (primitives p base T) (marks p base T seed sk) L a s ε)
    (fiber : ∀ x, ((targetFiber (primitives p base T) r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε)
    (next : Option X → Field p → ℝ) (nn : ∀ t k, 0≤next t k)
    (bound : ∀ t k, let w := branch .sim (primitives p base T) r v t k
      Real.sqrt (next t k) ≤ stateMark (marks p base T seed sk) w + c*L w + e*‖w‖) :
    let pr := primitives p base T
    Real.sqrt (∑ o : Option X × Field p, if Measured.bad pr r o.1 then ‖branch .sim pr r v o.1 o.2‖^2
      else next o.1 o.2) ≤ stateMark (marks p base T seed sk) v + (c+a)*L v + (e+a+(c+a)*s)*‖v‖ := by
  intro pr
  let B := marks (X:=X) p base T seed sk
  let w := fun t k => branch .sim pr r v t k
  let v' := Measured.projected pr r v
  let q := fun t k => if Measured.bad pr r t then ‖w t k‖^2 else next t k
  have inner (t : Option X) : Real.sqrt (∑ k, q t k) ≤ stateMark B (v' t)+(c+a)*L (v' t)+(e+a)*‖v' t‖ := by
    by_cases h : Measured.bad pr r t
    · simp only [q,if_pos h,w,branch_sum_key,Real.sqrt_sq (norm_nonneg _)]
      have mark := bad_mark p base T seed sk r hon v t h
      change stateMark B (v' t)=‖v' t‖ at mark
      change ‖v' t‖ ≤ _
      rw [mark];linarith only [mul_nonneg (add_nonneg hc ha) (laws.nn (v' t)),mul_nonneg (add_nonneg he ha) (norm_nonneg (v' t))]
    · simp only [q,if_neg h]
      have all := three (next t) (fun k => stateMark B (w t k)) (fun k => L (w t k)) (fun k => ‖w t k‖)
        c e hc he (fun _ => Real.sqrt_nonneg _) (fun k => laws.nn _) (nn t) (bound t)
      have norm : ltwo (fun k => ‖w t k‖)=‖v' t‖ := norm_key .. 
      rw [norm] at all
      have m := laws.markKeys r v t
      have l := mul_le_mul_of_nonneg_left (laws.keys r v t) hc
      change ltwo (fun k => stateMark B (w t k)) ≤ stateMark B (v' t)+a*(L (v' t)+‖v' t‖) at m
      change c*ltwo (fun k => L (w t k)) ≤ c*L (v' t) at l
      linarith only [all,m,l]
  change Real.sqrt (∑ o : Option X × Field p, q o.1 o.2) ≤ _
  rw [Fintype.sum_prod_type]
  have all := three (fun t => ∑ k, q t k) (fun t => stateMark B (v' t)) (fun t => L (v' t)) (fun t => ‖v' t‖)
    (c+a) (e+a) (add_nonneg hc ha) (add_nonneg he ha) (fun _ => Real.sqrt_nonneg _)
    (fun _ => laws.nn _) (fun t => Finset.sum_nonneg fun k _ => ite_nonneg (sq_nonneg _) (nn t k)) inner
  have mm : ltwo (fun t => stateMark B (v' t))=stateMark B v := stateMark_projected .. 
  have nn' : ltwo (fun t => ‖v' t‖)=‖v‖ := norm_projected .. 
  rw [mm,nn'] at all
  have l := mul_le_mul_of_nonneg_left (laws.projected r v fiber) (add_nonneg hc ha)
  change (c+a)*ltwo (fun t => L (v' t)) ≤ (c+a)*(L v+s*‖v‖) at l
  change _ ≤ stateMark B v+_+_
  linarith only [all,l]

theorem tree_bound (p : Profile) (base : Ietf.Primitives) (T : Table p) (seed : Ietf.Bytes 16) (sk : Seed p)
    (L : Ket X (G2Answer p) Z → ℝ) (a s ε : ℝ) (ha : 0≤a) (hs : 0≤s)
    (laws : Laws (primitives p base T) (marks p base T seed sk) L a s ε)
    (tree : Tree p X Z) (ok : honestTree p base T seed sk tree) (caps : bounded (primitives p base T) ε tree)
    (g d : ℕ) (budget : within tree g d) (v : Ket X (G2Answer p) Z) :
    let pr := primitives p base T
    Real.sqrt (fail pr tree v) ≤ stateMark (marks p base T seed sk) v +
      (((g:ℝ)+d)*a)*L v + (((g:ℝ)+d)*a)*(1+d*s)*‖v‖ := by
  intro pr
  let B := marks (X:=X) p base T seed sk
  change _ ≤ stateMark B v+coeff g d a*L v+coeff g d a*(1+d*s)*‖v‖
  have cn (i j : ℕ) : 0 ≤ coeff i j a := by unfold coeff;positivity
  have en (i j : ℕ) : 0 ≤ coeff i j a*(1+j*s) := mul_nonneg (cn i j) (by positivity)
  induction tree generalizing g d v with
  | done =>
    change Real.sqrt 0 ≤ _
    rw [Real.sqrt_zero]
    exact add_nonneg (add_nonneg (Real.sqrt_nonneg _) (mul_nonneg (cn ..) (laws.nn v))) (mul_nonneg (en ..) (norm_nonneg _))
  | gate U t ih =>
    have H := ih ok caps g d budget (compute U v)
    simpa only [fail,stateMark,mark_compute,compute_norm,laws.gate] using H
  | read P t ih =>
    have H := ih ok caps (g-1) d budget.2 (MeasNoRecord.applyPort P v)
    have m := laws.markRead P v
    have n : ‖MeasNoRecord.applyPort P v‖=‖v‖ := (Sequence.query P).norm_map _
    rw [laws.read,n] at H
    have eq : coeff g d a=coeff (g-1) d a+a := by
      unfold coeff;rw [Nat.cast_sub (Nat.succ_le_of_lt budget.1),Nat.cast_one]; ring
    rw [eq]
    change Real.sqrt (fail pr t (MeasNoRecord.applyPort P v)) ≤ _
    linarith only [H,m,mul_nonneg (mul_nonneg (mul_nonneg ha (Nat.cast_nonneg d)) hs) (norm_nonneg v)]
  | observe l t ih =>
    have H := three (fun o => fail pr (t o) (visible l v o)) (fun o => stateMark B (visible l v o))
      (fun o => L (visible l v o)) (fun o => ‖visible l v o‖) (coeff g d a) (coeff g d a*(1+d*s))
      (cn ..) (en ..) (fun _ => Real.sqrt_nonneg _) (fun o => laws.nn _) (fun o => fail_nonneg ..)
      (fun o => ih o (ok o) (caps o) g d (budget o) _)
    have n : ltwo (fun o => ‖visible l v o‖)=‖v‖ := by rw [ltwo,visible_total,Real.sqrt_sq (norm_nonneg _)]
    simpa only [fail,mark_visible,laws.observe,n] using H
  | decap r t ih =>
    let c := coeff g (d-1) a
    let e := c*(1+((d-1:ℕ):ℝ)*s)
    have H := decap_step p base T seed sk r ok.1 v L a s ε c e ha (cn ..) (en ..) laws caps.1
      (fun u k => fail pr (t k) (branch .sim pr r v u k)) (fun _ _ => fail_nonneg ..)
      (fun u k => ih k (ok.2 k) (caps.2 k) g (d-1) (budget.2 k) _)
    have deq : (d:ℝ)=((d-1:ℕ):ℝ)+1 := by exact_mod_cast (by have h:=budget.1;omega : d=(d-1)+1)
    have eq : coeff g d a=c+a := by unfold c coeff; rw [deq];ring
    rw [eq,deq]
    apply H.trans
    dsimp only [e]
    linarith only [mul_nonneg (mul_nonneg (mul_nonneg (Nat.cast_nonneg (d-1)) ha) hs) (norm_nonneg v)]

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
