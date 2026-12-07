import SecurityProofs.Quantum.FirstFailure
import SecurityProofs.Quantum.ClassicalDecapStep

/-! A measured request can stop on a wrong stored plaintext before its
verification reread. That entire stopped branch is already in the compressed
failure subspace. The surviving branches share the norm cost of one reread. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Sequence Sequence.Growth Figure5Expansion ExtractableFrodoFailure Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 750000
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype K]
variable {p : Profile}

theorem stateMark_sq (B : X → Finset Y) (v : Ket X Y Z) :
    stateMark B v ^ 2 = bornWeight (markedAmplitudes B (compress v)) :=
  Real.sq_sqrt (by unfold bornWeight; positivity)

theorem stateMark_projected (B : X → Finset (G2Answer p)) (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) :
    ltwo (fun t => stateMark B (projected pr r v t)) = stateMark B v := by
  simp only [stateMark,compress_projected]
  let label := fun (db : DB X (G2Answer p)) (_ : Z) => extraction (targetFiber pr r) db
  have eq (t : Option X) :
      recordBranch (fun _ : Z => targetFiber pr r) (compress v) t = restrict label t (compress v) := by
    funext db z
    by_cases e : extraction (targetFiber pr r) db=t <;> simp [recordBranch,restrict,label,e]
  simp_rw [eq]
  exact restrict_mark label (compress v) B

theorem norm_projected (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    ltwo (fun t => ‖projected pr r v t‖) = ‖v‖ := by
  unfold ltwo
  have h := branch_total .sim pr r v
  rw [Fintype.sum_prod_type] at h
  simp_rw [branch_sum_key] at h
  rw [h,Real.sqrt_sq (norm_nonneg _)]

theorem norm_key (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (t : Option X) :
    ltwo (fun k => ‖branch .sim pr r v t k‖) = ‖projected pr r v t‖ := by
  rw [ltwo,branch_sum_key,Real.sqrt_sq (norm_nonneg _)]

theorem mark_slices (B : X → Finset Y) (v : Ket X Y (Next X Z K)) :
    (∑ o : Option X × K, stateMark B (slice v o.1 o.2)^2) = stateMark B v ^ 2 := by
  simp only [stateMark_sq,bornWeight,compress_slice]
  rw [Finset.sum_comm]
  simp only [Fintype.sum_prod_type,markedAmplitudes]

theorem mark_slice_le (B : X → Finset Y) (v : Ket X Y (Next X Z K)) (t : Option X) :
    ltwo (fun k => stateMark B (slice v t k)) ≤ stateMark B v := by
  apply (sq_le_sq₀ (Real.sqrt_nonneg _) (Real.sqrt_nonneg _)).mp
  change ltwo _^2 ≤ stateMark B v^2
  rw [ltwo_sq,←mark_slices B v,Fintype.sum_prod_type]
  exact Finset.single_le_sum (f:=fun u => ∑ k, stateMark B (slice v u k)^2)
    (fun _ _ => Finset.sum_nonneg fun _ _ => sq_nonneg _) (Finset.mem_univ t)

theorem mark_keys (pr : Ietf.Primitives) (r : Request p X) (B : X → Finset (G2Answer p))
    (ε : ℝ) (cap : ∀ x, (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ ε)
    (v : Ket X (G2Answer p) Z) (t : Option X) :
    ltwo (fun k => stateMark B (branch .sim pr r v t k)) ≤
      stateMark B (projected pr r v t) + (2*Real.sqrt 2*Real.sqrt ε)*‖projected pr r v t‖ := by
  let w := projected pr r v t
  have e (k : Field p) : branch .sim pr r v t k = slice (step true pr (fun _ => r) w) t k :=
    (branch_projected .sim pr r v t k).symm.trans (branch_step true pr r w t k)
  simp_rw [e]
  exact (mark_slice_le B _ t).trans (step_growth pr (fun _ => r) B ε cap w)

theorem bad_mark (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (r : Request p X) (hon : honestKey p base T a sk r) (v : Ket X (G2Answer p) Z) (t : Option X)
    (bad : Measured.bad (primitives p base T) r t) :
    stateMark (marks p base T a sk) (projected (primitives p base T) r v t) =
      ‖projected (primitives p base T) r v t‖ := by
  obtain ⟨x,rfl,away⟩ := bad
  let w := projected (primitives p base T) r v (some x)
  have e : markedAmplitudes (marks p base T a sk) (compress w) = compress w := by
    funext db z
    rw [show compress w = _ from compress_projected (primitives p base T) r v (some x)]
    by_cases sel : extraction (targetFiber (primitives p base T) r) db = some x
    · have marked : MarkedDB.marked (marks p base T a sk) db :=
        ⟨x,stored_witness p base T a sk r hon db x sel away⟩
      simp [markedAmplitudes,marked]
    · simp [markedAmplitudes,recordBranch,sel]
  change Real.sqrt (bornWeight (markedAmplitudes _ (compress w))) = ‖w‖
  rw [e,compress_weight,Real.sqrt_sq (norm_nonneg _)]

/-- One measured request. The continuation may use the returned key, and
the wrong-extraction outcome stops immediately at the first failure. -/
theorem decap (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (r : Request p X) (hon : honestKey p base T a sk r) (v : Ket X (G2Answer p) Z)
    (d : ℝ) (hd : 0≤d) (next : Option X → Field p → ℝ)
    (nn : ∀ t k, 0 ≤ next t k)
    (ih : ∀ t k, ¬Measured.bad (primitives p base T) r t →
       let w := branch .sim (primitives p base T) r v t k
       Real.sqrt (next t k) ≤ stateMark (marks p base T a sk) w + d*‖w‖) :
    let pr := primitives p base T
    Real.sqrt (∑ o : Option X × Field p, if Measured.bad pr r o.1 then ‖branch .sim pr r v o.1 o.2‖^2
      else next o.1 o.2) ≤ stateMark (marks p base T a sk) v +
      (d + 2*Real.sqrt 2*Real.sqrt (rate p T sk))*‖v‖ := by
  intro pr
  let B := marks (X:=X) p base T a sk
  let c := 2*Real.sqrt 2*Real.sqrt (rate p T sk)
  let h := fun t k => if Measured.bad pr r t then ‖branch .sim pr r v t k‖^2 else next t k
  have cpos : 0 ≤ c := by dsimp [c]; positivity
  have cap (x : X) : (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ rate p T sk := (address_rate p base T a sk _ x).le
  change Real.sqrt (∑ o : Option X × Field p, h o.1 o.2) ≤ _
  rw [Fintype.sum_prod_type]
  have outer := sqrt_sum_bound (fun t => ∑ k, h t k) (fun t => stateMark B (projected pr r v t))
    (fun t => ‖projected pr r v t‖) (d+c) (add_nonneg hd cpos)
    (fun t => Finset.sum_nonneg fun k _ => ite_nonneg (sq_nonneg _) (nn t k)) (fun t => by
      by_cases bad : Measured.bad pr r t
      · simp only [h,if_pos bad,branch_sum_key,Real.sqrt_sq (norm_nonneg _)]
        rw [bad_mark p base T a sk r hon v t bad]
        exact le_add_of_nonneg_right (mul_nonneg (add_nonneg hd cpos) (norm_nonneg _))
      · simp only [h,if_neg bad]
        have b := sqrt_sum_bound (next t) (fun k => stateMark B (branch .sim pr r v t k))
          (fun k => ‖branch .sim pr r v t k‖) d hd (nn t) (fun k => ih t k bad)
        rw [norm_key] at b
        have one := mark_keys pr r B _ cap v t
        change _ ≤ stateMark B (projected pr r v t) + c*‖projected pr r v t‖ at one
        linarith only [b,one])
  simpa only [stateMark_projected,norm_projected] using outer

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure
