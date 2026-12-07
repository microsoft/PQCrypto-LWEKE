import SecurityProofs.Quantum.MarkedSearch
import Mathlib.Algebra.BigOperators.Ring.Finset

/-! A random oracle as an independently chosen all-good reference table with
random inputs replaced. This coupling proves a quantum search bound for the
actual uniform output table and any address-dependent failure predicate. -/
namespace Frodo.Security.QuantumSearchOracle
open QROM
open Figure5MixtureSecurity (mean)
open SHAKEMatrix (flat)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {I A B C : Type} [Fintype I] [Fintype A] [Fintype B] [Fintype C]

private def fields (law : I → PMF A) : PMF (I → A) :=
  PMF.ofFintype (fun v => ∏ i, law i (v i)) (by
    classical
    rw [←Fintype.prod_sum]
    simp only [← tsum_fintype (L := SummationFilter.unconditional _),PMF.tsum_coe,Finset.prod_const_one])

private theorem fields_pure (f : I → A) : fields (fun i => PMF.pure (f i)) = PMF.pure f := by
  classical
  ext h
  by_cases e : h=f
  · subst h; simp [fields,PMF.pure_apply]
  · obtain ⟨i,hi⟩ := Function.ne_iff.mp e
    simp only [fields,PMF.ofFintype_apply,PMF.pure_apply,if_neg e]
    exact Finset.prod_eq_zero (Finset.mem_univ i) (if_neg hi)

private theorem fields_bind (law : I → PMF A) (next : I → A → PMF B) :
    ((fields law).bind fun v => fields (fun i => next i (v i))) =
      fields (fun i => (law i).bind (next i)) := by
  classical
  ext v
  simp only [PMF.bind_apply,fields,PMF.ofFintype_apply,tsum_fintype,←Finset.prod_mul_distrib]
  exact (Fintype.prod_sum (fun (i : I) (a : A) => law i a * next i a (v i))).symm

private theorem fields_map (law : I → PMF A) (f : I → A → B) :
    (fields law).map (fun v i => f i (v i)) = fields (fun i => (law i).map (f i)) := by
  have e := fields_bind law (fun i a => PMF.pure (f i a))
  simp only [fields_pure] at e
  exact e

private theorem fields_flat [Nonempty A] : fields (fun _ : I => flat A) = flat (I → A) := by
  ext v
  simp [fields,flat,PMF.uniformOfFintype_apply,Fintype.card_fun,ENNReal.inv_pow]

private def repair (s : Finset A) (g z : A) := if z ∈ s then g else z

private theorem repair_flat [Nonempty A] (s : Finset A) (hs : s.Nonempty) :
    ((PMF.uniformOfFinset s hs).bind fun g => (flat A).map (repair s g)) = flat A := by
  classical
  change ((PMF.uniformOfFinset s hs).bind fun g => (flat A).bind fun z => PMF.pure (repair s g z)) = _
  rw [PMF.bind_comm]
  have row (z : A) : ((PMF.uniformOfFinset s hs).bind fun g => PMF.pure (repair s g z)) =
      if z ∈ s then PMF.uniformOfFinset s hs else PMF.pure z := by
    by_cases mem : z ∈ s <;> simp [repair,mem]
  simp_rw [row]
  ext a
  have atrow (z : A) : (if z ∈ s then PMF.uniformOfFinset s hs else PMF.pure z) a =
      if z ∈ s then PMF.uniformOfFinset s hs a else PMF.pure z a := by split <;> rfl
  simp only [atrow,PMF.bind_apply,tsum_fintype,flat,PMF.uniformOfFintype_apply,ite_apply,
    mul_ite,Finset.sum_ite,Finset.filter_mem_eq_inter,Finset.univ_inter,Finset.sum_const,nsmul_eq_mul]
  by_cases mem : a ∈ s
  · rw [PMF.uniformOfFinset_apply_of_mem _ mem]
    have erase : ∑ z ∈ Finset.univ.filter (fun z => z ∉ s),
        (Fintype.card A : ℝ≥0∞)⁻¹ * PMF.pure z a = 0 := by
      apply Finset.sum_eq_zero
      intro z hz
      have ne : a ≠ z := fun e => (Finset.mem_filter.mp hz).2 (e ▸ mem)
      simp [PMF.pure_apply,ne,Ne.symm ne]
    rw [erase,add_zero,mul_left_comm,ENNReal.mul_inv_cancel (by exact_mod_cast hs.card_pos.ne') (by simp),mul_one]
  · simp [PMF.uniformOfFinset_apply_of_not_mem _ mem,PMF.pure_apply,mem]

private def goods (bad : I → A → Bool) (i : I) := Finset.univ.filter fun x => bad i x = false

private def sources (bad : I → A → Bool) (nonempty : ∀ i, (goods bad i).Nonempty) :=
  fields fun i => PMF.uniformOfFinset (goods bad i) (nonempty i)

private def coupled (bad : I → A → Bool) (g z : I → A) (x : I) := repair (goods bad x) (g x) (z x)

private theorem oracle_law [Nonempty A] (bad : I → A → Bool) (nonempty : ∀ i, (goods bad i).Nonempty) :
    ((sources bad nonempty).bind fun g => (flat (I → A)).map (coupled bad g)) = flat (I → A) := by
  unfold sources coupled
  rw [←fields_flat]
  simp_rw [fields_map]
  rw [fields_bind _ (fun i g => (flat A).map (repair (goods bad i) g))]
  simp only [repair_flat]

private theorem mean_map (p : PMF A) (f : A → B) (g : B → ℝ) :
    mean (p.map f) g = mean p (fun a => g (f a)) := by
  classical
  have fin (y : B) (a : A) (_ : a ∈ Finset.univ) : (if y = f a then p a else 0) ≠ ⊤ := by split <;> first | exact PMF.apply_ne_top _ _ | exact ENNReal.zero_ne_top
  simp only [mean,PMF.map_apply,tsum_fintype,ENNReal.toReal_sum (fin _),
    Finset.sum_mul,apply_ite,ENNReal.toReal_zero,ite_mul,zero_mul]
  rw [Finset.sum_comm]
  simp

private theorem mean_bind (p : PMF A) (k : A → PMF B) (f : B → ℝ) :
    mean (p.bind k) f = mean p (fun x => mean (k x) f) := by
  simp only [mean,PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum (fun a _ =>
    ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)),
    ENNReal.toReal_mul,Finset.mul_sum,Finset.sum_mul,mul_assoc]
  rw [Finset.sum_comm]

private theorem flat_eval [Nonempty A] (i : I) :
    (flat (I → A)).map (fun z => z i) = flat A := by
  classical
  let e := Equiv.piSplitAt i (fun _ : I => A)
  have eq : (flat (I → A)).map e = flat (A × ({x : I // x ≠ i} → A)) := SHAKEMatrix.flat_equiv e
  change (flat (I → A)).map (Prod.fst ∘ e) = _
  rw [← PMF.map_comp,eq]
  ext x
  rw [PMF.map_apply,tsum_fintype,Fintype.sum_prod_type]
  simp [flat,PMF.uniformOfFintype_apply,Fintype.card_prod,ENNReal.mul_inv,nsmul_eq_mul,mul_left_comm]
  have nz : (Fintype.card A : ℝ≥0∞) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  rw [ENNReal.mul_inv_cancel (pow_ne_zero _ nz) (ENNReal.pow_ne_top (by simp)),mul_one]

variable {X W : Type} [Fintype X] [Fintype W] {w : ℕ}

def failure (bad : X → Word w → Bool) (h : X → Word w)
    (out : Basis X W w → X) (ψ : Ket X W w) : ℝ :=
  QuantumMarkedSearch.success (fun x => bad x (h x)) out ψ

/-- The circuit receives a genuine uniform random function; the predicate may
depend on both the address (e.g. a message and salt) and its oracle coins.
The estimate requires no independence between the measured address and the table. -/
theorem find_failure (bad : X → Word w → Bool) (δ : ℝ)
    (rare : ∀ x, mean (flat (Word w)) (fun y => if bad x y then 1 else 0) ≤ δ)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (out : Basis X W w → X) (v : Ket X W w) (unit : ‖v‖ = 1) :
    mean (randomTable X w) (fun h => failure bad h out (U (run h gates v))) ≤ (2*(gates.length:ℝ)+1)^2*δ := by
  classical
  by_cases good : ∀ x, (goods bad x).Nonempty
  · change mean (flat (X → Word w)) _ ≤ _
    rw [←oracle_law bad good,mean_bind]
    apply le_trans (b := mean (sources bad good) (fun _ => (2*(gates.length:ℝ)+1)^2*δ))
    · apply Figure5MixtureSecurity.mean_mono
      intro g supp
      rw [mean_map]
      have allgood (x : X) : bad x (g x) = false := by
        have factor : ∀ i, PMF.uniformOfFinset (goods bad i) (good i) (g i) ≠ 0 := by
          simpa [sources,fields,Finset.prod_ne_zero_iff] using supp
        have h := factor x
        simpa [goods,PMF.uniformOfFinset_apply] using
          (show g x ∈ goods bad x from by by_contra n; exact h (PMF.uniformOfFinset_apply_of_not_mem _ n))
      let mark := fun (z : X → Word w) x => bad x (z x)
      have marg (x : X) : mean (flat (X → Word w)) (fun z => if mark z x then 1 else 0) ≤ δ := by
        have id := mean_map (flat (X → Word w)) (fun z => z x) (fun y => if bad x y then 1 else (0:ℝ))
        rw [flat_eval] at id
        exact id ▸ rare x
      have agree (z : X → Word w) (x : X) (hx : mark z x = false) : g x = coupled bad g z x := by
        simp [coupled,repair,goods,mark] at hx ⊢; simp [hx]
      have flags (z : X → Word w) (x : X) : bad x (coupled bad g z x) = mark z x := by
        cases h : bad x (z x) <;> simp [coupled,repair,goods,mark,h,allgood]
      simpa only [failure,flags] using
        QuantumMarkedSearch.search (flat (X → Word w)) mark δ marg g (coupled bad g) agree gates U out v unit
    · rw [Figure5MixtureSecurity.const_mean]
  · push_neg at good
    obtain ⟨x,none⟩ := good
    have always (y : Word w) : bad x y = true := by
      cases h : bad x y
      · have mem : y ∈ goods bad x := by simp [goods,h]
        simp [none] at mem
      · rfl
    have lower := rare x
    simp only [always,if_true,Figure5MixtureSecurity.const_mean] at lower
    have one : mean (randomTable X w) (fun h => failure bad h out (U (run h gates v))) ≤ 1 := by
      rw [←Figure5MixtureSecurity.const_mean (randomTable X w) 1]
      apply Figure5MixtureSecurity.mean_mono
      intro h _
      exact QuantumMarkedSearch.success_le _ _ _ (by simp [run_norm,unit])
    have nonneg : (0:ℝ) ≤ gates.length := Nat.cast_nonneg _
    have factor : (1:ℝ) ≤ (2*(gates.length:ℝ)+1)^2 := by nlinarith only [nonneg,sq_nonneg (gates.length:ℝ)]
    exact one.trans (by simpa only [one_mul] using mul_le_mul factor lower zero_le_one (zero_le_one.trans factor))

end
end Frodo.Security.QuantumSearchOracle
