import SecurityProofs.Quantum.AdaptiveLoose

/-! The probability of finding a hidden plaintext or prekey in an adaptive
query tree. The dummy PKE branch is bounded by averaging inside every genuine
measurement branch, including calls whose later scheduling depends on it. -/
namespace Frodo.Security.QuantumAdaptiveLoose
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity SHAKEMatrix
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {I O : Type} [Fintype I]
open private QuantumDecapInstrument.Measured.transfer QuantumDecapInstrument.Measured.terminal
  from SecurityProofs.Quantum.ClassicalDecapCoupling
open private QuantumAdaptiveLoose.keep_norm from SecurityProofs.Quantum.AdaptiveLoose

private theorem split_stable [Fintype O] (M : Instrument I O) (pay : O → State I → ℝ) (h : ∀o, Stable (pay o)) :
    Stable (fun v => ∑o, pay o (M.out v o)) := by
  intro v w
  apply QuantumDecapInstrument.Measured.transfer (M.out v) (M.out w) _ _ _ _ _ (norm_nonneg _) (norm_nonneg _)
    (norm_nonneg _) (M.total v) (M.total w) _ (fun o => h o _ _)
  simp only [←M.sub,M.total,le_refl]

private theorem keep_sub (s : Finset I) (v w : State I) :
    keep s (v-w)=keep s v-keep s w := by
  ext i; by_cases hi : i∈s <;> simp [keep,hi]

private def probe (s : Finset I) (H : Move I) : Instrument I Bool where
  out v b := if b then v-keep s v else H.act (keep s v)
  total v := by simp only [Fintype.sum_bool,Bool.false_eq_true,if_false,if_true,H.norm,removed_sq]; exact mass_split s v
  sub v w b := by cases b <;> simp only [Bool.false_eq_true,if_true,if_false,keep_sub,←H.sub]; abel

theorem hit_stable (t : Tree p I) (k : Secrets p) : Stable (hit t k) := by
  induction t with
  | done E =>
    intro v w; simp only [hit,sub_self,abs_zero]; positivity
  | gate U t ih =>
    intro v w; simpa only [hit,U.norm,←U.sub] using ih (U.act v) (U.act w)
  | split M t ih => exact split_stable M _ ih
  | ask a H t ih =>
    let S := Figure5ExtractMonitor.locus a k
    let pay := fun (b : Bool) (x : State I) => if b then ‖x‖^2 else hit t k x
    have ok : ∀b, Stable (pay b) := by
      intro b; cases b
      · exact ih
      · intro v w
        change |‖v‖^2-‖w‖^2| ≤ _
        rw [sq_sub_sq,abs_mul,abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
        exact mul_le_mul_of_nonneg_left (abs_norm_sub_norm_le ..) (by positivity)
    have e (v) : (∑ o, pay o ((probe S H).out v o))=hit (.ask a H t) k v := by
      simp only [Fintype.sum_bool,pay,probe,Bool.false_eq_true,if_false,if_true,removed_sq,hit]
      rfl 
    intro v w
    rw [←e,←e]
    exact split_stable (probe S H) pay ok v w

theorem mark_mean (a : I→Addr p) (v : State I) :
    mean (flat (Secrets p)) (fun k => acceptMass (Figure5ExtractMonitor.locus a k) v) ≤
      (Fintype.card (Field p):ℝ)⁻¹*‖v‖^2 := by
  let m : ℝ := Fintype.card (Field p)
  have pos : 0<m := Nat.cast_pos.mpr Fintype.card_pos
  have expand (t : Secrets p) : acceptMass (Figure5ExtractMonitor.locus a t) v =
      ∑ i, if marksAddress (a i) t then ‖v i‖^2 else 0 := by
    simp [acceptMass,Figure5ExtractMonitor.locus,Finset.sum_filter]
  have count : (∑ t : Secrets p, acceptMass (Figure5ExtractMonitor.locus a t) v) ≤ m*‖v‖^2 := by
    simp_rw [expand]; rw [Finset.sum_comm]
    calc
      _ ≤ ∑ i,m*‖v i‖^2 := by
        apply Finset.sum_le_sum;intro i _
        rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
        exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (Figure5QuantumMonitor.count (a i))) (sq_nonneg _)
      _ = _ := by rw [←Finset.mul_sum,←PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) v]
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum,
    Fintype.card_prod,Nat.cast_mul]
  apply (mul_le_mul_of_nonneg_left count (by positivity : 0≤(m*m)⁻¹)).trans_eq
  change _=m⁻¹*‖v‖^2
  field_simp <;> ring

def blindLoss (p : Profile) (q : ℕ) : ℝ :=
  (q:ℝ)*((Fintype.card (Field p):ℝ)⁻¹+2*Real.sqrt ((Fintype.card (Field p):ℝ)⁻¹))

theorem blind (t : Tree p I) (q : ℕ) (hq : fits t q) (v : State I) :
    mean (flat (Secrets p)) (fun k => hit t k v) ≤ blindLoss p q * ‖v‖^2 := by
  induction t generalizing q v with
  | done E =>
    simp only [hit,const_mean,blindLoss]; positivity
  | gate U t ih => simpa only [hit,U.norm] using ih q hq (U.act v)
  | split M t ih =>
    simp only [hit,mean_sum]
    exact (Finset.sum_le_sum (fun o _ => ih o q (hq o) (M.out v o))).trans_eq (by rw [←Finset.mul_sum,M.total])
  | ask a H t ih =>
    cases q with
    | zero => exact False.elim (Nat.not_lt_zero _ hq.1)
    | succ n =>
      let μ := flat (Secrets p)
      let mass := fun k => acceptMass (Figure5ExtractMonitor.locus a k) v
      let κ : ℝ := (Fintype.card (Field p):ℝ)⁻¹
      have km : 0≤κ := by dsimp [κ]; positivity
      have hv := norm_nonneg v
      have m : mean μ mass ≤ κ*‖v‖^2 := mark_mean a v
      have sq : mean μ (fun k => Real.sqrt (mass k)) ≤ Real.sqrt κ*‖v‖ := by
        apply (mean_sqrt μ mass (fun _ => acceptMass_nonneg ..)).trans
        simpa only [Real.sqrt_mul km,Real.sqrt_sq hv] using Real.sqrt_le_sqrt m
      have localGap (k : Secrets p) : hit (.ask a H t) k v ≤
          mass k+(2*‖v‖*Real.sqrt (mass k)+hit t k (H.act v)) := by
        let S := Figure5ExtractMonitor.locus a k
        have gap := (le_abs_self _).trans (hit_stable t k (H.act (keep S v)) (H.act v))
        simp only [H.norm,←H.sub] at gap
        rw [norm_sub_rev] at gap
        have r : ‖v-keep S v‖=Real.sqrt (mass k) := by change _=Real.sqrt (acceptMass S v); rw [←removed_sq,Real.sqrt_sq (norm_nonneg _)]
        rw [r] at gap
        have h1 := mul_le_mul_of_nonneg_right (QuantumAdaptiveLoose.keep_norm S v) (Real.sqrt_nonneg (mass k))
        change mass k + hit t k (H.act (keep S v)) ≤ _
        linarith
      apply (mean_mono μ (fun k _ => localGap k)).trans
      rw [mean_add,mean_add,mean_scale]
      have next := ih n hq.2 (H.act v)
      rw [H.norm] at next
      apply (add_le_add m (add_le_add (mul_le_mul_of_nonneg_left sq (by positivity)) next)).trans_eq
      simp only [κ,blindLoss,Nat.cast_succ];ring

end
end Frodo.Security.QuantumAdaptiveLoose
