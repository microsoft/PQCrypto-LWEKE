import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedExpansion
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedRows

/-! Shared ideal-table to independent coefficient boundary for a seed-blind
adaptive monitor. The full distribution is compared, including duplicate
seeds, rather than conditioning on the collision-free event. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumExtract hiding flat
open Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Figure5SharedRows (patch overwrite overwrite_off resample_both collisionMean rowLaw)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 1600000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5SharedRows.patch_other from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedRows
open private Figure5CoeffPKE.enc_raw from SecurityProofs.Figure5.CoeffPKE

variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

private theorem mean_abs_sub {A : Type} [Fintype A] (μ : PMF A) (f g : A → ℝ) :
    |mean μ f - mean μ g| ≤ mean μ (fun a => |f a - g a|) := by
  unfold mean
  simp only [←Finset.sum_sub_distrib, ←mul_sub]
  apply (Finset.abs_sum_le_sum_abs _ _).trans_eq
  simp only [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg]

private theorem mean_comm {A B : Type} [Fintype A] [Fintype B] (μ : PMF A) (ν : PMF B) (h : A → B → ℝ) :
    mean μ (fun a => mean ν (h a)) = mean ν (fun b => mean μ (fun a => h a b)) := by
  unfold mean
  simp only [Finset.mul_sum,←mul_assoc]
  rw [Finset.sum_comm]
  exact Finset.sum_congr rfl (fun _ _ => Finset.sum_congr rfl (fun _ _ => by ring))

private theorem flat_cons {A : Type} [Fintype A] [Nonempty A] (n : ℕ) (g : (Fin (n+1) → A) → ℝ) :
    mean (flat (Fin (n+1) → A)) g =
      mean (flat A) (fun r => mean (flat (Fin n → A)) (fun t => g (Fin.cons r t))) := by
  rw [show flat (Fin (n+1) → A) = Hybrid.inds (n+1) (fun _ => flat A) from (Hybrid.inds_uniform _).symm]
  simp only [Hybrid.inds, Figure5QuantumCPA.mean_bind]
  apply congrArg (mean (flat A)); funext r
  rw [Hybrid.inds_uniform n]
  change mean ((flat (Fin n → A)).bind (fun t => PMF.pure (Fin.cons r t))) g = _
  simp only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure]

private theorem branch_congr_fiber (prT prU : Ietf.Primitives) (r : Request p (Derive p))
    (hf : targetFiber prT r = targetFiber prU r) (v : K p Z)
    (t : Option (Derive p)) (k : Field p) :
    Measured.branch .sim prT r v t k = Measured.branch .sim prU r v t k := by
  let input := fun (S : Derive p → Finset (Pair p)) (db : DB (Derive p) (Pair p)) =>
    let no := Figure5DecapExclusion.finish (wire p) r.ct (.inr r.fallback)
    match t with
    | none => no
    | some x => match db x with
      | none => no
      | some y => if y ∈ S x then Figure5DecapExclusion.finish (wire p) r.ct (.inl y.2) else no
  have hsim (pr : Ietf.Primitives) : Measured.key .sim pr r t = fun db => r.hashF (input (targetFiber pr r) db) := by
    funext db
    change simulatedReply pr r t db = _
    rw [Measured.simulatedReply_eq_hash]
    apply congrArg r.hashF
    cases t with
    | none => rfl
    | some x =>
      cases e : db x with
      | none => simp [Measured.simInput,input,e]
      | some y =>
        by_cases h : y ∈ targetFiber pr r x <;> simp [Measured.simInput,input,e,h]
  have key := (hsim prT).trans ((congrArg (fun S db => r.hashF (input S db)) hf).trans (hsim prU).symm)
  have proj : Measured.projected prT r v t = Measured.projected prU r v t :=
    congrArg (fun S => (WithLp.equiv 2 _).symm (fun w : Idx p Z =>
      decompressed (fun _ : Z => S) (compress v) t w.2 w.1)) hf
  unfold Measured.branch
  rw [key,proj]

private theorem branch_congr_enc (base : Ietf.Primitives) (T U : Table p)
    (same : ∀ s, T .enc s = U .enc s) (r : Request p (Derive p))
    (v : K p Z) (t : Option (Derive p)) (k : Field p) :
    Measured.branch .sim (primitives p base T) r v t k =
    Measured.branch .sim (primitives p base U) r v t k := by
  let prT := primitives p base T
  let prU := primitives p base U
  have eqenc (pk : Pub p) (m : Field p) (s : Seed p) :
      (pke p prT).encrypt pk m s = (pke p prU).encrypt pk m s := by
    exact (Figure5CoeffPKE.enc_raw p base T pk m s).trans (by
      rw [same s]; exact (Figure5CoeffPKE.enc_raw p base U pk m s).symm)
  have hf : targetFiber prT r = targetFiber prU r := by
    funext x
    unfold targetFiber decapFiber
    cases QuantumDecapInstrument.decode r x <;> simp [eqenc]
  exact branch_congr_fiber prT prU r hf v t k

/-- Key expansion is no longer an oracle dependency of the simulator once
public keys have been supplied. This is exact, not an entropy estimate. -/
theorem run_congr_enc (base : Ietf.Primitives) (T U : Table p) (same : ∀ s, T .enc s = U .enc s)
    (t : RefTree p Z) (v : K p Z) : run (primitives p base T) t v = run (primitives p base U) t v := by
  induction t generalizing v with
  | done => rfl
  | control c t ih => exact Finset.sum_congr rfl (fun o _ => ih o _)
  | decap r t ih =>
    simp only [run,branch_congr_enc base T U same,ih]
  | inspect r mark =>
    simp only [run,branch_congr_enc base T U same]

/-- Hidden encryption seeds are sampled with replacement, not conditioned on
injectivity. At each telescope term the unmodified reference table includes
only other seeds, so the new address is independent of every reference history. -/
theorem adaptive_many (base : Ietf.Primitives) (T : Table p) (n : ℕ) (r : Fin n → Row p .enc)
    (t : RefTree p Z) (v : K p Z) (q a d M : ℕ) (fit : Fits t a d)
    (small : Sparse.limited q v) (cap : q+a ≤ M) :
    mean (flat (Fin n → Seed p)) (fun s =>
      |run (primitives p base (patch T .enc n s r)) t v - run (primitives p base T) t v|) ≤
      (n : ℝ) * (d : ℝ) * (2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p)) * ‖v‖^2 := by
  let C := (d : ℝ) * (2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p)) * ‖v‖^2
  rw [show (n : ℝ) * (d : ℝ) * (2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p)) * ‖v‖^2 = (n : ℝ) * C from by dsimp only [C]; ring]
  induction n with
  | zero => simp [patch, const_mean]
  | succ n ih =>
    rw [flat_cons]
    let P := fun s : Fin n → Seed p => patch T .enc n s (Fin.tail r)
    let ref := fun s => run (primitives p base (P s)) t v
    let real := fun s e => run (primitives p base (overwrite (P s) .enc e (r 0))) t v
    let old := run (primitives p base T) t v
    change mean (flat (Seed p)) (fun e => mean (flat (Fin n → Seed p)) (fun s => |real s e-old|)) ≤ _
    rw [mean_comm (flat (Seed p))]
    have h := mean_mono (flat (Fin n → Seed p)) (fun s _ =>
      mean_mono (flat (Seed p)) (fun e _ => abs_sub_le (real s e) (ref s) old))
    simp only [mean_add,const_mean] at h
    apply h.trans
    have one : mean (flat (Fin n → Seed p)) (fun s => mean (flat (Seed p))
        (fun e => |real s e-ref s|)) ≤ C := by
      rw [←const_mean (flat (Fin n → Seed p)) C]
      apply mean_mono; intro s _
      exact adaptive_one base (P s) (fun e => overwrite (P s) .enc e (r 0))
        (fun e x ne => overwrite_off _ _ _ _ _ _ (fun eq => ne (congrArg Prod.snd eq))) t v q a d M fit small cap
    apply (add_le_add one (ih (Fin.tail r))).trans_eq
    push_cast; ring

/-- The construction stage may turn private row vectors into arbitrary public
inputs (in the application, keys and ciphertexts, not the row vectors).
The evaluator can use only the resulting input, independent public coins,
and the genuine simulated decapsulation branches under its ambient table. -/
structure Reference (p : Profile) [LinearOrder (Derive p)] (Z I : Type) [Fintype Z] (a d : ℕ) where
  tree : I → RefTree p Z
  input : I → K p Z
  unit : ∀ i, ‖input i‖ = 1
  init : ∀ i, Sparse.limited 0 (input i)
  fits : ∀ i, Fits (tree i) a d

def Reference.eval {I : Type} {a d : ℕ} (R : Reference p Z I a d) (base : Ietf.Primitives)
    (T : Table p) (i : I) : ℝ := run (primitives p base T) (R.tree i) (R.input i)

private theorem Reference.eval_mem {I : Type} {a d : ℕ} (R : Reference p Z I a d) (base : Ietf.Primitives)
    (T : Table p) (i : I) : R.eval base T i ∈ Set.Icc (0:ℝ) 1 := by
  have h := run_bounds (primitives p base T) (R.tree i) (R.input i)
  rw [R.unit i,one_pow] at h
  exact h

/-- Shared-table experiment. It evaluates only the published values, but the
ambient simulator table is the one that forms the honest values. -/
def sharedScore {I : Type} {u c a d : ℕ} (R : Reference p Z I a d) (base : Ietf.Primitives)
    (publish : (Fin u → Row p .key) → (Fin c → Row p .enc) → I) : ℝ :=
  mean (flat (Fin u → Seed p)) fun sk => mean (flat (Fin c → Seed p)) fun se =>
    mean (tableLaw p) fun T => R.eval base T (publish (fun j => T .key (sk j)) (fun j => T .enc (se j)))

/-- The reduction samples a fresh ambient table; the public inputs no longer
have to come from it and can subsequently be supplied by a matrix-LWE game. -/
def independentScore {I : Type} {u c a d : ℕ} (R : Reference p Z I a d) (base : Ietf.Primitives)
    (publish : (Fin u → Row p .key) → (Fin c → Row p .enc) → I) : ℝ :=
  mean (Hybrid.inds u (fun _ => rowLaw p .key)) fun rk =>
    mean (Hybrid.inds c (fun _ => rowLaw p .enc)) fun re =>
      mean (tableLaw p) fun T => R.eval base T (publish rk re)

/-- A non-conditioned transfer to an independent-table LWE tester. The
birthday term is charged for both tagged domains, not for cross-domain seed
reuse. The second term is the actual `.sim` disturbance on the same full
reference register. There is no multiplicative cost on the LWE advantage. -/
theorem shared_to_independent {I : Type} {u c a d : ℕ} (R : Reference p Z I a d) (base : Ietf.Primitives)
    (publish : (Fin u → Row p .key) → (Fin c → Row p .enc) → I) :
    |sharedScore R base publish - independentScore R base publish| ≤
      ((u.choose 2 : ℝ) + (c.choose 2 : ℝ)) * seedMass p +
        (c : ℝ) * (d : ℝ) * (2 * Real.sqrt ((12*(a : ℝ)+16)*seedMass p)) := by
  let μk := flat (Fin u → Seed p)
  let μe := flat (Fin c → Seed p)
  let ρk := Hybrid.inds u (fun _ => rowLaw p .key)
  let ρe := Hybrid.inds c (fun _ => rowLaw p .enc)
  let same := fun (sk : Fin u → Seed p) (se : Fin c → Seed p) => mean (tableLaw p) fun T =>
    R.eval base T (publish (fun j => T .key (sk j)) (fun j => T .enc (se j)))
  let mid := fun (_sk : Fin u → Seed p) (se : Fin c → Seed p) => mean ρk fun rk => mean ρe fun re => mean (tableLaw p) fun T =>
    R.eval base (patch T .enc c se re) (publish rk re)
  let last := independentScore R base publish
  have eq (sk : Fin u → Seed p) (se : Fin c → Seed p) (hs : Function.Injective sk) (he : Function.Injective se) :
      same sk se = mid sk se := by
    have h := resample_both u c sk se hs he (fun T rk re => PMF.pure (T,rk,re))
    have g := congrArg (fun μ => mean μ (fun x : Table p × (Fin u → Row p .key) × (Fin c → Row p .enc) =>
      R.eval base x.1 (publish x.2.1 x.2.2))) h
    simp only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure] at g
    change same sk se = _ at g
    rw [g]
    apply congrArg (mean ρk); funext rk
    apply congrArg (mean ρe); funext re
    apply congrArg (mean (tableLaw p)); funext T
    exact run_congr_enc base _ _ (Figure5SharedRows.patch_other _ .key .enc (by simp) u sk rk) _ _
  have bounded (sk : Fin u → Seed p) (se : Fin c → Seed p) :
      |same sk se - mid sk se| ≤ (if ¬Function.Injective sk then (1:ℝ) else 0) +
          (if ¬Function.Injective se then (1:ℝ) else 0) := by
    have same01 : 0 ≤ same sk se ∧ same sk se ≤ 1 := by
      constructor
      · rw [←const_mean (tableLaw p) 0]; exact mean_mono _ (fun T _ => (R.eval_mem base T _).1)
      · rw [←const_mean (tableLaw p) 1]; exact mean_mono _ (fun T _ => (R.eval_mem base T _).2)
    have mid01 : 0 ≤ mid sk se ∧ mid sk se ≤ 1 := by
      constructor
      · rw [←const_mean ρk 0]; apply mean_mono; intro rk _
        rw [←const_mean ρe 0]; apply mean_mono; intro re _
        rw [←const_mean (tableLaw p) 0]; exact mean_mono _ (fun T _ => (R.eval_mem base _ _).1)
      · rw [←const_mean ρk 1]; apply mean_mono; intro rk _
        rw [←const_mean ρe 1]; apply mean_mono; intro re _
        rw [←const_mean (tableLaw p) 1]; exact mean_mono _ (fun T _ => (R.eval_mem base _ _).2)
    have le : |same sk se - mid sk se| ≤ 1 := abs_le.mpr ⟨by linarith [same01.1,mid01.2],by linarith [same01.2,mid01.1]⟩
    by_cases hs : Function.Injective sk <;> by_cases he : Function.Injective se <;> simp only [hs,he,not_true_eq_false,not_false_eq_true,if_false,if_true,zero_add,add_zero]
    · rw [eq sk se hs he,sub_self,abs_zero]
    · exact le
    · exact le
    · exact le.trans (by norm_num)
  have birthday : |(mean μk (fun sk => mean μe (same sk))) - mean μk (fun sk => mean μe (mid sk))| ≤
      ((u.choose 2 : ℝ)+(c.choose 2 : ℝ))*seedMass p := by
    apply (mean_abs_sub μk _ _).trans
    apply (mean_mono μk (fun sk _ => mean_abs_sub μe _ _)).trans
    apply (mean_mono μk (fun sk _ => mean_mono μe (fun se _ => bounded sk se))).trans
    simp only [mean_add,const_mean]
    rw [add_mul]
    exact add_le_add (collisionMean p u) (collisionMean p c)
  have simplify : mean μk (fun sk => mean μe (mid sk)) =
      mean ρk (fun rk => mean ρe (fun re => mean (tableLaw p) fun T => mean μe (fun se =>
        R.eval base (patch T .enc c se re) (publish rk re)))) := by
    dsimp only [mid]
    rw [const_mean,mean_comm μe ρk]
    apply congrArg (mean ρk); funext rk
    rw [mean_comm μe ρe]
    apply congrArg (mean ρe); funext re
    rw [mean_comm μe (tableLaw p)]
  let B := (c : ℝ) * (d : ℝ) * (2 * Real.sqrt ((12*(a : ℝ)+16)*seedMass p))
  have decouple : |(mean μk (fun sk => mean μe (mid sk))) - last| ≤ B := by
    rw [simplify]
    unfold last independentScore
    apply (mean_abs_sub ρk _ _).trans
    apply (mean_mono ρk (fun rk _ => mean_abs_sub ρe _ _)).trans
    apply (mean_mono ρk (fun rk _ => mean_mono ρe (fun re _ => mean_abs_sub (tableLaw p) _ _))).trans
    rw [←const_mean ρk B]
    apply mean_mono; intro rk _
    rw [←const_mean ρe B]
    apply mean_mono; intro re _
    rw [←const_mean (tableLaw p) B]
    apply mean_mono; intro T _
    let i := publish rk re
    change |(mean μe fun se => R.eval base (patch T .enc c se re) i) - R.eval base T i| ≤ _
    rw [←const_mean μe (R.eval base T i)]
    apply (mean_abs_sub μe _ _).trans
    have h := adaptive_many base T c re (R.tree i) (R.input i) 0 a d a (R.fits i) (R.init i) (by simp)
    rw [R.unit i,one_pow,mul_one] at h
    exact h
  exact (abs_sub_le _ (mean μk (fun sk => mean μe (mid sk))) _).trans (add_le_add birthday decouple)

end
end Frodo.Security.Figure5SharedExpansion
