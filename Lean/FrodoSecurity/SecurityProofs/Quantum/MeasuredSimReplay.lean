import SecurityProofs.Quantum.MeasuredSimReply
import SecurityProofs.Quantum.MeasuredMarginal
import SecurityProofs.Quantum.ClassicalDecapCoupling
import SecurityProofs.AppendixC.MultiUserReject

/-! A charge for the final-hash query hidden inside simulated decapsulation.
The same post-extraction ket is used in the reference and tested worlds. The
uniform hidden prekeys must be independent of that reference execution. No
such independence in the authentic challenge game is asserted here. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Figure5DecapExclusion (finish)
open Frodo.KEM (Profile)
open Figure5MixtureSecurity SHAKEMatrix
open scoped Classical
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 600000
variable {X Z J : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype J] {p : Profile}

abbrev CipherBodySalt (p : Profile) := Body p × Salt p

/-- Each fixed final-hash input can match only the slots carrying its
ciphertext. If these slots each receive an independent uniform prekey, at
most one prekey value works for each such slot. -/
theorem final_replay_count (ct : J → CipherBodySalt p) (c : CipherBodySalt p) (s : Field p)
    (wireSuffix : Field p ⊕ Field p) (h : wireSuffix.elim id id = s) :
    ((Finset.univ.filter (fun ks : J → Field p => ∃ j,
      finish (wire p) c wireSuffix = finish (wire p) (ct j) (.inl (ks j)))).card *
      Fintype.card (Field p)) ≤
        (Finset.univ.filter (fun j => ct j = c)).card * Fintype.card (J → Field p) := by
  let js := Finset.univ.filter fun j => ct j = c
  let S := fun j : J => Finset.univ.filter fun ks : J → Field p => ks j = s
  have sub : (Finset.univ.filter (fun ks : J → Field p => ∃ j,
      finish (wire p) c wireSuffix = finish (wire p) (ct j) (.inl (ks j)))) ⊆ js.biUnion S := by
    intro ks hks
    obtain ⟨j,hj⟩ := (Finset.mem_filter.mp hks).2
    have hc := Figure5DecapExclusion.profile_binds p c (ct j) wireSuffix (ks j) hj
    have hv : ks j = s := by
      have ser : finish (wire p) c (.inl s) = finish (wire p) (ct j) (.inl (ks j)) := by
        cases wireSuffix with
        | inl k => change k = s at h; subst k; exact hj
        | inr k => change k = s at h; subst k; exact hj
      exact (congrArg (fun q => q.2.2) (Figure5Wire.finish_address_inj p
        (a₁:=(c.1,c.2,s)) (a₂:=((ct j).1,(ct j).2,ks j)) ser)).symm
    exact Finset.mem_biUnion.mpr ⟨j, Finset.mem_filter.mpr ⟨Finset.mem_univ j,hc.symm⟩,
      Finset.mem_filter.mpr ⟨Finset.mem_univ ks,hv⟩⟩
  calc
    _ ≤ (∑ j ∈ js, (S j).card) * Fintype.card (Field p) :=
      Nat.mul_le_mul_right _ ((Finset.card_le_card sub).trans Finset.card_biUnion_le)
    _ = ∑ _j ∈ js, Fintype.card (J → Field p) := by
      rw [Finset.sum_mul]
      refine Finset.sum_congr rfl fun j _ => ?_
      have cnt := MultiUserReject.fixed_count J (Field p) j s
      have eq : S j = @Finset.filter (J → Field p) (fun ks => ks j = s)
          (fun ks => Classical.propDecidable (ks j = s)) Finset.univ := by
        ext ks
        simp [S]
      rw [eq]
      exact cnt
    _ = _ := by simp [js]

private theorem selected_suffix (pr : Ietf.Primitives) (r : Request p X)
    (t : Option X) (db : DB X (G2Answer p)) :
    ∃ s : Field p ⊕ Field p, simInput pr r t db = finish (wire p) r.ct s := by
  cases t with
  | none => exact ⟨.inr r.fallback,rfl⟩
  | some x =>
    cases e : db x with
    | none => exact ⟨.inr r.fallback,by simp [simInput,e]⟩
    | some y =>
      by_cases h : y ∈ targetFiber pr r x
      · exact ⟨.inl y.2,by simp [simInput,e,h]⟩
      · exact ⟨.inr r.fallback,by simp [simInput,e,h]⟩

private theorem indicator_bound (ct : J → CipherBodySalt p) (c : CipherBodySalt p)
    (s : Field p ⊕ Field p) (m : ℕ) (mult : (Finset.univ.filter (fun j => ct j = c)).card ≤ m) :
    mean (flat (J → Field p)) (fun ks => if ∃ j, finish (wire p) c s =
      finish (wire p) (ct j) (.inl (ks j)) then (1:ℝ) else 0) ≤
      (m:ℝ) / Fintype.card (Field p) := by
  let A := Finset.univ.filter (fun ks : J → Field p => ∃ j, finish (wire p) c s =
      finish (wire p) (ct j) (.inl (ks j)))
  have hn := (final_replay_count ct c (s.elim id id) s rfl).trans
    (Nat.mul_le_mul_right _ mult)
  change A.card * Fintype.card (Field p) ≤ m * Fintype.card (J → Field p) at hn
  have hx : (A.card:ℝ) * Fintype.card (Field p) ≤ (m:ℝ) * Fintype.card (J → Field p) := by
    exact_mod_cast hn
  have hp : 0 < (Fintype.card (J → Field p) : ℝ) := by exact_mod_cast Fintype.card_pos
  have hq : 0 < (Fintype.card (Field p) : ℝ) := by exact_mod_cast Fintype.card_pos
  have hsum : (∑ ks : J → Field p, if ∃ j, finish (wire p) c s =
      finish (wire p) (ct j) (.inl (ks j)) then (1:ℝ) else 0) = A.card := by
    rw [←Finset.sum_filter]; simp [A]
  simp only [mean,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast]
  rw [←Finset.mul_sum,hsum,mul_comm,←div_eq_mul_inv]
  exact (div_le_div_iff₀ hp hq).mpr hx

/-- The local disagreement energy is controlled by the global ciphertext
multiplicity, not the number of slots. This lemma also permits cross-user
queries equal to a challenge and includes the fallback branch. -/
theorem mean_simDisagreement (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) (ct : J → CipherBodySalt p) (m : ℕ)
    (mult : (Finset.univ.filter (fun j => ct j = r.ct)).card ≤ m)
    (f g : (J → Field p) → List Bool → Field p)
    (off : ∀ ks a, (∀ j, a ≠ finish (wire p) (ct j) (.inl (ks j))) → f ks a = g ks a) :
    mean (flat (J → Field p)) (fun ks => simDisagreement pr r (f ks) (g ks) v) ≤
      ((m:ℝ)/Fintype.card (Field p))*‖v‖^2 := by
  simp only [simDisagreement,mean_sum]
  have one (t : Option X) (z : Z) (db : DB X (G2Answer p)) :
      mean (flat (J → Field p)) (fun ks =>
        if f ks (simInput pr r t db) ≠ g ks (simInput pr r t db)
        then ‖projected pr r v t (z,db)‖^2 else 0) ≤
        ((m:ℝ)/Fintype.card (Field p))*‖projected pr r v t (z,db)‖^2 := by
    obtain ⟨s,eq⟩ := selected_suffix pr r t db
    rw [eq]
    let a := finish (wire p) r.ct s
    let w := ‖projected pr r v t (z,db)‖^2
    let H := fun ks : J → Field p => if ∃ j, a = finish (wire p) (ct j) (.inl (ks j)) then (1:ℝ) else 0
    have bnd : mean (flat (J → Field p)) H ≤ (m:ℝ)/Fintype.card (Field p) := indicator_bound ct r.ct s m mult
    calc
      _ ≤ mean (flat (J → Field p)) (fun ks => w * H ks) := by
        apply mean_mono; intro ks _
        by_cases e : ∃ j, a = finish (wire p) (ct j) (.inl (ks j))
        · dsimp only [H]; rw [if_pos e,mul_one]
          split
          · exact le_rfl
          · exact sq_nonneg _
        · have same := off ks a (fun j ne => e ⟨j,ne⟩)
          simp [H,e,a,same,w]
      _ = w * mean (flat (J → Field p)) H := mean_scale ..
      _ ≤ _ := by rw [mul_comm w]; exact mul_le_mul_of_nonneg_right bnd (sq_nonneg _)
  apply (Finset.sum_le_sum fun t _ => Finset.sum_le_sum fun z _ =>
    Finset.sum_le_sum fun db _ => one t z db).trans_eq
  simp only [←Finset.mul_sum]
  congr 1
  rw [←MeasNoRecord.projected_total pr r v]
  apply Finset.sum_congr rfl; intro t _
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X (G2Answer p) => ℂ),
    Fintype.sum_prod_type]

/-- For one invocation, change only the programmed final hash, keeping the
same private extractor and proof-checked marginal over its result. The
continuation for each hidden prekey vector is allowed arbitrary later
measured operations; the current reference state and request are fixed. -/
theorem mean_sim_switch_score (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) (ct : J → CipherBodySalt p) (m : ℕ)
    (mult : (Finset.univ.filter (fun j => ct j = r.ct)).card ≤ m)
    (f g : (J → Field p) → List Bool → Field p)
    (off : ∀ ks a, (∀ j, a ≠ finish (wire p) (ct j) (.inl (ks j))) → f ks a = g ks a)
    (t : (J → Field p) → Field p → Tree p X Z) :
    let score (h : (J → Field p) → List Bool → Field p) (ks : J → Field p) :=
      ∑ o : Option X × Field p, run .sim pr (t ks o.2) (branch .sim pr (setFinal r (h ks)) v o.1 o.2)
    mean (SHAKEMatrix.flat (J → Field p)) (fun ks => |score f ks - score g ks|) ≤
      2 * Real.sqrt (2 * (m : ℝ) / Fintype.card (Field p)) * ‖v‖^2 := by
  intro score
  let μ := SHAKEMatrix.flat (J → Field p)
  let e := fun ks => simDisagreement pr r (f ks) (g ks) v
  have enn (ks) : 0 ≤ e ks := by
    unfold e simDisagreement
    exact Finset.sum_nonneg fun _ _ => Finset.sum_nonneg fun _ _ =>
      Finset.sum_nonneg fun _ _ => ite_nonneg (sq_nonneg _) le_rfl
  have energy (ks) : (∑ o : Option X × Field p,
      ‖branch .sim pr (setFinal r (f ks)) v o.1 o.2 - branch .sim pr (setFinal r (g ks)) v o.1 o.2‖^2) =
      2 * e ks := by
    rw [Fintype.sum_prod_type]
    exact branch_sim_switch_l2 pr r (f ks) (g ks) v
  have localGap (ks) : |score f ks-score g ks| ≤ (‖v‖+‖v‖)*Real.sqrt (2*e ks) := by
    let a := fun o : Option X × Field p => branch .sim pr (setFinal r (f ks)) v o.1 o.2
    let b := fun o : Option X × Field p => branch .sim pr (setFinal r (g ks)) v o.1 o.2
    apply Measured.transfer a b _ _ _ _ _ (norm_nonneg _) (norm_nonneg _) (Real.sqrt_nonneg _)
      (branch_total ..) (branch_total ..) _ (fun o => run_diff .sim pr (t ks o.2) _ _)
    rw [energy ks,Real.sq_sqrt (mul_nonneg (by norm_num) (enn ks))]
  apply (mean_mono μ (fun ks _ => localGap ks)).trans
  rw [mean_scale]
  have bnd : mean μ (fun ks => Real.sqrt (2*e ks)) ≤
      Real.sqrt (2 * (m : ℝ) / Fintype.card (Field p)) * ‖v‖ := by
    apply (mean_sqrt μ (fun ks => 2*e ks) (fun ks => mul_nonneg (by norm_num) (enn ks))).trans
    rw [mean_scale]
    apply (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left (mean_simDisagreement pr r v ct m mult f g off)
      (by norm_num : (0 : ℝ) ≤ 2))).trans_eq
    rw [show 2 * (((m : ℝ) / Fintype.card (Field p)) * ‖v‖^2) =
      (2 * (m : ℝ) / Fintype.card (Field p)) * ‖v‖^2 by ring,
      Real.sqrt_mul (by positivity),Real.sqrt_sq (norm_nonneg _)]
  apply (mul_le_mul_of_nonneg_left bnd (by positivity : 0 ≤ ‖v‖+‖v‖)).trans_eq
  ring

/-- Replace only the final hash inside decapsulation. Ordinary public
operations and challenge scheduling in the reference tree are unchanged.
The function `f` may program arbitrary values at the marked final addresses. -/
def replayTree (f : List Bool → Field p) : Tree p X Z → Tree p X Z
  | .done E => .done E
  | .gate U t => .gate U (replayTree f t)
  | .read P t => .read P (replayTree f t)
  | .observe L t => .observe L (fun o => replayTree f (t o))
  | .decap r t => .decap (setFinal r f) (fun k => replayTree f (t k))

/-- Multiplicity of the complete ciphertext, including its salt. This can
always be bounded by the multiplicity of its salt alone. -/
def replayMultiplicity (ct : J → CipherBodySalt p) (m : ℕ) : Prop :=
  ∀ c, (Finset.univ.filter (fun j => ct j = c)).card ≤ m

/-- Simultaneously alter all simulated decapsulation replies in an adaptive
reference execution with independent uniform hidden prekeys. The replacement
may depend on the prekeys; the reference request tree, states and reference
hash do not. No per-slot factor appears, including when another user's
challenge ciphertext is submitted. Public-oracle programming is not part of
this hop. -/
theorem adaptive_mean_sim_switch (pr : Ietf.Primitives) (t : Tree p X Z)
    (ct : J → CipherBodySalt p) (m d : ℕ) (mult : replayMultiplicity ct m)
    (f : (J → Field p) → List Bool → Field p) (h : List Bool → Field p)
    (off : ∀ ks a, (∀ j, a ≠ finish (wire p) (ct j) (.inl (ks j))) → f ks a = h a)
    (cap : budget t d) (v : Ket X (G2Answer p) Z) :
    mean (SHAKEMatrix.flat (J → Field p)) (fun ks =>
      |run .sim pr (replayTree (f ks) t) v - run .sim pr (replayTree h t) v|) ≤
      (d : ℝ) * (2 * Real.sqrt (2 * (m : ℝ) / Fintype.card (Field p))) * ‖v‖^2 := by
  let μ := SHAKEMatrix.flat (J → Field p)
  let C := 2 * Real.sqrt (2 * (m : ℝ) / Fintype.card (Field p))
  change mean μ _ ≤ (d : ℝ)*C*‖v‖^2
  induction t generalizing d v with
  | done E => simp only [replayTree,sub_self,abs_zero,const_mean]; dsimp [C]; positivity
  | gate U t ih => simpa only [replayTree,run,compute_norm] using ih d cap (compute U v)
  | read P t ih =>
    simpa only [replayTree,run,LinearIsometryEquiv.norm_map] using ih d cap (Sequence.query P v)
  | observe L t ih =>
    simp only [replayTree,run]
    apply (mean_mono μ (fun _ _ => Measured.diff_sum _ _)).trans
    rw [mean_sum]
    apply (Finset.sum_le_sum (fun o _ => ih o d (cap o) (visible L v o))).trans_eq
    rw [←Finset.mul_sum,visible_total]
  | decap r t ih =>
    obtain ⟨pos,tail⟩ := cap
    let ref := fun o : Option X × Field p => branch .sim pr (setFinal r h) v o.1 o.2
    let a := fun ks => ∑ o : Option X × Field p,
      run .sim pr (replayTree (f ks) (t o.2)) (branch .sim pr (setFinal r (f ks)) v o.1 o.2)
    let b := fun ks => ∑ o : Option X × Field p, run .sim pr (replayTree (f ks) (t o.2)) (ref o)
    let c := ∑ o : Option X × Field p, run .sim pr (replayTree h (t o.2)) (ref o)
    change mean μ (fun ks => |a ks-c|) ≤ _
    apply (mean_mono μ (fun ks _ => abs_sub_le (a ks) (b ks) c)).trans
    rw [mean_add]
    have first : mean μ (fun ks => |a ks-b ks|) ≤ C*‖v‖^2 :=
      mean_sim_switch_score pr r v ct m (mult r.ct) f (fun _ => h) off
        (fun ks k => replayTree (f ks) (t k))
    have last : mean μ (fun ks => |b ks-c|) ≤ ((d-1:ℕ):ℝ)*C*‖v‖^2 := by
      apply (mean_mono μ (fun _ _ => Measured.diff_sum _ _)).trans
      rw [mean_sum]
      apply (Finset.sum_le_sum (fun o _ => ih o.2 (d-1) (tail o.2) (ref o))).trans_eq
      rw [←Finset.mul_sum,show (∑ o, ‖ref o‖^2)=‖v‖^2 from branch_total ..]
    apply (add_le_add first last).trans_eq
    rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
    ring

end
end Frodo.Security.QuantumDecapInstrument.Measured
