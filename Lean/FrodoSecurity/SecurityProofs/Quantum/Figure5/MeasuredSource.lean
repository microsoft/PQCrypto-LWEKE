import SecurityProofs.Quantum.Figure5.MeasuredReply
import SecurityProofs.Quantum.MeasuredTable

/-! A source evaluator for Figure 5 with a sampled G₂ function, including the
classical challenge, exclusion and return key. An exact compiler theorem
removes the challenger's additional answer register. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 900000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def direct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p) :
    {b : Bool} → Program p Z b → Option (Cipher p) → State Z → ℝ
  | _,.done E,_,ψ => QROM.acceptMass E ψ
  | _,.gate U t,hist,ψ => direct pr u real h t hist (U ψ)
  | _,.g1 P t,hist,ψ => direct pr u real h t hist (fixedQuery P u.g ψ)
  | _,.g2 P t,hist,ψ => direct pr u real h t hist (fixedQuery P h ψ)
  | _,.finalHash P t,hist,ψ => direct pr u real h t hist (fixedQuery P u.f ψ)
  | _,.observe L t,hist,ψ => ∑ o, direct pr u real h (t o) hist (MeasNoRecord.project L ψ o)
  | _,.decap ct t,hist,ψ =>
    let reply := if hist=some ct then none else
      some (Figure5ChallengeFirstNoF.dec pr (u.pk,u.sk,u.fallback) u.g h u.f ct)
    direct pr u real h (t reply) hist ψ
  | _,.challenge t,_,ψ =>
    let e := publication pr u real (h (targetAddress u))
    direct pr u real h (t e.1 e.2) (some e.1) ψ

private def tagged (tag : Option (Pair p)) (ψ : State Z) : State (Work p Z) :=
  (WithLp.equiv 2 _).symm fun w => if w.1=tag then ψ w.2 else 0

private theorem gate_tagged (U : Unitary Z) (tag : Option (Pair p)) (ψ : State Z) :
    liftGate U (tagged tag ψ)=tagged tag (U ψ) := by
  ext ⟨i,z⟩
  rw [liftGate,QuantumChallengeCell.act_apply]
  by_cases e : i=tag
  · have keep : ((WithLp.equiv 2 _).symm (fun j => tagged tag ψ (i,j))) = ψ := by ext j; simp [tagged,e]
    rw [keep]; simp [tagged,e]
  · have kill : ((WithLp.equiv 2 _).symm (fun j => tagged tag ψ (i,j))) = 0 := by ext j; simp [tagged,e]
    rw [kill,map_zero]; simp [tagged,e]

private theorem read_tagged {D Y : Type} (P : Port D Y Z) (f : D → Y) (tag : Option (Pair p)) (ψ : State Z) :
    fixedQuery (liftPort P) f (tagged tag ψ)=tagged tag (fixedQuery P f ψ) := by
  ext ⟨i,z⟩; rfl

private theorem observe_tagged (L : Z → Z) (tag i : Option (Pair p)) (o : Z) (ψ : State Z) :
    MeasNoRecord.project (fun w => (none,L w.2)) (tagged tag ψ) (i,o) =
      if i=none then tagged tag (MeasNoRecord.project L ψ o) else 0 := by
  ext ⟨j,z⟩
  by_cases ei : i=none <;> by_cases ej : j=tag <;> by_cases ez : L z=o <;>
    simp_all [MeasNoRecord.project,tagged,Prod.ext_iff,eq_comm]

private theorem challenge_tagged (h : G₂ p) (x : Derive p) (ψ : State Z) :
    fixedQuery (challengePort x) h (tagged none ψ) = tagged (some (h x)) ψ := by
  ext ⟨i,z⟩
  change (if (Equiv.swap none (some (h x))).symm i=none then ψ z else 0) = _
  have e : (Equiv.swap none (some (h x))).symm i=none ↔ i=some (h x) := by
    rw [Equiv.symm_apply_eq]; simp
  by_cases eq : i=some (h x)
  · rw [if_pos (e.mpr eq)]; simp [tagged,eq]
  · rw [if_neg (fun q => eq (e.mp q))]; simp [tagged,eq]

private theorem measure_challenge (tag i : Option (Pair p)) (o witness : Z) (ψ : State Z) :
    MeasNoRecord.project (fun w => (w.1,witness)) (tagged tag ψ) (i,o) =
      if i=tag ∧ o=witness then tagged tag ψ else 0 := by
  ext ⟨j,z⟩
  by_cases ei : i=tag <;> by_cases ej : j=tag <;> by_cases eo : o=witness <;>
    simp_all [MeasNoRecord.project,tagged,Prod.ext_iff,eq_comm]

private theorem done_tagged (pr : Ietf.Primitives) (E : Finset Z) (h : G₂ p) (tag : Option (Pair p)) (ψ : State Z) :
    MeasNoRecord.fixed pr true h (.done (visibleEvent E)) (tagged tag ψ) = QROM.acceptMass E ψ := by
  rw [MeasNoRecord.fixed_done]
  simp only [if_true,Fintype.sum_prod_type]
  rw [Finset.sum_comm]
  unfold QROM.acceptMass
  rw [←Finset.univ_inter E,←Finset.sum_ite_mem]
  apply Finset.sum_congr rfl; intro z _
  by_cases ez : z∈E
  · simp [visibleEvent,tagged,ez,apply_ite]
  · simp [visibleEvent,ez]

private theorem tagged_lower (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (witness : Z)
    (h : G₂ p) {b : Bool} (A : Program p Z b) (hist : Option (Cipher p)) (ψ : State Z)
    (tag : Option (Pair p)) (blank : b=true → tag=none) :
    MeasNoRecord.fixed pr true h (lower pr u real witness A hist) (tagged tag ψ) =
      direct pr u real h A hist ψ := by
  induction A generalizing hist ψ tag with
  | done E => exact done_tagged pr E h tag ψ
  | gate U t ih | g1 U t ih | finalHash U t ih =>
    simp only [lower,direct,MeasNoRecord.fixed_gate,gate_tagged]
    exact ih _ _ _ blank
  | g2 P t ih =>
    rw [lower,direct,MeasNoRecord.fixed_read,read_tagged]
    exact ih _ _ _ blank
  | observe L t ih =>
    simp only [lower,direct,MeasNoRecord.fixed_observe,Fintype.sum_prod_type,observe_tagged,
      apply_ite,MeasNoRecord.fixed_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]
    simp only [Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]
    apply Finset.sum_congr rfl; intro o _; exact ih o hist _ tag blank
  | decap ct t ih =>
    by_cases eq : hist=some ct
    · simp only [lower,direct,eq,if_true]; exact ih _ _ _ _ blank
    · simp only [lower,direct,eq,if_false,MeasNoRecord.fixed_decap,request_dec]; exact ih _ _ _ _ blank
  | challenge t ih =>
    have clear := blank rfl
    subst tag
    simp only [lower,direct,MeasNoRecord.fixed_read,challenge_tagged,MeasNoRecord.fixed_observe,
      Fintype.sum_prod_type,measure_challenge,apply_ite,MeasNoRecord.fixed_zero]
    simp only [ite_and,Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',
      Finset.mem_univ,if_true]
    exact ih _ _ _ _ _ (by simp)

theorem fixed_lower (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (witness : Z)
    (h : G₂ p) {b : Bool} (A : Program p Z b) (hist : Option (Cipher p)) (ψ : State Z) :
    MeasNoRecord.fixed pr true h (lower pr u real witness A hist) (fresh ψ) =
      direct pr u real h A hist ψ :=
  tagged_lower pr u real witness h A hist ψ none (fun _ => rfl)

theorem uniform_lower (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (witness : Z)
    {b : Bool} (A : Program p Z b) (hist : Option (Cipher p)) (ψ : State Z) :
    MeasNoRecord.run pr true (lower pr u real witness A hist) (uniformTable (fresh ψ)) =
      Figure5MixtureSecurity.mean (PMF.uniformOfFintype (G₂ p)) (fun h => direct pr u real h A hist ψ) := by
  rw [MeasNoRecord.uniform_mean]; simp only [fixed_lower]
  congr 3 <;> apply Subsingleton.elim

end
end Frodo.Security.Figure5MeasuredCCA
