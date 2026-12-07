import SecurityProofs.Quantum.MultiSource

/-! Equivalence of the external one-slot Figure 4 handler and a measured
controller with independent target coins fixed before its first instruction. -/
namespace Frodo.Security.QuantumMultiSource
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA
open QuantumPuncture QuantumDecapInstrument Sequence Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 650000
variable {p : Profile} {Z : Type} [Fintype Z]

def publicStep (g : G₁ p) (h : G₂ p) (f : F p) (i : ℕ ⊕ Op) :
    (PublicOracles (spec p Z)).domain i → ((PublicOracles (spec p Z)).range i → State Z → ℝ) → State Z → ℝ :=
  match i with
  | .inl n => fun _ next v => (∑ j : Fin (n+1),next j v)/(n+1)
  | .inr op => step g h f op

def external (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p) (A : OracleComp (Source p Z 1) Bool)
    (hist : Option (Cipher p)) : State Z → ℝ :=
  A.construct' (C:=fun _ => Option (Cipher p) → State Z → ℝ) (fun b _ => initialScore b)
    (fun i => match i with
    | .inl op => fun x _ next e => publicStep u.g h u.f op x (fun y => next y e)
    | .inr (.inl ()) => fun _ _ next e => match e with
      | some _ => fun _ => 0
      | none => let v := publication pr u real (h (targetAddress u))
                next v (some v.1)
    | .inr (.inr ()) => fun x _ next e => let c := x.2
        next (if e=some c then none else some (Figure5ChallengeFirstNoF.dec pr (u.pk,u.sk,u.fallback) u.g h u.f c)) e)
    (fun _ _ => 0) hist

abbrev ChallengeCoins (p : Profile) := Field p × Salt p × Field p

def withChallenge (u : Setup p) (v : ChallengeCoins p) : Setup p :=
  {u with message:=v.1, salt:=v.2.1, dummy:=v.2.2}

theorem mean_flat_sum {X : Type} [Fintype X] [Nonempty X] (F : X → ℝ) :
    mean (flat X) F = (∑ i,F i)/Fintype.card X := by
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
    ←Finset.mul_sum,div_eq_inv_mul]

theorem run_uniform {X : Type} [Fintype X] [Nonempty X] (g : G₁ p) (h : G₂ p) (f : F p)
    (E : X → State Z → ℝ) (v : State Z) :
    run g h f (liftM (Games.uniform X)) E v = mean (flat X) (fun x => E x v) := by
  classical
  rw [mean_flat_sum]
  unfold Games.uniform
  rw [uniformSelectFinset_def]
  generalize he : (Finset.univ : Finset X).toList = l
  have every (x : X) : x∈l := by rw [←he];simp
  have nod : l.Nodup := he ▸ Finset.univ.nodup_toList
  have card : l.length=Fintype.card X := by rw [←he];simp
  cases l with
  | nil => exact (List.not_mem_nil (every (Classical.choice (inferInstance : Nonempty X)))).elim
  | cons a xs =>
    let e : Fin (xs.length+1) ≃ X := Equiv.ofBijective (fun i => (a::xs).get i)
      ⟨fun _ _ h => nod.get_inj_iff.mp h,fun x => by
        obtain ⟨i,hi,hx⟩ := List.getElem_of_mem (every x);exact ⟨⟨i,hi⟩,hx⟩⟩
    change (∑ i : Fin (xs.length+1), E (e i) v)/(xs.length+1) = _
    rw [e.sum_comp (fun x => E x v)]
    congr 1; exact_mod_cast card

theorem mean_public {I : Type} [Fintype I] (μ : PMF I) (g : G₁ p) (h : G₂ p) (f : F p)
    (i : ℕ ⊕ Op) (x : (PublicOracles (spec p Z)).domain i)
    (k : I → (PublicOracles (spec p Z)).range i → State Z → ℝ) (v : State Z) :
    publicStep g h f i x (fun y s => mean μ fun j => k j y s) v =
      mean μ (fun j => publicStep g h f i x (k j) v) := by
  rcases i with n | tag
  · change (∑ y : Fin (n+1), ∑ j, (μ j).toReal*k j y v)/(n+1)=∑ j,(μ j).toReal*((∑ y : Fin (n+1),k j y v)/(n+1))
    rw [Finset.sum_comm,Finset.sum_div]
    apply Finset.sum_congr rfl;intro j _
    rw [←Finset.mul_sum];ring
  · cases tag <;> try rfl
    change (∑ y : Z, ∑ j, (μ j).toReal * k j y _) = ∑ j, (μ j).toReal * ∑ y : Z, k j y _
    rw [Finset.sum_comm];simp only [Finset.mul_sum]

end
end Frodo.Security.QuantumMultiSource
