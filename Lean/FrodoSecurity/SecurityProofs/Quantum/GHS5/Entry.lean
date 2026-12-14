import SecurityProofs.Quantum.GHS5.Theorem5
import SecurityProofs.Quantum.RewindTheorem

/-! Preparation of the CPA workspace and the change of averaging order
between the presampled multi-user game and the online circuit game. -/
namespace Frodo.Security.GHS5
open QuantumPuncture Rewind Figure5MixtureSecurity SHAKEMatrix
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 360000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000

/-- Complete the target vector to an orthonormal basis whose column z
is the prescribed initial workspace. -/
theorem prepare_exists {Z : Type} [Fintype Z] [DecidableEq Z]
    (z : Z) (v : State Z) (hv : ‖v‖ = 1) :
    ∃ U : Unitary Z, U (EuclideanSpace.single z 1) = v := by
  have h : Orthonormal ℂ (({z} : Set Z).domRestrict (fun _ => v)) := by
    refine ⟨fun _ => hv, ?_⟩
    intro i j ne
    have eq := (Set.mem_singleton_iff.mp i.property).trans (Set.mem_singleton_iff.mp j.property).symm
    exact (ne (Subtype.ext eq)).elim
  obtain ⟨B,hB⟩ := h.exists_orthonormalBasis_extension_of_card_eq (by simp [State])
  exact ⟨B.repr.symm,(B.repr_symm_single z).trans (hB z (Set.mem_singleton z))⟩

private theorem split_mean {I J L T : Type} [Fintype I] [Fintype J] [Fintype L] [Fintype T]
    [Nonempty I] [Nonempty J] [Nonempty L] [Nonempty T] (f : I × J × L → T → ℝ) :
    (mean (flat (I × J × L)) fun a => mean (flat T) (f a)) =
    (mean (flat J) fun j => mean (flat T) fun t =>
      mean (flat (I × L)) fun w => f (w.1,j,w.2) t) := by
  simp only [Public.uniform_mean, Fintype.sum_prod_type, Fintype.card_prod, Nat.cast_mul]
  simp only [←Finset.sum_div]
  have reorder (g : I → J → L → T → ℝ) :
      (∑ i, ∑ j, ∑ l, ∑ t, g i j l t) = ∑ j, ∑ t, ∑ i, ∑ l, g i j l t := by
    rw [Finset.sum_comm]
    refine Finset.sum_congr rfl fun j _ => ?_
    conv_rhs => rw [Finset.sum_comm]
    exact Finset.sum_congr rfl fun i _ => Finset.sum_comm
  rw [reorder (fun i j l t => f (i,j,l) t)]
  simp only [div_eq_mul_inv, mul_inv_rev]
  ring

private theorem mean_diff {I : Type} [Fintype I] (μ : PMF I) (p q : I → ℝ) :
    mean μ (fun i => p i - q i) = mean μ p - mean μ q := by
  simp only [mean,mul_sub,Finset.sum_sub_distrib]

variable {PK SK M R C S K Z W : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K] [Fintype W]
  {enc : PK → M → R → C}

section
attribute [local instance 2000] Classical.typeDecidableEq

private theorem accept_tape {J : Type} [Fintype J]
    (E : Online.Adversary W J S K enc) (μ : PMF (J → PK)) (z : R) (b : Bool) :
    ∀ (f : Fintype (J → PK)) (g : Fintype (Hash PK M C S K × (J → M) × (J → K)))
      (h : Fintype (J → S)),
    E.accept μ z b =
      (letI := f
       letI := g
       letI := h
       mean μ fun pk =>
         mean (flat (Hash PK M C S K × (J → M) × (J → K))) fun w =>
           mean (flat (J → S)) fun salt =>
             (E.controller pk (w.1,w.2.2) b).play pk z false
               (fun j => (w.2.1 j, salt j)) (E.initial pk)) := by
  -- The caller may use specialized decidable equality on challenge slots.
  let F : (Fintype (J → PK)) := inferInstance
  let G : (Fintype (Hash PK M C S K × (J → M) × (J → K))) := inferInstance
  let H : (Fintype (J → S)) := inferInstance
  intro f g h
  have ef : f = F := Subsingleton.elim _ _
  have eg : g = G := Subsingleton.elim _ _
  have eh : h = H := Subsingleton.elim _ _
  subst f g h
  rw [E.accept_eq]
  change mean (Public.law μ (flat (Serial.Coins J PK M C S K))) ((E.game z).value b) = _
  unfold Public.law
  simp only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]
  refine congrArg (mean μ) (funext fun pk => ?_)
  rw [split_mean]
  simp only [Online.Adversary.game, const_mean]
  rfl

end

/-- The public key law repeats each user's key on all of its slots.
The unused encryption coin vector in the analysis game averages out. -/
theorem advantage_eq (B : CPA.Adversary u c PK M R C S K Z)
    (E : Online.Adversary W (Slot u c) S K enc)
    (keys : PMF (Keys u PK SK)) (z : R)
    (same : ∀ (pk : Fin u → PK) (w : Tape u c PK M C S K) (salt : Slot u c → S) (b : Bool),
      cpaTrial enc pk z B w salt b =
        (E.controller (fun j => pk j.1) (w.1,w.2.2) b).play (fun j => pk j.1) z false
          (fun j => (w.2.1 j,salt j)) (E.initial (fun j => pk j.1))) :
    cpa enc keys z B = E.advantage (Public.slotKeys c (keys.map pub)) z := by
  have branch (b : Bool) :
      (expectation keys fun ks w salt => cpaTrial enc (pub ks) z B w salt b) =
      E.accept (Public.slotKeys c (keys.map pub)) z b := by
    rw [accept_tape E _ z b inferInstance inferInstance inferInstance]
    simp only [expectation, Public.slotKeys, PMF.map, Figure5QuantumCPA.mean_bind,
      Figure5QuantumCPA.mean_pure, Function.comp_apply, same]
  unfold cpa Online.Adversary.advantage
  rw [← branch true, ← branch false]
  simp only [expectation, mean_diff]

end
end Frodo.Security.GHS5
