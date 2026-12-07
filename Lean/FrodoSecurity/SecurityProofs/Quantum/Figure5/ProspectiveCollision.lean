import SecurityProofs.Shared.AESMatrix
import SecurityProofs.Quantum.SlotEvaluation
import SecurityProofs.Quantum.JointProgramming

/-! Collision events of the complete prospective Figure 5 tape. Projection
bounds do not assume that the additional digest/body coordinates are
independent, nor that an adaptive issued-slot set is fixed in advance. -/
namespace Frodo.Security.Figure5ProspectiveCollision
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity
open SHAKEMatrix (flat)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 900000

open private SaltCollision.good_iff from SecurityProofs.AppendixC.SaltCollision

variable {I X Y A : Type}

/-- The indicator of a repeated output at distinct indices. -/
def bad (f : I → X) : ℝ := if Function.Injective f then 0 else 1

def collisionMass [Fintype A] (μ : PMF A) (f : A → I → X) : ℝ := mean μ fun a => bad (f a)

private theorem mean_flat [Fintype A] [Nonempty A] (f : A → ℝ) :
    mean (flat A) f = DeferredSampling.mean f := QuantumMultiSource.mean_flat_sum f

private theorem uniform_indicator [Fintype A] [Nonempty A] (E : A → Prop) [DecidablePred E] :
    mean (flat A) (fun a => if E a then (1:ℝ) else 0) =
      ((Finset.univ.filter E).card : ℝ) / Fintype.card A := by
  rw [mean_flat]
  unfold DeferredSampling.mean
  have h : (∑ a : A, if E a then (1:ℝ) else 0) = ∑ _a ∈ Finset.univ.filter E, (1:ℝ) :=
    (Finset.sum_filter (s:=Finset.univ) (p:=E) (f:=fun _ => (1:ℝ))).symm
  rw [h]
  simp

/-- Equality events for distinct coordinates of a full finite uniform tape. -/
theorem uniform_pair [Fintype I] [Fintype X] [Nonempty X] (i j : I) (ne : i ≠ j) :
    mean (flat (I → X)) (fun t => if t i = t j then (1:ℝ) else 0) =
      1 / (Fintype.card X : ℝ) := by
  rw [uniform_indicator]
  apply (div_eq_div_iff (by positivity : (Fintype.card (I → X):ℝ) ≠ 0)
    (by positivity : (Fintype.card X:ℝ) ≠ 0)).mpr
  have h : (((Finset.univ.filter (fun t : I → X => t i = t j)).card : ℝ) * (Fintype.card X : ℝ)) =
      Fintype.card (I → X) := by exact_mod_cast SaltCollision.equal_entries_count I X i j ne
  simpa only [one_mul] using h

private theorem injective_iff_one [Fintype X] {n : ℕ} (f : SaltCollision.Tape 1 n X) :
    Function.Injective f ↔ f ∉ SaltCollision.bad 1 n X := by
  rw [SaltCollision.good_iff]
  constructor
  · intro h u i j e
    exact congrArg Prod.snd (h e)
  · rintro h ⟨u,i⟩ ⟨v,j⟩ e
    obtain rfl : u = v := Subsingleton.elim _ _
    exact congrArg (fun k => (u,k)) (h u e)

/-- Global birthday bound over all indices, including pairs belonging to
separate users when the index is a product. Works at zero slots as well. -/
theorem uniform_collision [Fintype I] [DecidableEq I] [Fintype X] [Nonempty X] :
    collisionMass (flat (I → X)) (fun t => t) ≤
      ((Fintype.card I).choose 2 : ℝ) / (Fintype.card X : ℝ) := by
  let n := Fintype.card I
  let e : I ≃ SaltCollision.Slot 1 n := (Fintype.equivFin I).trans
    { toFun := fun i => (0,i), invFun := Prod.snd, left_inv := fun _ => rfl,
      right_inv := fun ⟨i,j⟩ => Prod.ext (Subsingleton.elim (0:Fin 1) i) rfl }
  let E : (I → X) ≃ SaltCollision.Tape 1 n X := Equiv.arrowCongr e (Equiv.refl X)
  have transition (t : SaltCollision.Tape 1 n X) : Function.Injective (E.symm t) ↔ Function.Injective t := by
    change Function.Injective (t ∘ e) ↔ Function.Injective t
    constructor
    · intro hin a b eq
      have h : (t ∘ e) (e.symm a) = (t ∘ e) (e.symm b) := by simpa only [Function.comp_apply,e.apply_symm_apply]
      exact e.symm.injective (hin h)
    · intro h; exact h.comp e.injective
  have ind (t : SaltCollision.Tape 1 n X) :
      bad (E.symm t) = if t ∈ SaltCollision.bad 1 n X then (1:ℝ) else 0 := by
    have h := (transition t).trans (injective_iff_one t)
    by_cases mem : t ∈ SaltCollision.bad 1 n X
    · have no : ¬ Function.Injective (E.symm t) := fun hi => h.mp hi mem
      simp [bad,no,mem]
    · simp [bad,h.mpr mem,mem]
  have law : collisionMass (flat (I → X)) (fun t => t) = SaltCollision.probability 1 n X := by
    unfold collisionMass
    rw [mean_flat, ← DeferredSampling.mean_reindex E.symm (fun t : I → X => bad t)]
    simp only [ind,←mean_flat]
    rw [uniform_indicator (fun t : SaltCollision.Tape 1 n X => t ∈ SaltCollision.bad 1 n X)]
    unfold SaltCollision.probability
    have ev : Finset.univ.filter (fun t : SaltCollision.Tape 1 n X => t ∈ SaltCollision.bad 1 n X) =
        SaltCollision.bad 1 n X := by ext t; simp
    rw [ev]
  rw [law,SaltCollision.probability_exact]
  simpa only [pow_one,one_mul,AESMatrix.loss] using AESMatrix.birthday (Fintype.card X) n Fintype.card_pos

/-- Dropping coordinates can only make collisions easier to obtain; no
independence premises on coordinates kept or discarded are used here. -/
theorem project_bad (p : X → Y) (f : I → X) : bad f ≤ bad (p ∘ f) := by
  by_cases h : Function.Injective (p ∘ f)
  · have hf : Function.Injective f := fun _ _ eq => h (congrArg p eq)
    simp [bad,h,hf]
  · by_cases hf : Function.Injective f <;> simp [bad,h,hf]

theorem project_collision [Fintype A] (μ : PMF A) (p : X → Y) (f : A → I → X) :
    collisionMass μ f ≤ collisionMass μ (fun a => p ∘ f a) :=
  mean_mono μ fun a _ => project_bad p (f a)

/-- A coordinatewise product projection of the whole uniform tape keeps the
full sequence of retained coordinates uniform, not just each marginal. -/
theorem uniform_projection [Fintype I] [DecidableEq I] [Fintype A] [Nonempty A]
    [Fintype X] [Nonempty X] [Fintype Y] [Nonempty Y]
    (e : A ≃ X × Y) (K : (I → X) → ℝ) :
    mean (flat (I → A)) (fun t => K (fun i => (e (t i)).1)) = mean (flat (I → X)) K := by
  let E : (I → A) ≃ (I → X) × (I → Y) :=
    { toFun := fun t => (fun i => (e (t i)).1, fun i => (e (t i)).2)
      invFun := fun t i => e.symm (t.1 i,t.2 i)
      left_inv := by intro t; funext i; exact e.symm_apply_apply _
      right_inv := by intro t; ext i <;> simp }
  simp only [mean_flat]
  calc
    _ = DeferredSampling.mean (fun t : (I → X) × (I → Y) => K t.1) :=
      DeferredSampling.mean_reindex E _
    _ = _ := by rw [DeferredSampling.mean_prod]; simp

abbrev Slot (u cap : ℕ) := Fin u × Fin cap
abbrev CoreEntry (p : Profile) := (Field p × Salt p) × Pair p
abbrev CoreTape (p : Profile) (u cap : ℕ) := Slot u cap → CoreEntry p

def msgSalt (t : CoreTape p u cap) (i : Slot u cap) : Field p × Salt p := (t i).1

def saltKey (t : CoreTape p u cap) (i : Slot u cap) : Salt p × Field p := ((t i).1.2,(t i).2.2)

private def splitSaltKey (p : Profile) : CoreEntry p ≃ (Salt p × Field p) × (Field p × Seed p) where
  toFun e := ((e.1.2,e.2.2),(e.1.1,e.2.1))
  invFun e := ((e.2.1,e.1.1),(e.2.2,e.1.2))
  left_inv _ := rfl
  right_inv _ := rfl

/-- Both terms have this denominator, even though the coordinates overlap in
salt and the two exceptional events need not be independent. -/
def tapeBudget (p : Profile) (u cap : ℕ) : ℝ :=
  ((u*cap).choose 2 : ℝ) / (Fintype.card (Field p) * (Fintype.card (Salt p) : ℝ))

set_option maxHeartbeats 110000 in
theorem msgSalt_bound (p : Profile) (u cap : ℕ) :
    collisionMass (flat (CoreTape p u cap)) msgSalt ≤ tapeBudget p u cap := by
  have law : collisionMass (flat (CoreTape p u cap)) msgSalt =
      collisionMass (flat (Slot u cap → Field p × Salt p)) (fun t => t) :=
    uniform_projection (I:=Slot u cap) (Equiv.refl (CoreEntry p)) bad
  rw [law]
  simpa only [id,tapeBudget,Slot,Fintype.card_prod,Fintype.card_fin,Nat.cast_mul] using
    (uniform_collision (I:=Slot u cap) (X:=Field p × Salt p))

set_option maxHeartbeats 110000 in
theorem saltKey_bound (p : Profile) (u cap : ℕ) :
    collisionMass (flat (CoreTape p u cap)) saltKey ≤ tapeBudget p u cap := by
  have law : collisionMass (flat (CoreTape p u cap)) saltKey =
      collisionMass (flat (Slot u cap → Salt p × Field p)) (fun t => t) :=
    uniform_projection (I:=Slot u cap) (splitSaltKey p) bad
  rw [law]
  simpa only [id,tapeBudget,Slot,Fintype.card_prod,Fintype.card_fin,Nat.cast_mul,mul_comm (Fintype.card (Salt p) : ℝ)] using
    (uniform_collision (I:=Slot u cap) (X:=Salt p × Field p))

/-- The digest may be a function of the full core tape and all other fixed
inputs. Distinct message/salt coordinates still imply distinct G₂ cells. -/
theorem derive_bound (p : Profile) (u cap : ℕ) (digest : CoreTape p u cap → Slot u cap → Field p) :
    collisionMass (flat (CoreTape p u cap))
      (fun t i => (digest t i,(t i).1.1,(t i).1.2) : CoreTape p u cap → Slot u cap → Derive p) ≤
        tapeBudget p u cap :=
  (project_collision _ (fun x : Derive p => x.2) _).trans (msgSalt_bound p u cap)

/-- The ciphertext body may depend on all inputs, including the whole core
and honest key vector. The bound is on final-address collision, not equality
of salts alone or equality of full ciphertexts alone. -/
theorem final_bound (p : Profile) (u cap : ℕ) (body : CoreTape p u cap → Slot u cap → Body p) :
    collisionMass (flat (CoreTape p u cap))
      (fun t i => (body t i,(t i).1.2,(t i).2.2) : CoreTape p u cap → Slot u cap → Final p) ≤
        tapeBudget p u cap :=
  (project_collision _ (fun x : Final p => x.2) _).trans (saltKey_bound p u cap)

/-- Uniform table outputs at distinct fixed addresses are a complete uniform
function tape on the restricted indices. -/
theorem restrict_uniform [Fintype I] [Fintype X] [Fintype Y] [Nonempty Y] (pk : I ↪ X) (K : (I → Y) → ℝ) :
    mean (flat (X → Y)) (fun g => K (g ∘ pk)) = mean (flat (I → Y)) K := by
  have h := QuantumJointProgramming.mean_program pk (fun (_ : X → Y) z => K z)
  simpa only [const_mean] using h

theorem digest_bound [Fintype I] [Fintype X] [Fintype Y] [Nonempty Y]
    (pk : I → X) (distinct : Function.Injective pk) :
    collisionMass (flat (X → Y)) (fun g => g ∘ pk) ≤
      ((Fintype.card I).choose 2 : ℝ) / (Fintype.card Y : ℝ) := by
  calc
    collisionMass (flat (X → Y)) (fun g => g ∘ pk) = collisionMass (flat (I → Y)) id :=
      restrict_uniform (⟨pk,distinct⟩ : I ↪ X) bad
    _ ≤ _ := uniform_collision

/-- Exact bad-event behavior of a duplicate public key: the digest collision
is certain, not a birthday event of the ROM. -/
theorem duplicate_key [Fintype X] [Fintype Y] [Nonempty Y] (pk : I → X) (dup : ¬Function.Injective pk) :
    collisionMass (flat (X → Y)) (fun g => g ∘ pk) = 1 := by
  unfold collisionMass
  have ne (g : X → Y) : ¬ Function.Injective (g ∘ pk) := fun h => dup (fun _ _ e => h (congrArg g e))
  simp only [bad,ne,ite_false,const_mean]

theorem digest_or_duplicate [Fintype I] [Fintype X] [Fintype Y] [Nonempty Y] (pk : I → X) :
    collisionMass (flat (X → Y)) (fun g => g ∘ pk) ≤
      bad pk + ((Fintype.card I).choose 2 : ℝ) / (Fintype.card Y : ℝ) := by
  by_cases h : Function.Injective pk
  · simpa [bad,h] using digest_bound (Y:=Y) pk h
  · rw [duplicate_key pk h]
    simp only [bad,h,ite_false]
    exact le_add_of_nonneg_right (by positivity)

/-- No distinctness assertion about fixed Gen is implicit. The public key
vector can have any law independent of the uniform digest table. -/
theorem digest_mean_or_duplicate [Fintype I] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype A]
    (μ : PMF A) (keys : A → I → X) :
    mean μ (fun a => collisionMass (flat (X → Y)) (fun g => g ∘ keys a)) ≤
      collisionMass μ keys + ((Fintype.card I).choose 2 : ℝ) / (Fintype.card Y : ℝ) := by
  exact (mean_mono μ (fun a _ => digest_or_duplicate (Y:=Y) (keys a))).trans_eq
    (by rw [mean_add,const_mean]; rfl)

theorem registered_digest_bound (p : Profile) (pk : Fin u → Pub p) (distinct : Function.Injective pk) :
    collisionMass (flat (G₁ p)) (fun g => g ∘ pk) ≤ (u.choose 2 : ℝ) / (Fintype.card (Field p) : ℝ) := by
  simpa only [Fintype.card_fin] using digest_bound (Y:=Field p) pk distinct

theorem registered_digest_or_duplicate (p : Profile) [Fintype A]
    (μ : PMF A) (keys : A → Fin u → Pub p) :
    mean μ (fun a => collisionMass (flat (G₁ p)) (fun g => g ∘ keys a)) ≤
      collisionMass μ keys + (u.choose 2 : ℝ) / (Fintype.card (Field p) : ℝ) := by
  simpa only [Fintype.card_fin] using digest_mean_or_duplicate (Y:=Field p) μ keys

end
end Frodo.Security.Figure5ProspectiveCollision
