import SecurityProofs.AppendixC.UKeySeparation
import SecurityProofs.AppendixC.UJointGame

/-! Risk of a challenge for other decapsulating users, conditional on all keys,
fallback secrets and the public encryption-coin table. -/
namespace Frodo.Security.UKeySeparation
open Games OracleComp OracleSpec DeferredSampling UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K : Type} [DecidableEq C] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [DecidableEq M]

abbrev Keys (u : ℕ) (PK SK M : Type) := Fin u → PK × (SK × PK) × M

def sourceCt (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M)
    (i : Fin u) (m : M) (s : S) := (P.enc (keys i).1 m (G m s),s)

def receive (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M)
    (j : Fin u) (ct : C × S) : M :=
  (STU.checked P G (keys j).2.1.2 (keys j).2.1.1 ct).getD (keys j).2.2

def exposed (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M)
    (i : Fin u) (m : M) (s : S) : Prop :=
  ∃ j, j ≠ i ∧ receive P G keys j (sourceCt P G keys i m s) = m

def keyCollision (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M)
    (i : Fin u) (m : M) (s : S) : Prop :=
  ∃ j, j ≠ i ∧ P.enc (keys i).1 m (G m s) = P.enc (keys j).2.1.2 m (G m s)

def risk (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M) (i : Fin u) : ℝ :=
  mean (fun m => mean (fun s => if exposed P G keys i m s then 1 else 0))

/-- Conditional chance of an encryption collision with another user on the
same fresh message, salt and derived coins. For honestly generated keys the
receiver's stored public key is its published public key. -/
def encryptionRisk (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M) (i : Fin u) : ℝ :=
  mean (fun m => mean (fun s => if keyCollision P G keys i m s then 1 else 0))

theorem risk_nonneg (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M) (i : Fin u) :
    0 ≤ risk P G keys i := by
  unfold risk mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro m _
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro s _; split <;> norm_num

theorem risk_le (P : STU.Base PK SK C M R) (G : M → S → R) (keys : Keys u PK SK M) (i : Fin u) :
    risk P G keys i ≤ encryptionRisk P G keys i + ((u-1 : ℕ) : ℝ)/Fintype.card M := by
  let B := (Finset.univ.erase i).image (fun j => (keys j).2.2)
  let fail := fun m : M => if m ∈ B then (1:ℝ) else 0
  have hfail : mean fail ≤ ((u-1 : ℕ) : ℝ) / Fintype.card M := by
    have sz : B.card ≤ u-1 := (Finset.card_image_le).trans_eq (by simp)
    have av : mean fail = (B.card:ℝ)/Fintype.card M := by simp [mean,fail,← Finset.sum_filter]
    rw [av]; gcongr
  have inc (m : M) (s : S) (e : exposed P G keys i m s) : keyCollision P G keys i m s ∨ m ∈ B := by
    obtain ⟨j,hj,eq⟩ := e
    have same := (same_address_iff P G (keys i).1 (keys j).2.1.2 (keys j).2.1.1 m (keys j).2.2 s).mp
      (Prod.ext eq rfl)
    rcases same with ⟨cc,_⟩ | ⟨_,fb⟩
    · exact Or.inl ⟨j,hj,cc⟩
    · exact Or.inr (fb ▸ Finset.mem_image_of_mem _ (Finset.mem_erase.mpr ⟨hj,Finset.mem_univ _⟩))
  have split (m : M) (s : S) : (if exposed P G keys i m s then (1:ℝ) else 0) ≤
      (if keyCollision P G keys i m s then 1 else 0) + fail m := by
    dsimp only [fail]
    split_ifs <;> norm_num
    exact (inc m s ‹exposed P G keys i m s›).elim ‹¬keyCollision P G keys i m s› ‹m ∉ B›
  have addmean {T : Type} [Fintype T] (f g : T → ℝ) : mean (fun x => f x + g x) = mean f + mean g := by
    simp [mean,Finset.sum_add_distrib,add_div]
  calc
    _ ≤ mean (fun m => mean (fun s => (if keyCollision P G keys i m s then (1:ℝ) else 0) + fail m)) :=
      mean_le _ _ fun m => mean_le _ _ (split m)
    _ = encryptionRisk P G keys i + mean fail := by simp [addmean,encryptionRisk]
    _ ≤ _ := add_le_add_right hfail _

end
end Frodo.Security.UKeySeparation
