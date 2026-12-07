import SecurityProofs.Shared.Renyi
import Mathlib.Data.Fintype.Sigma
import Mathlib.Data.Fintype.EquivFin

/-! # Frodo noise coordinates in the Rényi experiment

A key expansion supplies the entries of S and E. An encryption expansion supplies
S′, E′ and E″. Fresh simulator expansions, when needed, have their own coordinates.
A repeated request for a previously sampled noise seed is not a fresh expansion.
The theorem concerns independent draws at these slots. Identifying the two eager
tapes with the program's games on either side of an oracle switch is a separate step.
-/
namespace Frodo.Security.SampleBudget
open scoped BigOperators

abbrev KeySlot (n : ℕ) := (Fin n × Fin 8) ⊕ (Fin n × Fin 8)
abbrev EncSlot (n : ℕ) := (Fin 8 × Fin n) ⊕ (Fin 8 × Fin n) ⊕ (Fin 8 × Fin 8)

def keyS (i : Fin n) (j : Fin 8) : KeySlot n := Sum.inl (i,j)
def keyE (i : Fin n) (j : Fin 8) : KeySlot n := Sum.inr (i,j)
def encS' (i : Fin 8) (j : Fin n) : EncSlot n := Sum.inl (i,j)
def encE' (i : Fin 8) (j : Fin n) : EncSlot n := Sum.inr (Sum.inl (i,j))
def encE'' (i j : Fin 8) : EncSlot n := Sum.inr (Sum.inr (i,j))

/-- Each user gets one key and a possibly user-specific number of challenge expansions.
The simulator may also need additional fresh encryption-noise expansions. -/
abbrev Slot (n users : ℕ) (challenges : Fin users → ℕ) (extra : ℕ) :=
  (Fin users × KeySlot n) ⊕
  ((Σ u, Fin (challenges u)) × EncSlot n) ⊕ (Fin extra × EncSlot n)

def userKey (u : Fin users) (slot : KeySlot n) :
    Slot n users challenges extra := Sum.inl (u, slot)

def challengeEnc (u : Fin users) (c : Fin (challenges u)) (slot : EncSlot n) :
    Slot n users challenges extra := Sum.inr (Sum.inl (⟨u,c⟩,slot))

def simulatorEnc (r : Fin extra) (slot : EncSlot n) :
    Slot n users challenges extra := Sum.inr (Sum.inr (r,slot))

def budget (n users : ℕ) (challenges : Fin users → ℕ) (extra : ℕ) : ℕ :=
  users * (16*n) + ((∑ u, challenges u) + extra) * (16*n + 64)

theorem card_key (n : ℕ) : Fintype.card (KeySlot n) = 16*n := by
  simp [KeySlot, Fintype.card_sum, Fintype.card_prod]
  ring

theorem card_enc (n : ℕ) : Fintype.card (EncSlot n) = 16*n + 64 := by
  simp [EncSlot, Fintype.card_sum, Fintype.card_prod]
  ring

theorem card_slots (n users : ℕ) (challenges : Fin users → ℕ) (extra : ℕ) :
    Fintype.card (Slot n users challenges extra) = budget n users challenges extra := by
  simp only [Slot, Fintype.card_sum, Fintype.card_prod, card_key, card_enc,
    Fintype.card_sigma, Fintype.card_fin, budget]
  ring

theorem uniform_budget (n users each extra : ℕ) :
    budget n users (fun _ => each) extra =
      users * (16*n) + (users * each + extra) * (16*n + 64) := by
  simp [budget]

theorem one_trial (n : ℕ) : budget n 1 (fun _ => 1) 0 = 32*n + 64 := by
  rw [uniform_budget]
  ring

theorem profile_counts :
    budget 640 1 (fun _ => 1) 0 = 20544 ∧
    budget 976 1 (fun _ => 1) 0 = 31296 ∧
    budget 1344 1 (fun _ => 1) 0 = 43072 := by
  simp only [one_trial]
  decide

/-- Success when every matrix coordinate is supplied independently with law μ.
The kernel can average over all remaining random choices and can ignore unused slots. -/
noncomputable def acceptance {I X : Type*} [Fintype I] (μ : X → ℝ)
    (win : (I → X) → ℝ) : ℝ := ∑' tape, (∏ i, μ (tape i)) * win tape

private theorem reindex {I X : Type*} [Fintype I] {s : ℕ} (e : Fin s ≃ I)
    (μ : X → ℝ) (win : (I → X) → ℝ) :
    (∑' x, Renyi.tapeMass s μ x * win ((e.arrowCongr (Equiv.refl X)) x)) =
      acceptance μ win := by
  let T := e.arrowCongr (Equiv.refl X)
  unfold acceptance
  rw [← T.tsum_eq (fun tape => (∏ i, μ (tape i)) * win tape)]
  apply tsum_congr
  intro x
  apply congrArg (· * win (T x))
  exact (e.symm.prod_comp (fun i => μ (x i))).symm

/-- Appendix C, Lemma 3 on the actual matrix-entry index type. Both success
probabilities integrate the same conditional acceptance function against their
respective independent noise laws. The exponent charges each fresh coordinate once. -/
theorem substitution {X : Type*} (n users : ℕ) (challenges : Fin users → ℕ) (extra : ℕ)
    (P Q : X → ℝ) (a : ℝ) (ha : 1 < a)
    (hp : ∀ x, 0 ≤ P x) (hq : ∀ x, 0 ≤ Q x)
    (hP : HasSum P 1) (hQ : HasSum Q 1) (hac : ∀ x, Q x = 0 → P x = 0)
    (hm : Summable (fun x => Q x * (P x / Q x) ^ a))
    (win : (Slot n users challenges extra → X) → ℝ)
    (hw : ∀ x, 0 ≤ win x) (hw1 : ∀ x, win x ≤ 1) :
    acceptance P win ≤ (acceptance Q win *
      Real.exp ((budget n users challenges extra : ℝ) * Renyi.fullDivergence P Q a)) ^ (1 - 1/a) := by
  classical
  let s := budget n users challenges extra
  let e : Fin s ≃ Slot n users challenges extra :=
    (Fintype.equivFinOfCardEq (card_slots n users challenges extra)).symm
  let T := e.arrowCongr (Equiv.refl X)
  rw [← reindex e P win, ← reindex e Q win]
  exact Renyi.lemma3 s P Q a ha hp hq hP hQ hac hm (fun x => win (T x))
    (fun x => hw _) (fun x => hw1 _)


end Frodo.Security.SampleBudget
