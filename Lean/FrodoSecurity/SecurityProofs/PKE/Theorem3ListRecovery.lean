import SecurityProofs.PKE.Theorem3DirectBranches
import SecurityProofs.Classical.Figure5.FreshAverage

/-! An eight-column/eight-row bound for the specific IND tester that chooses
a uniform target and checks a bounded list. Only its real-message acceptance
event is moved across the LWE hybrids. -/
namespace Frodo.Security.Theorem3ListRecovery
open Frodo.Algebraic PKE Hybrid Theorem3Direct
open scoped Classical ENNReal
noncomputable section
variable {d n : ℕ} {M X : Type} [Fintype M] [Nonempty M] [DecidableEq M]

/-- Any randomized list computation seeing the public key and the ciphertext
body. Its input does not include the hidden membership target. -/
abbrev Lists (d n : ℕ) (M : Type) := Mat d n n → Mat d n 8 → Body d n → PMF (List M)
abbrev State (d n : ℕ) (M : Type) := Mat d n n × Mat d n 8 × M

def tester (dummy : M) (g : ℕ) (B : Lists d n M) : PKE.Adversary d n M (State d n M) where
  choose a pk := (PMF.uniformOfFintype M).map (fun m => (dummy,m,(a,pk,m)))
  guess state ct := (B state.1 state.2.1 ct).map (fun xs => decide (state.2.2 ∈ xs.take g))

private theorem upper_bind (D : PMF X) (f : X → PMF Bool) (z : ℝ) (h : ∀ x, win (f x) ≤ z) :
    win (D.bind f) ≤ z := by
  have step := Figure5FreshAverage.bind_le_add D f (fun _ => PMF.pure false) true z
    (fun x => by simpa [win,PMF.pure_apply] using h x)
  simpa [win] using step

theorem uniform_count (g : ℕ) (xs : List M) :
    win ((PMF.uniformOfFintype M).map (fun m => decide (m ∈ xs.take g))) =
      ((xs.take g).toFinset.card:ℝ)/Fintype.card M := by
  let S := (xs.take g).toFinset
  have same : Finset.univ.filter (fun m => m ∈ xs.take g) = S := by ext; simp [S]
  have sum : (∑ m : M, if m ∈ xs.take g then (PMF.uniformOfFintype M m) else 0) =
      (S.card:ℝ≥0∞) * (Fintype.card M:ℝ≥0∞)⁻¹ := by
    rw [← Finset.sum_filter,same]
    simp only [PMF.uniformOfFintype_apply,Finset.sum_const,nsmul_eq_mul]
  simp only [win,PMF.map_apply,tsum_fintype,eq_comm (a:=true),decide_eq_true_eq,sum,
    ENNReal.toReal_div,ENNReal.toReal_mul,ENNReal.toReal_natCast,ENNReal.toReal_inv,←div_eq_mul_inv]
  rfl

private theorem uniform_hit (g : ℕ) (xs : List M) :
    win ((PMF.uniformOfFintype M).map (fun m => decide (m ∈ xs.take g))) ≤ (g:ℝ)/Fintype.card M := by
  rw [uniform_count]
  have size : (xs.take g).toFinset.card ≤ g := (List.toFinset_card_le _).trans (List.length_take_le _ _)
  exact div_le_div_of_nonneg_right (by exact_mod_cast size) (by positivity)

/-- An independently sampled target hits any list after truncation with
probability at most g divided by the message-space size. -/
theorem blind_list (g : ℕ) (L : PMF (List M)) :
    win ((PMF.uniformOfFintype M).bind fun m => L.map (fun xs => decide (m ∈ xs.take g))) ≤
      (g:ℝ)/Fintype.card M := by
  change win ((PMF.uniformOfFintype M).bind fun m => L.bind fun xs => PMF.pure (decide (m ∈ xs.take g))) ≤ _
  rw [PMF.bind_comm]
  exact upper_bind L _ _ (uniform_hit g)

/-- The dummy challenge is independent of the target even with genuine Frodo
key columns and ciphertext rows. -/
theorem dummy_le (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M)
    (encode : M → Mat d 8 8) :
    win (real χ (guess (tester dummy g B) encode false)) ≤ (g:ℝ)/Fintype.card M := by
  apply upper_bind; intro a
  apply upper_bind; intro cs
  apply upper_bind; intro rs
  simpa only [guess,tester,PMF.bind_map,Function.comp_def,Bool.false_eq_true,if_false] using
    blind_list g (B a (columns cs) (body rs (encode dummy)))

/-- With uniform ciphertext rows the body masks the chosen target. Holding
the public key fixed still leaves the resulting list independent of it. -/
theorem ideal_le (dummy : M) (g : ℕ) (B : Lists d n M) (encode : M → Mat d 8 8) (b : Bool) :
    win (ideal (guess (tester dummy g B) encode b)) ≤ (g:ℝ)/Fintype.card M := by
  rw [ideal_eq]
  apply upper_bind
  intro X
  simp only [tester,PMF.bind_map,Function.comp_def]
  rw [PMF.bind_comm]
  apply upper_bind
  intro r
  exact blind_list g _

/-- Recovery on an encryption of the target costs one column and one row
test, each with coefficient eight. This bound directly controls success. -/
theorem recovery_bound (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M)
    (encode : M → Mat d 8 8) :
    let F := guess (tester dummy g B) encode true
    win (real χ F) ≤ (g:ℝ)/Fintype.card M + 8*colAdv χ (colTest χ F) + 8*rowAdv χ (rowTest χ F) := by
  let F := guess (tester dummy g B) encode true
  have gap := (abs_le.mp (event_gap χ F)).2
  have base := ideal_le dummy g B encode true
  change win (ideal F) ≤ _ at base
  dsimp only
  change win (real χ F) ≤ _ + _ + _
  linarith

/-- Definition 7 normalization for this list tester. The two distinguishers
test only the real-message branch; g/|M| covers an independent list hit. -/
theorem normalized_list_bound (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M)
    (encode : M → Mat d 8 8) :
    let F := guess (tester dummy g B) encode true
    2*|win (PKE.indCpaGame χ (tester dummy g B) encode)-1/2| ≤
      (g:ℝ)/Fintype.card M + 8*colAdv χ (colTest χ F) + 8*rowAdv χ (rowTest χ F) := by
  dsimp only
  rw [normalized_eq,abs_le]
  let F := guess (tester dummy g B) encode true
  let G := guess (tester dummy g B) encode false
  have yes := recovery_bound χ dummy g B encode
  have no := dummy_le χ dummy g B encode
  have hy : 0 ≤ win (real χ F) := ENNReal.toReal_nonneg
  have hn : 0 ≤ win (real χ G) := ENNReal.toReal_nonneg
  have hc : 0 ≤ colAdv χ (colTest χ F) := abs_nonneg _
  have hr : 0 ≤ rowAdv χ (rowTest χ F) := abs_nonneg _
  change win (real χ F) ≤ _ at yes
  change win (real χ G) ≤ _ at no
  change _ ≤ win (real χ F) - win (real χ G) ∧ win (real χ F) - win (real χ G) ≤ _
  constructor <;> linarith

end
end Frodo.Security.Theorem3ListRecovery
