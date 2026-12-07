import SecurityProofs.PKE.Theorem3ListRecovery
import SecurityProofs.PKE.MessagePadding

/-! Pad a truncated list to constant distinct size before the membership
test. The dummy-message experiment and the uniform-row experiment then have
the same baseline. This yields an eight-plus-eight normalized IND bound for
this restricted family of adversaries. -/
namespace Frodo.Security.Theorem3PaddedList
open Frodo.Algebraic PKE Hybrid Theorem3ListRecovery Theorem3Direct
open scoped Classical
noncomputable section
open private Figure5FreshAverage.mass_bind from SecurityProofs.Classical.Figure5.FreshAverage
variable {d n : ℕ} {M X : Type} [Fintype M] [Nonempty M] [DecidableEq M] [MessageIndex M]

def extend (g : ℕ) (B : Lists d n M) : Lists d n M :=
  fun a pk c => (B a pk c).map fun xs => (padList g xs)

private theorem win_bind_const (D : PMF X) (f : X → PMF Bool) (v : ℝ) (h : ∀ x, win (f x) = v) :
    win (D.bind f) = v := by
  have e := Figure5FreshAverage.mass_bind D f true
  have w := (AdaptiveNoise.mass_sum D).mul_right v
  change HasSum (fun s => (D s).toReal * win (f s)) (win (D.bind f)) at e
  simp only [h] at e
  simp only [one_mul,AdaptiveNoise.mass] at w
  exact e.unique w

private theorem blind_exact (g : ℕ) (L : PMF (List M)) :
    win ((PMF.uniformOfFintype M).bind fun m => (L.map (fun xs => (padList g xs))).map
      (fun xs => decide (m ∈ xs.take g))) = (min g (Fintype.card M):ℕ)/ (Fintype.card M:ℝ) := by
  simp only [PMF.map_comp,Function.comp_def]
  change win ((PMF.uniformOfFintype M).bind fun m => L.bind fun xs => PMF.pure _) = _
  rw [PMF.bind_comm]
  apply win_bind_const; intro xs
  change win ((PMF.uniformOfFintype M).map fun m => decide (m ∈ (padList g xs).take g)) = _
  rw [uniform_count,take_pad,← show pad g xs = (padList g xs).toFinset from rfl,(pad_spec g xs).2]

private theorem dummy_exact (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M)
    (encode : M → Mat d 8 8) :
    win (real χ (guess (tester dummy g (extend g B)) encode false)) =
      (min g (Fintype.card M):ℕ) / (Fintype.card M:ℝ) := by
  apply win_bind_const; intro a
  apply win_bind_const; intro cs
  apply win_bind_const; intro rs
  simpa only [guess,tester,extend,PMF.bind_map,Function.comp_def,Bool.false_eq_true,if_false] using
    blind_exact g (B a (columns cs) (body rs (encode dummy)))

private theorem ideal_exact (dummy : M) (g : ℕ) (B : Lists d n M) (encode : M → Mat d 8 8) :
    win (ideal (guess (tester dummy g (extend g B)) encode true)) =
      (min g (Fintype.card M):ℕ) / (Fintype.card M:ℝ) := by
  rw [ideal_eq]
  apply win_bind_const; intro X
  simp only [tester,extend,PMF.bind_map,Function.comp_def]
  rw [PMF.bind_comm]
  apply win_bind_const; intro r
  exact blind_exact g _

private theorem bind_le (D : PMF X) (f q : X → PMF Bool) (h : ∀ x, win (f x) ≤ win (q x)) :
    win (D.bind f) ≤ win (D.bind q) := by
  have z := Figure5FreshAverage.bind_le_add D f q true 0 (fun x => by simpa only [add_zero] using! h x)
  simpa only [add_zero] using! z

/-- Padding dominates the original real-message recovery probability,
including the selection of the particular public key and ciphertext. -/
theorem dominates (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M) (encode : M → Mat d 8 8) :
    win (real χ (guess (tester dummy g B) encode true)) ≤
      win (real χ (guess (tester dummy g (extend g B)) encode true)) := by
  apply bind_le; intro a
  apply bind_le; intro cs
  apply bind_le; intro rs
  simp only [guess,tester,extend,PMF.bind_map,PMF.map_comp,Function.comp_def,if_true]
  apply bind_le; intro m
  apply bind_le; intro xs
  by_cases old : m ∈ xs.take g
  · simp [win,old,contains g xs m old]
  · simp [win,old,PMF.pure_apply]

/-- Definition 7 normalization with coefficient eight for both actual
decision tests. Padding ensures exact cancellation of the list baseline. -/
theorem normalized (χ : PMF (Residue d)) (dummy : M) (g : ℕ) (B : Lists d n M) (encode : M → Mat d 8 8) :
    let A := tester dummy g (extend g B)
    let F := guess A encode true
    2*|win (PKE.indCpaGame χ A encode)-1/2| ≤
      8*colAdv χ (colTest χ F) + 8*rowAdv χ (rowTest χ F) := by
  dsimp only
  rw [normalized_eq,dummy_exact,← ideal_exact dummy g B encode]
  exact event_gap _ _

end
end Frodo.Security.Theorem3PaddedList
