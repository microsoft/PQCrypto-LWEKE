import SecurityProofs.Lattice.PublicDecision
import Mathlib.Algebra.Order.Floor.Ring

/-! The finite log-scale comparison in PRS17 Lemma 4.2. The output statistic
uses only empirical probabilities and its own last observation as baseline.
A horizontal translation increases the peak by a quantitative amount
when the translated trace has a detectable peak. -/
namespace Frodo.Security.Lattice.BDDGrid
noncomputable section
open scoped BigOperators

def times (N : ℕ) (step : ℝ) (i : Fin (N+1)) : ℝ := i.val*step

def horizon (N : ℕ) (step : ℝ) : ℝ := N*step

def peak (N : ℕ) (step : ℝ) (a : Fin (N+1) → ℝ) (b : ℝ) : ℝ :=
  Finset.univ.sup' Finset.univ_nonempty fun i => (1+times N step i)*|a i-b|

def statistic (N : ℕ) (step : ℝ) (a : Fin (N+1) → ℝ) : ℝ := peak N step a (a (Fin.last N))

private theorem bounds {N : ℕ} {h : ℝ} (pos : 0 ≤ h) (i : Fin (N+1)) :
    0 ≤ times N h i ∧ times N h i ≤ horizon N h :=
  ⟨mul_nonneg (Nat.cast_nonneg _) pos, mul_le_mul_of_nonneg_right
    (Nat.cast_le.mpr (Nat.le_of_lt_succ i.isLt)) pos⟩

theorem value_le (N : ℕ) (h : ℝ) (a : Fin (N+1) → ℝ) (b : ℝ) (i : Fin (N+1)) :
    (1+times N h i)*|a i-b| ≤ peak N h a b := Finset.le_sup' (fun j => (1+times N h j)*|a j-b|) (Finset.mem_univ i)

theorem attained (N : ℕ) (h : ℝ) (a : Fin (N+1) → ℝ) (b : ℝ) :
    ∃ i, peak N h a b = (1+times N h i)*|a i-b| := by
  obtain ⟨i,_,hi⟩ := Finset.exists_mem_eq_sup' Finset.univ_nonempty
    (fun i : Fin (N+1) => (1+times N h i)*|a i-b|)
  exact ⟨i,hi⟩

theorem stable {N : ℕ} {h b c e : ℝ} (hh : 0 ≤ h) (a u : Fin (N+1) → ℝ)
    (point : ∀ i, |a i-u i| + |b-c| ≤ e) :
    |peak N h a b - peak N h u c| ≤ (1+horizon N h)*e := by
  have transfer {v w : Fin (N+1) → ℝ} {s t : ℝ} (err : ∀ i, |v i-w i|+|s-t| ≤ e) :
      peak N h v s ≤ peak N h w t+(1+horizon N h)*e := by
    obtain ⟨i,hi⟩ := attained N h v s
    have tri : |v i-s| ≤ |w i-t|+(|v i-w i|+|s-t|) := by
      calc
        _ = |(w i-t) + ((v i-w i) + (t-s))| := by congr 1; ring
        _ ≤ _ := by
          rw [abs_sub_comm s t]
          exact (abs_add_le ..).trans (add_le_add_right (abs_add_le ..) _)
    have wt := bounds hh i
    have en := (add_nonneg (abs_nonneg _) (abs_nonneg _)).trans (err i)
    rw [hi]
    calc
      _ ≤ (1+times N h i)*(|w i-t|+e) :=
        mul_le_mul_of_nonneg_left (tri.trans (add_le_add_right (err i) _)) (by linarith [wt.1])
      _ ≤ _ := by rw [mul_add]; exact add_le_add (value_le ..) (mul_le_mul_of_nonneg_right (by linarith [wt.2]) en)
  apply abs_le.mpr
  exact ⟨by linarith [transfer (v:=u) (w:=a) (s:=c) (t:=b) (by intro i; simpa only [abs_sub_comm (u i) (a i),abs_sub_comm c b] using point i)],
    by linarith [transfer point]⟩

/-- Accuracy of the observable statistic when the tail experiment is close
to its limiting probability and every sampled frequency is accurate. -/
theorem observed {N : ℕ} {h b η τ : ℝ} (hh : 0 ≤ h)
    (a : Fin (N+1) → ℝ) (P : ℝ → ℝ)
    (samples : ∀ i, |a i - P (times N h i)| ≤ η) (tail : |P (horizon N h)-b| ≤ τ) :
    |statistic N h a - peak N h (P ∘ times N h) b| ≤ (1+horizon N h)*(2*η+τ) := by
  apply stable hh
  intro i
  have last := samples (Fin.last N)
  change |a (Fin.last N) - P (horizon N h)| ≤ η at last
  have bound := (abs_sub_le (a (Fin.last N)) (P (horizon N h)) b).trans (add_le_add last tail)
  simpa only [Function.comp_apply, two_mul,add_assoc] using add_le_add (samples i) bound

/-- Round a continuous oracle scale down to a public grid point. -/
theorem previous {N : ℕ} {h t : ℝ} (hh : 0 < h) (ht : 0 ≤ t) (cap : t ≤ horizon N h) :
    ∃ i : Fin (N+1), times N h i ≤ t ∧ t < times N h i + h := by
  let j := ⌊t/h⌋₊
  have hj : j ≤ N := Nat.floor_le_of_le ((div_le_iff₀ hh).mpr cap)
  let i : Fin (N+1) := ⟨j,Nat.lt_succ_of_le hj⟩
  exact ⟨i,(le_div_iff₀ hh).mp (Nat.floor_le (div_nonneg ht hh.le)),by
    have H := (div_lt_iff₀ hh).mp (Nat.lt_floor_add_one (t/h))
    simpa only [add_mul,one_mul,times,i,j] using H⟩

def mesh (N : ℕ) (h L : ℝ) := ((1+horizon N h)*L + 1)*h

theorem off_grid {N : ℕ} {h L t b : ℝ} (hh : 0 < h) (ht : 0 ≤ t) (cap : t ≤ horizon N h)
    (P : ℝ → ℝ) (bounded : |P t-b| ≤ 1) (lip : ∀ x y, |P x-P y| ≤ L*|x-y|) (hL : 0 ≤ L) :
    (1+t)*|P t-b| ≤ peak N h (P ∘ times N h) b+mesh N h L := by
  obtain ⟨i,le,lt⟩ := previous hh ht cap
  let x := times N h i
  have bx := bounds hh.le i
  have u : |P t-P x| ≤ L*h := (lip t x).trans (mul_le_mul_of_nonneg_left
    (by rw [abs_of_nonneg (sub_nonneg.mpr le)]; linarith) hL)
  have tri := (abs_sub_le (P t) (P x) b).trans (add_le_add_left u _)
  have gap : (t-x)*|P t-b| ≤ h := (mul_le_mul_of_nonneg_left bounded (sub_nonneg.mpr le)).trans
    (by rw [mul_one]; linarith)
  have err : (1+x)*(L*h) ≤ (1+horizon N h)*(L*h) :=
    mul_le_mul_of_nonneg_right (add_le_add_right bx.2 _) (mul_nonneg hL hh.le)
  have other := mul_le_mul_of_nonneg_left tri (show 0 ≤ 1+x by change 0 ≤ 1+times N h i; linarith [bx.1])
  have val := value_le N h (P ∘ times N h) b i
  change (1+x)*|P x-b| ≤ _ at val
  unfold mesh
  nlinarith only [val,gap,err,other]

/-- For two candidates a radial response gives a horizontal translation of
the response curves. A positive peak forces a quantitative increase in
the score of the closer candidate. All scales are public and nonnegative. -/
theorem shifted {N : ℕ} {h L s b τ : ℝ} (hh : 0 < h) (hs : 0 ≤ s) (hL : 0 ≤ L)
    (P : ℝ → ℝ) (bounded : ∀ t, |P t-b| ≤ 1) (lip : ∀ x y, |P x-P y| ≤ L*|x-y|)
    (tail : ∀ y, horizon N h < y → |P y-b| ≤ τ) :
    let T := horizon N h
    let far := peak N h (fun i => P (times N h i+s)) b
    let near := peak N h (P ∘ times N h) b
    far ≤ (1+T)*τ ∨ far + s*(far/(1+T)) ≤ near+mesh N h L := by
  intro T far near
  obtain ⟨i,eq⟩ := attained N h (fun i => P (times N h i+s)) b
  let t := times N h i
  have ht := bounds hh.le i
  change far = (1+t)*|P (t+s)-b| at eq
  by_cases cap : t+s ≤ T
  · right
    have val := off_grid hh (add_nonneg ht.1 hs) cap P (bounded _) lip hL
    have pos : 0 < 1+T := by linarith [ht.1,ht.2]
    have ratio : far/(1+T) ≤ |P (t+s)-b| := (div_le_iff₀ pos).mpr (by
      rw [eq,mul_comm |P (t+s)-b|]; exact mul_le_mul_of_nonneg_right (add_le_add_right ht.2 _) (abs_nonneg _))
    have := mul_le_mul_of_nonneg_left ratio hs
    change _ ≤ peak N h (P ∘ times N h) b+mesh N h L
    nlinarith only [eq,this,val]
  · left
    have tr := tail _ (lt_of_not_ge cap)
    exact eq.le.trans (mul_le_mul (add_le_add_right ht.2 _) tr (abs_nonneg _) (by linarith [ht.1,ht.2]))

end
end Frodo.Security.Lattice.BDDGrid
