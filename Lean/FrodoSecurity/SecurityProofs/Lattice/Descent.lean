import SecurityProofs.Lattice.Walk

/-! Small signed coordinate moves at the boundary of the full BDD ball.
The public initialization tries the unshifted target and both signs on
each axis. At least one start leaves room for every probe in a subsequent
descent. A midpoint update ensures a uniform decrease in squared distance. -/
namespace Frodo.Security.Lattice.BDDDescent
open BDDBasisMetric BDDCovariance
open scoped InnerProductSpace
/-- A concrete total order for scanning finite index types. -/
def ordered (I : Type*) [Fintype I] [Encodable I] : List I :=
  letI : LinearOrder I := LinearOrder.lift' Encodable.encode Encodable.encode_injective
  Finset.univ.sort (· ≤ ·)

@[simp] theorem mem_ordered {I : Type*} [Fintype I] [Encodable I] (i : I) : i ∈ ordered I := by
  simp [ordered]

noncomputable section
abbrev Axis (n : ℕ) := Fin n × Bool

def gain (n : ℕ) : ℕ := 128*n^2
def h (n : ℕ) (d : ℝ) := d/(gain n:ℝ)
def jump (n : ℕ) (d : ℝ) := d/(2*n)
def signed (u : ℝ) (b : Bool) := if b then u else -u
def shifted (x : E n) (u : ℝ) (i : Axis n) := x+EuclideanSpace.single i.1 (signed u i.2)
def seedPoint (target : E n) (d : ℝ) : Option (Axis n) → E n
  | none => target
  | some i => shifted target (jump n d) i

theorem limits {n : ℕ} (hn : 0<n) {d : ℝ} (hd : 0<d) :
    0<h n d ∧ 128*h n d ≤ d ∧ 32*n*h n d ≤ d := by
  have n1 : (1:ℝ) ≤ n := by exact_mod_cast hn
  have nn : 0 < (n:ℝ) := by exact_mod_cast hn
  have gp : 0 < (gain n:ℝ) := by dsimp [gain]; positivity
  have g1 : (128:ℝ) ≤ gain n := by
    dsimp [gain]; push_cast; nlinarith only [one_le_pow₀ n1 (n:=2)]
  have g2 : (32:ℝ)*n ≤ gain n := by
    dsimp [gain]; push_cast; nlinarith only [mul_le_mul_of_nonneg_right n1 nn.le]
  have eq : (gain n:ℝ)*h n d = d := by unfold h; field_simp
  have pos : 0 < h n d := div_pos hd gp
  exact ⟨pos,(mul_le_mul_of_nonneg_right g1 pos.le).trans_eq eq,(mul_le_mul_of_nonneg_right g2 pos.le).trans_eq eq⟩

private theorem coordinate (x : E n) (hn : 0<n) : ∃ i, ‖x‖ ≤ (n:ℝ)*|x i| := by
  haveI : Nonempty (Fin n) := ⟨⟨0,hn⟩⟩
  obtain ⟨i,_,hi⟩ := Finset.exists_mem_eq_sup' Finset.univ_nonempty (fun i : Fin n => |x i|)
  refine ⟨i,?_⟩
  have big (j : Fin n) : |x j| ≤ |x i| := hi ▸ Finset.le_sup' (fun k => |x k|) (Finset.mem_univ j)
  have ns : (1:ℝ) ≤ n := by exact_mod_cast hn
  have ss : ‖x‖^2 ≤ n*|x i|^2 := by
    rw [PiLp.norm_sq_eq_of_L2]
    calc
      _ ≤ ∑ _ : Fin n, |x i|^2 := Finset.sum_le_sum fun j _ => pow_le_pow_left₀ (abs_nonneg _) (big j) 2
      _ = _ := by simp
  have nn : (n:ℝ)*|x i|^2 ≤ ((n:ℝ)*|x i|)^2 := by
    nlinarith only [mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_right ns (Nat.cast_nonneg n)) (sq_nonneg |x i|)]
  nlinarith only [ss.trans nn,mul_nonneg (Nat.cast_nonneg n) (abs_nonneg (x i)),norm_nonneg x]

private theorem formula (x : E n) (u : ℝ) (i : Axis n) :
    ‖shifted x u i‖^2 = ‖x‖^2+2*(signed u i.2)*x i.1+u^2 := by
  rw [shifted,norm_add_sq_real,PiLp.norm_single,EuclideanSpace.inner_single_right,Real.norm_eq_abs,sq_abs]
  cases i.2 <;> simp [signed] <;> ring

private def toward (x : E n) (i : Fin n) : Axis n := (i,decide (x i ≤ 0))
private theorem toward_eq (x : E n) (i : Fin n) (u : ℝ) :
    ‖shifted x u (toward x i)‖^2 = ‖x‖^2-2*u*|x i|+u^2 := by
  rw [formula]; dsimp [toward,signed]
  by_cases hi : x i ≤ 0
  · simp [hi,abs_of_nonpos hi]
  · simp [hi,abs_of_pos (lt_of_not_ge hi)]; ring

private theorem offset_norm (u : ℝ) (hu : 0 ≤ u) (i : Axis n) :
    ‖(EuclideanSpace.single i.1 (signed u i.2) : E n)‖ = u := by
  cases i.2 <;> simp [signed,abs_of_nonneg hu]

theorem start {n : ℕ} (hn : 0<n) (x : E n) {d : ℝ} (hd : 0<d) (cap : ‖x‖ ≤ d) :
    ∃ s : Option (Axis n), ‖seedPoint x d s‖ ≤ d-2*h n d := by
  have lim := limits hn hd
  by_cases near : ‖x‖ ≤ d/2
  · exact ⟨none,by change ‖x‖ ≤ _; linarith only [near,lim.2.1,lim.1]⟩
  obtain ⟨i,coord⟩ := coordinate x hn
  let u := jump n d
  have npos : 0 < (n:ℝ) := by exact_mod_cast hn
  have up : 0<u := by dsimp [u,jump]; positivity
  have uu : u ≤ |x i| := by
    apply (div_le_iff₀ (by positivity : (0:ℝ) < 2*n)).mpr
    linarith only [coord,lt_of_not_ge near]
  have slack : 4*d*h n d ≤ u^2 := by
    dsimp [h,gain,u,jump]; push_cast
    rw [show 4*d*(d/(128*(n:ℝ)^2))=(d/(2*n))^2/8 by field_simp; ring]
    linarith only [sq_nonneg (d/(2*n))]
  refine ⟨some (toward x i),?_⟩
  change ‖shifted x u (toward x i)‖ ≤ _
  have p : 0 ≤ d-2*h n d := by linarith only [lim.2.1,lim.1]
  have s := toward_eq x i u
  nlinarith only [s,slack,sq_nonneg (h n d),mul_le_mul_of_nonneg_left uu up.le,
    pow_le_pow_left₀ (norm_nonneg x) cap 2,p,norm_nonneg (shifted x u (toward x i))]

def pair (x : E n) (d : ℝ) (i : Axis n) : Bool → E n
  | false => x
  | true => shifted x (2*h n d) i

def move (target : E n) (d : ℝ) (reply : Axis n → Bool) : E n :=
  match (ordered (Axis n)).find? reply with
  | none => target
  | some i => shifted target (h n d) i

theorem move_dist (x : E n) (d : ℝ) (hu : 0 ≤ h n d) (reply : Axis n → Bool) :
    ‖move x d reply‖ ≤ ‖x‖+h n d := by
  unfold move
  split
  · linarith
  · next i _ =>
    exact (norm_add_le x _).trans_eq (congrArg (‖x‖+·) (offset_norm _ hu i)) 

theorem pair_range (x : E n) {d : ℝ} (hd : 0<d) (hn : 0<n)
    (near : ‖x‖ ≤ d-2*h n d) (far : d/8 ≤ ‖x‖) (i : Axis n) (b : Bool) :
    d/16 ≤ ‖pair x d i b‖ ∧ ‖pair x d i b‖ ≤ d := by
  have lim := limits hn hd
  cases b
  · change _ ≤ ‖x‖ ∧ ‖x‖ ≤ _
    constructor <;> linarith only [lim.1,near,far,hd]
  · let y : E n := EuclideanSpace.single i.1 (signed (2*h n d) i.2)
    have p : ‖y‖ = 2*h n d := offset_norm _ (by linarith [lim.1]) i
    have rev : ‖x‖ ≤ ‖x+y‖+‖y‖ := by simpa only [add_sub_cancel_right] using norm_sub_le (x+y) y
    change _ ≤ ‖x+y‖ ∧ ‖x+y‖ ≤ _
    constructor <;> linarith only [p,rev,far,near,lim.2.1,norm_add_le x y]

private theorem log_gap {a b d u : ℝ} (a0 : 0<a) (b0 : 0<b) (_d0 : 0<d) (cap : a ≤ d)
    (diff : 4*u^2 ≤ a^2-b^2) : u^2/d^2 ≤ Real.log (a/b) := by
  have ratio := Real.one_sub_inv_le_log_of_pos (pow_pos (div_pos a0 b0) 2)
  rw [Real.log_pow,←inv_pow,inv_div] at ratio
  have h1 : (4*u^2)/(a^2) ≤ 1-(b/a)^2 := by
    apply (div_le_iff₀ (by positivity : 0<a^2)).mpr
    convert diff using 1; field_simp
  have h2 : (4*u^2)/(d^2) ≤ (4*u^2)/(a^2) :=
    div_le_div_of_nonneg_left (by positivity) (by positivity) (pow_le_pow_left₀ a0.le cap 2)
  have nn := div_nonneg (sq_nonneg u) (sq_nonneg d)
  linarith only [h2.trans (h1.trans ratio),nn,show (4*u^2)/d^2=4*(u^2/d^2) by ring]

theorem progress {n K : ℕ} (hn : 0<n) (x : E n) {d : ℝ} (hd : 0<d)
    (near : ‖x‖ ≤ d-2*h n d) (far : d/8 ≤ ‖x‖) (budget : (gain n)^2 ≤ K)
    (reply : Axis n → Bool) (correct : ∀ i,
      ¬((‖pair x d i false‖ ≤ ‖pair x d i true‖ ∧ reply i = true) ∨
        (1/(K:ℝ) ≤ Real.log (‖pair x d i false‖/‖pair x d i true‖) ∧ reply i = false))) :
    ‖move x d reply‖^2 ≤ ‖x‖^2-(h n d)^2 := by
  have lim := limits hn hd
  have gp : 0<(gain n:ℝ) := by dsimp [gain]; positivity
  have sep : 1/(K:ℝ) ≤ (h n d)^2/d^2 := by
    apply (one_div_le_one_div_of_le (sq_pos_of_pos gp) (by exact_mod_cast budget)).trans_eq
    unfold h; field_simp
  obtain ⟨j,hj⟩ := coordinate x hn
  have nx : 4*h n d ≤ |x j| := by
    apply (le_of_mul_le_mul_left (a:=(n:ℝ)) _ (by exact_mod_cast hn))
    linarith only [lim.2.2,far,hj]
  let i := toward x j
  have signal : 1/(K:ℝ) ≤ Real.log (‖pair x d i false‖/‖pair x d i true‖) := by
    have ran := pair_range x hd hn near far i true
    apply sep.trans (log_gap (by change 0 < ‖x‖; linarith only [far,hd])
      (by linarith only [ran.1,hd]) hd (by change ‖x‖ ≤ d; linarith only [near,lim.1]) ?_)
    change _ ≤ ‖x‖^2-‖shifted x (2*h n d) (toward x j)‖^2
    rw [toward_eq]; nlinarith only [mul_le_mul_of_nonneg_left nx lim.1.le,sq_nonneg (h n d)]
  have yes : reply i = true := by
    cases tag : reply i <;> simp_all only [Bool.false_eq_true,not_false_eq_true,Bool.not_eq_true]
    exact False.elim (correct i (Or.inr ⟨signal,tag⟩))
  unfold move
  split
  · next none_ =>
    exact False.elim ((List.find?_eq_none.mp none_) i (by simp) yes)
  · next k some_ =>
    have win := List.find?_some some_
    have ord : ‖pair x d k true‖ < ‖x‖ := lt_of_not_ge (fun no => correct k (Or.inl ⟨no,win⟩))
    have square := pow_le_pow_left₀ (norm_nonneg _) ord.le 2
    change ‖shifted x (2*h n d) k‖^2 ≤ ‖x‖^2 at square
    rw [formula] at square ⊢
    by_cases e : k.2=true <;> simp [signed,e] at square ⊢ <;> nlinarith only [square]

end
end Frodo.Security.Lattice.BDDDescent
