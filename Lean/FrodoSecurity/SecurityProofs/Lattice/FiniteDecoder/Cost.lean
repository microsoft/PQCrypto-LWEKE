import SecurityProofs.Lattice.FiniteDecoder.Words
import SecurityProofs.Lattice.FiniteDecoder.Scales

/-! Polynomial bit bounds for every branch of the rational decoder,
including malicious or erroneous decisions. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDGridBudget BDDDescent BDDLocalization BDDWalk BDDFullRadius

abbrev VecFits (w : ℕ) (x : RationalPoint n) := ∀ i,Fits w (x i)

theorem shift_fits (x : RationalPoint n) (y : ℚ) (i : Axis n) (hx : VecFits p x) (hy : Fits w y) :
    VecFits (p+w+1) (shiftQ x y i) := by
  intro j; apply (hx j).add
  change Fits w (if j=i.1 then (if i.2 then y else -y) else 0)
  split
  · split <;> first | exact hy | exact hy.neg
  · exact Fits.zero _

theorem seed_fits (W : ℕ) (hw : 8*n+6≤W) (d : ℚ) (hd : Fits W d)
    (x : RationalPoint n) (hx : VecFits W x) (i : Seeds n) : VecFits (4*W) (seedQ x d i) := by
  cases i with
  | none => intro j;exact (hx j).mono (by omega)
  | some i =>
    have u : Fits W (2*(n:ℚ)) := by simpa using Fits.index (show 2*n≤W by omega)
    intro j;exact (shift_fits x _ i hx (hd.div u) j).mono (by omega)

theorem warm_query_fits (W : ℕ) (hw : 8*n+6≤W) (hg : gain n≤W) (d : ℚ) (hd : Fits W d)
    (x : RationalPoint n) (hx : VecFits p x) (i : Axis n) (b : Bool) : VecFits (p+4*W) (pairQ x d i b) := by
  cases b with
  | false => intro j;exact (hx j).mono (by omega)
  | true =>
    have u := hd.div (Fits.index hg)
    have two : Fits W 2 := by simpa using Fits.index (show 2≤W by omega)
    intro j; exact (shift_fits x _ i hx (two.mul u) j).mono (by omega)

private theorem move_fits (W : ℕ) (hw : 8*n+6≤W) (hg : gain n≤W) (d : ℚ) (hd : Fits W d)
    (x : RationalPoint n) (hx : VecFits p x) (reply : Axis n → Bool) : VecFits (p+16*W) (moveQ x d reply) := by
  unfold moveQ;split
  · intro j;exact (hx j).mono (by omega)
  · next i _ => intro j;exact (shift_fits x _ i hx (hd.div (Fits.index hg)) j).mono (by omega)

private theorem radius_fits (hw : 6≤W) (d : ℚ) (hd : Fits W d) (j : ℕ) (hj : j≤W) :
    Fits (3*W) (radiusQ (d/6) j) := by
  have six : Fits W 6 := by simpa using Fits.index hw
  have two : Fits W ((2:ℚ)^j) := by simpa using Fits.nat (Nat.pow_le_pow_right (by decide : 0<2) hj)
  exact ((hd.div six).div two).mono (by omega)

private theorem level_fits (hw : 8*n+6≤W) (R : ℚ) (hr : Fits (3*W) R) (j : Fin (8*n+1)) :
    Fits (9*W) (levelQ n R j) := by
  have h4 : Fits W (4*(n:ℚ)) := by simpa using Fits.index (show 4*n≤W by omega)
  have jj := Fits.index (show j.val≤W by have := j.isLt;omega)
  exact (hr.neg.add (jj.mul (hr.div h4))).mono (by omega)

private theorem estimate_fits (hw : 8*n+6≤W) (R : ℚ) (hr : Fits (3*W) R) (reply : Index n → Bool) :
    VecFits (9*W) (estimateQ n R reply) := by
  intro i
  obtain ⟨j,_,e⟩ := Finset.exists_mem_eq_sup' Finset.univ_nonempty (fun j : Fin (8*n+1) => if reply (i,j) then levelQ n R j else -R)
  unfold estimateQ;rw [e];split
  · exact level_fits hw R hr j
  · exact hr.neg.mono (by omega)

theorem refine_query_fits (hw : 8*n+6≤W) (x : RationalPoint n) (hx : VecFits p x)
    (R : ℚ) (hr : Fits (3*W) R) (ij : Index n) (b : Bool) : VecFits (p+16*W) (probesQ x R ij b) := by
  intro k
  have h4 : Fits W 4 := by simpa using Fits.index (show 4≤W by omega)
  have positive := h4.mul hr
  have negative := h4.neg.mul hr
  have a : Fits (4*W) (if b then -4*R else 4*R) := by
    cases b <;> simp only [Bool.false_eq_true,if_false,if_true] <;> first | exact positive.mono (by omega) | exact negative.mono (by omega)
  have offset := a.sub (level_fits hw R hr ij.2)
  have h : Fits (4*W+9*W+1) (if k=ij.1 then (if b then -4*R else 4*R)-levelQ n R ij.2 else 0) := by
    split <;> first | exact offset | exact Fits.zero _
  exact ((hx k).add h).mono (by omega)

private theorem collect_size {I X : Type*} [Fintype I] (tests : I → PMF Bool) (f : (I→Bool)→X)
    (P : X → Prop) (all : ∀ a,P (f a)) (x : X) (h : x∈(collect tests f).support) : P x := by
  obtain ⟨a,_,rfl⟩ := (PMF.mem_support_map_iff ..).mp h
  exact all a

private theorem walk_size {X : Type*} (P : ℕ→X→Prop) (F : ℕ→X→PMF X) (x : X)
    (h : P 0 x) (L : ℕ) (step : ∀ j<L,∀ y,P j y → ∀ z∈(F j y).support,P (j+1) z) :
    ∀ y∈(walk F x L).support,P L y := by
  induction L with
  | zero => intro y hy;rw [walk,PMF.mem_support_pure_iff] at hy;exact hy ▸ h
  | succ L ih =>
    intro y hy
    obtain ⟨a,ha,hb⟩ := (PMF.mem_support_bind_iff ..).mp hy
    exact step L (by omega) a (ih (fun j hj => step j (by omega)) a ha) y hb

/-- This bound also holds on every prefix of the two walks. -/
theorem path_words (W : ℕ) (hw : 8*n+6≤W) (hg : gain n≤W) (d : ℚ) (hd : Fits W d) (L : ℕ) (hL : L≤W)
    (F : RTest n) (x : RationalPoint n) (hx : VecFits p x) (y : RationalPoint n) (hy : y∈(pathsQ F d L x).support) :
    VecFits (p+(gain n^2+L)*(16*W)) y := by
  obtain ⟨a,ha,hb⟩ := (PMF.mem_support_bind_iff ..).mp hy
  have warmBound : VecFits (p+gain n^2*(16*W)) a := by
    apply walk_size (fun j => VecFits (p+j*(16*W))) _ x (by simpa using hx) _ _ a ha
    intro j _ v hv z hz
    refine collect_size _ _ (VecFits _) (fun replies i => ?_) z hz
    exact (move_fits W hw hg d hd v hv replies i).mono (by rw [Nat.add_mul];omega)
  have done : VecFits ((p+gain n^2*(16*W))+L*(16*W)) y := by
    apply walk_size (fun j => VecFits ((p+gain n^2*(16*W))+j*(16*W))) _ a (by simpa using warmBound) _ _ y hb
    intro j hj v hv z hz
    refine collect_size _ _ (VecFits _) (fun replies i => ?_) z hz
    have R := radius_fits (by omega : 6≤W) d hd j (by omega)
    exact ((hv i).sub (estimate_fits hw _ R replies i)).mono (by rw [Nat.add_mul];omega)
  simpa only [Nat.add_mul,Nat.add_assoc] using done

theorem matrix_words (M : MatQ n) (hm : ∀ i j,Fits w (M i j)) (x : RationalPoint n) (hx : VecFits p x) :
    VecFits (n*(w+p+1)) (mulQ M x) := by
  intro i;simpa only [Fintype.card_fin, mulQ] using! Fits.sum (fun j => M i j*x j) (fun j => (hm i j).mul (hx j))

theorem readout_words (M : Bases n) (hm : ∀ i j,Fits w (M.dgs i j)) (x : RationalPoint n) (hx : VecFits p x) :
    ∀ i, (decodeQ M x i).natAbs ≤ 2^(n*(w+p+1)+1) :=
  fun i => (matrix_words (fun j k => M.dgs k j) (fun j k => hm k j) x hx i).rounded

theorem check_words (M : Bases n) (hm : ∀ i j,Fits w (M.primal i j)) (x : RationalPoint n) (hx : VecFits p x)
    (k : IVec n) (hk : ∀ j,(k j).natAbs≤2^v) :
    Fits (n*((p+n*(w+v+1)+1)*2+1)) (∑ i,(x i-mulQ M.primal (vecQ k) i)^2) := by
  have v := matrix_words M.primal hm (vecQ k) (fun j => Fits.int (hk j))
  simpa only [Fintype.card_fin] using Fits.sum _ (fun i => ((hx i).sub (v i)).pow 2)

theorem width_words (K : ℕ) (i : Fin (count K+1)) (r : ℚ) (hr : Fits w r) :
    Fits ((K^32+K*24+K*64+2)*K^64+w) (multiplier K i*r) := by
  have iv := Fits.index (show i.val≤K^32 by have h := i.isLt;change i.val<K^32+1 at h;omega)
  have k := Fits.index (le_refl K)
  have base := (Fits.one 0).add (iv.div ((k.pow 24).mul (k.pow 64)))
  apply ((base.pow (K^64)).mul hr).mono
  apply Nat.add_le_add_right
  apply Nat.mul_le_mul_right
  omega

/-- One sample drawn from a two-word scalar table. -/
theorem noise_word (H prec order radius b j : ℕ) (w : Fin (2^b)) (u : Fin (2^j)) :
    (BDDFiniteGaussian.sampleCode H prec order radius b j w u).natAbs ≤ 2^(radius+j+1) := by
  let L := Figure5FiniteGaussian.table b radius (BDDFiniteGaussian.lower H prec order)
  have bounded (S : List (ℤ × ℕ)) (v : ℕ) (h : ∀ a∈S,a.1.natAbs≤radius) :
      (Figure5FiniteLookup.pick S v).natAbs ≤ radius := by
    induction S generalizing v with
    | nil => simp [Figure5FiniteLookup.pick]
    | cons a S ih =>
      obtain ⟨z,c⟩ := a
      simp only [Figure5FiniteLookup.pick]
      split
      · exact h (z,c) (by simp)
      · exact ih _ (fun k hk => h k (by simp [hk]))
  have z : (Figure5FiniteGaussian.draw L w).natAbs≤radius := by
    apply bounded
    intro a ha
    change a∈List.ofFn _ at ha
    obtain ⟨i,rfl⟩ := List.mem_ofFn.mp ha
    change ((i.val:ℤ)-radius).natAbs ≤ radius
    rw [←Nat.cast_le (α:=ℤ),Int.natCast_natAbs,abs_le]
    have jj := i.isLt;omega
  have zz := Nat.mul_le_mul_right (2^j) (z.trans (Nat.lt_two_pow_self.le))
  have tt : u.val≤2^(radius+j) := u.isLt.le.trans (Nat.pow_le_pow_right (by decide) (by omega))
  unfold BDDFiniteGaussian.sampleCode
  apply (Int.natAbs_add_le _ _).trans
  simp only [Int.natAbs_mul,Int.natAbs_pow,Int.natAbs_natCast]
  change (Figure5FiniteGaussian.draw L w).natAbs*2^j+u.val ≤ 2^(radius+j+1)
  rw [←pow_add] at zz;rw [pow_succ];omega

theorem noise_law_words (H prec order radius b j : ℕ) (z : ℤ)
    (hz : z∈(BDDFiniteGaussian.coins H prec order radius b j).support) : z.natAbs≤2^(radius+j+1) := by
  obtain ⟨w,_,h⟩ := (PMF.mem_support_bind_iff ..).mp hz
  obtain ⟨u,_,rfl⟩ := (PMF.mem_support_map_iff ..).mp h
  exact noise_word H prec order radius b j w u

def rowPhaseWords (n w : ℕ) :=
  let mat := n*(w+w+1)
  let inner := n*((w+mat+1)+mat+1)
  w+((inner+w)+(w+w+w)+1)

/-- The input word bound w covers the modulus, public coordinate encodings,
the bounded DGS response and scalar-table word. It may be the maximum of
their independently certified bounds. -/
theorem phase_words (q G : ℕ) [NeZero q] (M : Bases n) (x : RationalPoint n) (s : ℚ)
    (mask : BDDActualRows.Row q n) (k : IVec n) (noise : ℤ) (w : ℕ)
    (hq : q≤2^w) (hG : G≤2^w) (hs : Fits w s)
    (hm : ∀ i j,Fits w (M.dgs i j) ∧ Fits w (M.primal i j)) (hx : VecFits w x)
    (hk : ∀ i,(k i).natAbs≤2^w) (hz : noise.natAbs≤2^w) :
    Fits (rowPhaseWords n w) ((q:ℚ)*(rowOffsetQ q M x mask k+s*(noise:ℚ)/G)) := by
  have ma := matrix_words M.dgs (fun i j => (hm i j).1) (vecQ k) (fun i => Fits.int (hk i))
  let t : IVec n := fun j => ((mask j).val:ℤ)
  have mk := matrix_words M.primal (fun i j => (hm i j).2) (vecQ t) (fun i => Fits.int (by
    change (mask i).val ≤ 2^w;exact (ZMod.val_lt _).le.trans hq))
  have dot := Fits.sum _ (fun i => ((hx i).add (mk i)).mul (ma i))
  simp only [Fintype.card_fin] at dot
  exact (Fits.nat hq).mul ((dot.div (Fits.nat hq)).add ((hs.mul (Fits.int hz)).div (Fits.nat hG)))

theorem response_words (q G : ℕ) [NeZero q] (M : Bases n) (x : RationalPoint n) (s : ℚ)
    (mask : BDDActualRows.Row q n) (k : IVec n) (noise : ℤ) (w : ℕ)
    (hq : q≤2^w) (hG : G≤2^w) (hs : Fits w s)
    (hm : ∀ i j,Fits w (M.dgs i j) ∧ Fits w (M.primal i j)) (hx : VecFits w x)
    (hk : ∀ i,(k i).natAbs≤2^w) (hz : noise.natAbs≤2^w) :
    (round ((q:ℚ)*(rowOffsetQ q M x mask k+s*(noise:ℚ)/G))).natAbs ≤ 2^(rowPhaseWords n w+1) :=
  (phase_words q G M x s mask k noise w hq hG hs hm hx hk hz).rounded

theorem peak_bound (K : ℕ) (ω : Transcript K) (b : Bool) :
    peakCount K ω b ≤ (K^24+K^32)*(4*K^84) := by
  have each (i : Fin (count K+1)) : tally K ω b i ≤ samples K := by
    have h : (∑ j : Fin (samples K),if ω ((b,i),j) then 1 else 0) ≤ ∑ _ : Fin (samples K),1 := by
      apply Finset.sum_le_sum;intro j _;split <;> decide
    simpa [tally] using h
  apply Finset.sup'_le;intro j _
  have lo := each j
  have hi := each (Fin.last (count K))
  have gap : natGap (tally K ω b j) (tally K ω b (Fin.last (count K))) ≤ samples K := by
    unfold natGap;split <;> omega
  exact Nat.mul_le_mul (Nat.add_le_add_left (Nat.le_of_lt_succ j.isLt) _) gap

end Frodo.Security.Lattice.BDDApprox
