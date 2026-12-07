import SecurityProofs.Lattice.FiniteDecoder.Widths

/-! Natural-number score comparisons, and rational target updates for the
public decoder. Every signed coordinate step and every comparison of candidate
lengths is performed on rational or integer inputs. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDDescent BDDLocalization BDDGrid BDDGridBudget

def tally (K : ℕ) (ω : Transcript K) (b : Bool) (i : Fin (count K+1)) : ℕ :=
  ∑ j : Fin (samples K), if ω ((b,i),j) then 1 else 0

def natGap (a b : ℕ) : ℕ := if a≤b then b-a else a-b

private theorem cast_gap (a b : ℕ) : ((natGap a b:ℕ):ℝ)=|(a:ℝ)-b| := by
  by_cases h : a≤b
  · simp only [natGap,if_pos h,Nat.cast_sub h,abs_of_nonpos (sub_nonpos.mpr (Nat.cast_le.mpr h))]; ring
  · have hh := le_of_not_ge h
    simp [natGap,h,Nat.cast_sub hh,abs_of_nonneg (sub_nonneg.mpr (Nat.cast_le.mpr hh))]

def peakCount (K : ℕ) (ω : Transcript K) (b : Bool) : ℕ :=
  Finset.univ.sup' Finset.univ_nonempty fun i : Fin (count K+1) =>
    (K^24+i.val)*natGap (tally K ω b i) (tally K ω b (Fin.last (count K)))

def decisionBit (K : ℕ) (ω : Transcript K) : Bool :=
  decide (100*(K^24*samples K)+K^13*peakCount K ω false < K^13*peakCount K ω true)

private theorem tally_average (K : ℕ) (ω : Transcript K) (b : Bool) (i : Fin (count K+1)) :
    BDDEmpirical.average (samples K) (b,i) {true} ω = (tally K ω b i:ℝ)/(samples K:ℝ) := by
  unfold BDDEmpirical.average tally; push_cast
  congr 1
  apply Finset.sum_congr rfl; intro j _
  cases e : ω ((b,i),j) <;> simp [BDDEmpirical.bit,Set.indicator,e]

private theorem score_scaled (K : ℕ) (kp : 0<K) (ω : Transcript K) (b : Bool) :
    score K ω b * ((K:ℝ)^24 * samples K) = peakCount K ω b := by
  have kk : 0<(K:ℝ) := by exact_mod_cast kp
  have ss : 0<(samples K:ℝ) := by exact_mod_cast (show 0<samples K by dsimp [samples,repeats]; positivity)
  let Z := (K:ℝ)^24*samples K
  have pos : 0≤Z := by dsimp [Z]; positivity
  have one (i : Fin (count K+1)) :
      (1+times (count K) (step K) i)*|BDDEmpirical.average (samples K) (b,i) {true} ω -
        BDDEmpirical.average (samples K) (b,Fin.last (count K)) {true} ω| * Z =
      (((K^24+i.val)*natGap (tally K ω b i) (tally K ω b (Fin.last (count K)))):ℕ) := by
    rw [tally_average,tally_average,←sub_div,abs_div,abs_of_nonneg ss.le]
    simp only [Nat.cast_mul,Nat.cast_add,Nat.cast_pow,Nat.cast_ofNat,cast_gap]
    dsimp [times,step,Z]
    field_simp
  let F := fun i : Fin (count K+1) => (K^24+i.val)*natGap (tally K ω b i) (tally K ω b (Fin.last (count K)))
  apply le_antisymm
  · obtain ⟨i,hi⟩ := attained (count K) (step K)
      (fun i => BDDEmpirical.average (samples K) (b,i) {true} ω)
      (BDDEmpirical.average (samples K) (b,Fin.last (count K)) {true} ω)
    change peak _ _ _ _ * Z ≤ _
    rw [hi,one]; exact_mod_cast Finset.le_sup' F (Finset.mem_univ i)
  · obtain ⟨i,_,hi⟩ := Finset.exists_mem_eq_sup' Finset.univ_nonempty F
    change ((Finset.univ.sup' Finset.univ_nonempty F:ℕ):ℝ) ≤ score K ω b*Z
    rw [hi,←one]
    exact mul_le_mul_of_nonneg_right (value_le _ _ (fun j => BDDEmpirical.average (samples K) (b,j) {true} ω) _ i) pos

theorem decision_correct (K : ℕ) (kp : 0<K) (ω : Transcript K) : decisionBit K ω = pick K ω := by
  apply decide_eq_decide.mpr
  have kk : 0<(K:ℝ) := by exact_mod_cast kp
  have ss : 0<(samples K:ℝ) := by exact_mod_cast (show 0<samples K by dsimp [samples,repeats]; positivity)
  have pos : 0<(K:ℝ)^24*samples K := by positivity
  have nat (a b : ℕ) : (a<b) ↔ ((a:ℝ)<(b:ℝ)) := Nat.cast_lt.symm
  rw [nat]; push_cast
  rw [←score_scaled K kp ω false,←score_scaled K kp ω true]
  unfold coarse
  rw [div_lt_iff₀ (pow_pos kk _)]
  conv_rhs => rw [←mul_lt_mul_iff_of_pos_right pos]
  constructor <;> intro h <;> linarith only [h]

abbrev RationalPoint (n : ℕ) := Fin n → ℚ
noncomputable def point (y : RationalPoint n) : E n := (coords n).symm (fun i => (y i:ℝ))

def shiftQ (x : RationalPoint n) (u : ℚ) (i : Axis n) : RationalPoint n :=
  fun j => x j + if j=i.1 then (if i.2 then u else -u) else 0

theorem shiftQ_correct (x : RationalPoint n) (u : ℚ) (i : Axis n) :
    point (shiftQ x u i)=shifted (point x) (u:ℝ) i := by
  ext j; change ((x j + _ : ℚ):ℝ) = (x j:ℝ) + (EuclideanSpace.single i.1 (signed u i.2):E n) j
  rw [PiLp.single_apply]
  by_cases e : j=i.1 <;> cases b : i.2 <;> simp [e,eq_comm,signed,b]

def pairQ (x : RationalPoint n) (d : ℚ) (i : Axis n) : Bool → RationalPoint n
  | false => x
  | true => shiftQ x (2*(d/(gain n))) i

theorem pairQ_correct (x : RationalPoint n) (d : ℚ) (i : Axis n) (b : Bool) :
    point (pairQ x d i b)=pair (point x) (d:ℝ) i b := by
  cases b <;> simp [pairQ,pair,shiftQ_correct,h]

def radiusQ (d : ℚ) (j : ℕ) := d/2^j
def levelQ (n : ℕ) (R : ℚ) (j : Fin (8*n+1)) := -R+j.val*(R/(4*n))
def probesQ (x : RationalPoint n) (R : ℚ) (ij : Index n) (b : Bool) : RationalPoint n :=
  fun k => x k + if k=ij.1 then (if b then -4*R else 4*R)-levelQ n R ij.2 else 0

theorem probesQ_correct (x : RationalPoint n) (R : ℚ) (ij : Index n) (b : Bool) :
    point (probesQ x R ij b)=probes (point x) (R:ℝ) ij b := by
  ext k;change ((x k+_:ℚ):ℝ)=(x k:ℝ)+(EuclideanSpace.single ij.1 (offset R (level n R ij.2) b):E n) k
  rw [PiLp.single_apply]
  by_cases e : k=ij.1 <;> cases b <;> simp [e,eq_comm,offset,level,levelQ,times,spacing]

end Frodo.Security.Lattice.BDDApprox
