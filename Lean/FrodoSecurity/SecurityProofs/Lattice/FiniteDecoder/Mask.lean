import SecurityProofs.Lattice.FairCoins
import SecurityProofs.Lattice.FiniteDecoder.Program
import SecurityProofs.Lattice.GaussianSampler.Tuned

/-! One fixed binary word supplies the shared uniform mask for any modulus.
Incomplete blocks reject. Every complete block contains each mask once. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDFiniteGaussian BDDGridBudget
open BDDFairCoins (acceptedFiber blockAccepts blockEquiv rowRank)
open scoped ENNReal

abbrev Mask (q n : ℕ) := BDDActualRows.Row q n

def maskRank (q n : ℕ) [NeZero q] : Mask q n ≃ Fin (q^n) :=
  rowRank q n

def splitMask (q n w : ℕ) [NeZero q] : Fin (2^w) ≃
    ((Fin ((2^w)/(q^n)) × Mask q n) ⊕ Fin ((2^w)%(q^n))) :=
  blockEquiv (2^w) (maskRank q n)

def drawMask (q n w : ℕ) [NeZero q] (v : Fin (2^w)) : Option (Mask q n) :=
  match splitMask q n w v with
  | .inl (_,mask) => some mask
  | .inr _ => none

def maskWidth (q n k : ℕ) := bits (q^n)+k

noncomputable section

def keepMask (q n w : ℕ) : ℝ := (((2^w)/(q^n):ℕ):ℝ)*(q^n:ℕ)/(2:ℝ)^w

theorem mask_fiber (q n w : ℕ) [NeZero q] (S : Set (Mask q n)) :
    (uniformLaw (Fin (2^w))).real {v | ∃ a,drawMask q n w v=some a ∧ a∈S} =
    keepMask q n w*(uniformLaw (Mask q n)).real S := by
  classical
  let e := splitMask q n w
  let T := {v | blockAccepts S (e v)}
  have same : {v | ∃ a,drawMask q n w v=some a ∧ a∈S}=T := by
    ext v;cases h : e v with
    | inl a => simp [drawMask,T,←show e=splitMask q n w by rfl,h,blockAccepts]
    | inr a => simp [drawMask,T,←show e=splitMask q n w by rfl,h,blockAccepts]
  let f : T ≃ Fin ((2^w)/(q^n)) × S :=
    (e.subtypeEquiv (p:=fun v => blockAccepts S (e v)) (q:=blockAccepts S) (fun _ => Iff.rfl)).trans
      (acceptedFiber S)
  have card := Fintype.card_congr f
  simp only [Fintype.card_prod,Fintype.card_fin] at card
  have mc := (Fintype.card_congr (maskRank q n)).trans (Fintype.card_fin _)
  have q0 : 0<q := Nat.pos_of_ne_zero (NeZero.ne q)
  have m0 : ((q:ℝ)^n)≠0 := by positivity
  rw [same]
  simp only [measureReal_def,uniformLaw,PMF.toMeasure_uniformOfFintype_apply _ _ (Set.toFinite _).measurableSet,
    ENNReal.toReal_div,ENNReal.toReal_mul,ENNReal.toReal_pow,ENNReal.toReal_ofNat,ENNReal.toReal_natCast,
    Fintype.card_fin,card,mc,Nat.cast_mul,Nat.cast_pow,Nat.cast_ofNat,keepMask]
  field_simp

theorem mask_survival (q n k : ℕ) [NeZero q] :
    0≤keepMask q n (maskWidth q n k) ∧ keepMask q n (maskWidth q n k)≤1 ∧
    1-keepMask q n (maskWidth q n k)≤1/(2:ℝ)^k := by
  let M := q^n
  let w := maskWidth q n k
  let N := 2^w
  have np : 0<(N:ℝ) := by dsimp [N];positivity
  have mp : 0<M := pow_pos (Nat.pos_of_ne_zero (NeZero.ne q)) _
  have rem : N%M ≤ M := (Nat.mod_lt _ mp).le
  have S : (N/M)*M+N%M=N := Nat.div_add_mod' N M
  have rs : ((N/M:ℕ):ℝ)*(M:ℝ)+(N%M:ℕ) = (N:ℝ) := by exact_mod_cast S
  have nn : (N:ℝ)=(2:ℝ)^bits M*(2:ℝ)^k := by dsimp [N,w,maskWidth,M];push_cast;rw [pow_add]
  have m : (M:ℝ) ≤ (2:ℝ)^bits M := by exact_mod_cast (word_space M).le
  have err : (N%M:ℕ)/(N:ℝ) ≤ 1/(2:ℝ)^k := by
    apply (div_le_div_iff₀ np (by positivity)).mpr
    rw [nn,one_mul]
    exact mul_le_mul_of_nonneg_right ((show ((N%M:ℕ):ℝ)≤M by exact_mod_cast rem).trans m) (by positivity)
  change 0≤_ ∧ _ ≤ _ ∧ _ ≤ _
  have keep : keepMask q n w = ((N/M:ℕ):ℝ)*(M:ℝ)/(N:ℝ) := by dsimp [keepMask,N,M];push_cast;rfl
  rw [keep]
  refine ⟨by positivity,(div_le_one np).mpr (by linarith only [rs,Nat.cast_nonneg (α:=ℝ) (N%M)]),?_⟩
  rw [show 1-((N/M:ℕ):ℝ)*(M:ℝ)/(N:ℝ)=(N%M:ℕ)/(N:ℝ) by field_simp;linarith only [rs]]
  exact err

def liftMask (q n w : ℕ) [NeZero q] {X : Type*} (A : Set (Mask q n × X)) : Set (Fin (2^w) × X) :=
  {v | ∃ a, drawMask q n w v.1=some a ∧ (a,v.2)∈A}

theorem mask_event (q n w : ℕ) [NeZero q] {X : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (A : Set (Mask q n × X)) :
    ((uniformLaw (Fin (2^w))).prod μ).real (liftMask q n w A) =
      keepMask q n w*((uniformLaw (Mask q n)).prod μ).real A := by
  have keep : 0≤keepMask q n w := by unfold keepMask;positivity
  have sectionEq (x : X) :
      (uniformLaw (Fin (2^w))) ((fun v => (v,x)) ⁻¹' liftMask q n w A) =
      ENNReal.ofReal (keepMask q n w)*(uniformLaw (Mask q n)) ((fun v => (v,x)) ⁻¹' A) := by
    have eq := congrArg ENNReal.ofReal (mask_fiber q n w ((fun v => (v,x)) ⁻¹' A))
    simpa only [measureReal_def,ENNReal.ofReal_mul keep,ENNReal.ofReal_toReal (measure_ne_top _ _)] using! eq
  rw [measureReal_def,Measure.prod_apply_symm MeasurableSet.of_discrete,measureReal_def,
    Measure.prod_apply_symm MeasurableSet.of_discrete]
  simp only [sectionEq,lintegral_const_mul' _ _ ENNReal.ofReal_ne_top,ENNReal.toReal_mul,ENNReal.toReal_ofReal keep]

end
end Frodo.Security.Lattice.BDDApprox
