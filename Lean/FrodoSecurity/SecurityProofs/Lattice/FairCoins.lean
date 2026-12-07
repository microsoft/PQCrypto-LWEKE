import SecurityProofs.Lattice.RandomRows

/-! A b-bit randomized solver on the first m rows uses a bounded number
of extra uniform public design rows. An incomplete final block rejects
in both games; the signed advantage is multiplied by exactly its shared
survival probability, which is at least one half for q≥2, n>0. -/
namespace Frodo.Security.Lattice.BDDFairCoins
open MeasureTheory BDDRandomRows BDDBasisMetric BDDCovariance BDDFullRadius BDDDescent
open scoped ENNReal
noncomputable section

abbrev Bits (b : ℕ) := Fin b → Bool
def capacity (q n b : ℕ) := (q^n)^b
def size (b : ℕ) := 2^b

def bitsEquiv (b : ℕ) : Bits b ≃ Fin (size b) :=
  (Equiv.piCongrRight (fun _ => finTwoEquiv.symm)).trans finFunctionFinEquiv

/-- The fixed coordinate order used to rank both public rows and masks. -/
def rowRank (q n : ℕ) [NeZero q] : (Fin n → ZMod q) ≃ Fin (q^n) :=
  (Equiv.piCongrRight (fun _ : Fin n => (ZMod.finEquiv q).symm.toEquiv)).trans finFunctionFinEquiv

def rank (q n b : ℕ) [NeZero q] : Rows q n b ≃ Fin (capacity q n b) :=
  (Equiv.piCongrRight (fun _ : Fin b => rowRank q n)).trans finFunctionFinEquiv

/-- Split a rank into a complete block and its payload, or a trailing incomplete block. -/
def blockEquiv {F : Type*} (N : ℕ) {M : ℕ} (payload : F ≃ Fin M) :
    Fin N ≃ ((Fin (N / M) × F) ⊕ Fin (N % M)) :=
  (finCongr (Nat.div_add_mod' N M).symm).trans (finSumFinEquiv.symm.trans
    ((finProdFinEquiv.symm.trans (Equiv.prodCongr (Equiv.refl _) payload.symm)).sumCongr (Equiv.refl _)))

def blocks (q n b : ℕ) [NeZero q] : Rows q n b ≃
    ((Fin (capacity q n b/size b) × Bits b) ⊕ Fin (capacity q n b%size b)) :=
  (rank q n b).trans (blockEquiv (capacity q n b) (bitsEquiv b))

def blockAccepts {A F Z : Type*} (S : Set F) : (A × F) ⊕ Z → Prop
  | .inl (_,f) => f ∈ S
  | .inr _ => False

def acceptedFiber {A F Z : Type*} (S : Set F) :
    {x : (A × F) ⊕ Z // blockAccepts S x} ≃ A × S where
  toFun
    | ⟨.inl (a,f),hf⟩ => (a,⟨f,hf⟩)
    | ⟨.inr _,no⟩ => False.elim no
  invFun x := ⟨.inl (x.1,x.2.val),x.2.property⟩
  left_inv
    | ⟨.inl (_,_),_⟩ => rfl
    | ⟨.inr _,no⟩ => False.elim no
  right_inv _ := rfl

def survival (q n b : ℕ) : ℝ := ((capacity q n b/size b:ℕ):ℝ)*size b/(capacity q n b)

private theorem nonnegative (q n b : ℕ) : 0 ≤ survival q n b := by unfold survival; positivity

theorem half {q n : ℕ} (hq : 2≤q) (hn : 0<n) (b : ℕ) : 1/2 ≤ survival q n b := by
  let M := capacity q n b
  let B := size b
  have bp : 0 < B := pow_pos (by decide) _
  have base : 2 ≤ q^n := hq.trans (by simpa using Nat.pow_le_pow_right (show 0<q by omega) (show 1≤n by omega))
  have enough : B ≤ M := Nat.pow_le_pow_left base _
  have full : 1 ≤ M/B := (Nat.le_div_iff_mul_le bp).mpr (by simpa using enough)
  have rest : M%B ≤ M/B*B := (Nat.mod_lt _ bp).le.trans (by simpa using Nat.mul_le_mul_right B full)
  have sum : M/B*B+M%B=M := Nat.div_add_mod' M B
  have double : M ≤ 2*(M/B*B) := by omega
  have hr : (0:ℝ) < M := by exact_mod_cast (lt_of_lt_of_le bp enough)
  apply (le_div_iff₀ hr).mpr
  change 1/2*(M:ℝ) ≤ (M/B:ℕ)* (B:ℝ)
  have cast : (M:ℝ) ≤ 2*((M/B:ℕ)*(B:ℝ)) := by exact_mod_cast double
  linarith

/-- For even moduli, including every Frodo modulus, no rank is rejected. -/
theorem all_even (q n b : ℕ) [NeZero q] (even : 2 ∣ q) (hn : 0<n) : survival q n b = 1 := by
  have div : 2 ∣ q^n := even.trans (dvd_pow_self q hn.ne')
  obtain ⟨u,hu⟩ := div
  have full : size b ∣ capacity q n b := ⟨u^b,by unfold capacity size; rw [hu,mul_pow]⟩
  have eq := Nat.div_mul_cancel full
  have qp : 0<q := Nat.pos_of_ne_zero (NeZero.ne q)
  have pos : 0 < (capacity q n b:ℝ) := by unfold capacity; positivity
  unfold survival; rw [←Nat.cast_mul,eq,div_self pos.ne']

private theorem fiber (q n b : ℕ) [NeZero q] (S : Set (Bits b)) :
    (uniformLaw (Rows q n b)).real {u | blockAccepts S (blocks q n b u)} =
      survival q n b * (uniformLaw (Bits b)).real S := by
  classical
  let e := blocks q n b
  let T := {u : Rows q n b | blockAccepts S (e u)}
  let f : T ≃ (Fin (capacity q n b/size b) × S) :=
    (e.subtypeEquiv (p:=fun u => blockAccepts S (e u)) (q:=blockAccepts S) (fun _ => Iff.rfl)).trans
      (acceptedFiber S)
  have card := Fintype.card_congr f
  simp only [Fintype.card_prod,Fintype.card_fin] at card
  have rb : Fintype.card (Rows q n b) = capacity q n b := (Fintype.card_congr (rank q n b)).trans (Fintype.card_fin _)
  have bb : Fintype.card (Bits b) = size b := (Fintype.card_congr (bitsEquiv b)).trans (Fintype.card_fin _)
  have s0 : 0 < (size b:ℝ) := by unfold size; positivity
  change (uniformLaw (Rows q n b)).real T = _
  simp only [measureReal_def,uniformLaw,PMF.toMeasure_uniformOfFintype_apply _ _ (Set.toFinite _).measurableSet,
    ENNReal.toReal_div,ENNReal.toReal_natCast,rb,bb,card,Nat.cast_mul,survival]
  have cancel (x y t z : ℝ) (hz : z≠0) : x*y/t = (x*z/t)*(y/z) := by
    calc _ = (x*y/t)*(z*z⁻¹) := by rw [mul_inv_cancel₀ hz,mul_one]
         _ = _ := by ring
  exact cancel _ _ _ _ s0.ne'

def event (q n b : ℕ) [NeZero q] {X : Type} (T : Set (Bits b × X)) : Set (Rows q n b × X) :=
  {u | blockAccepts {a | (a,u.2) ∈ T} (blocks q n b u.1)}

theorem padded (q n b : ℕ) [NeZero q] {X : Type} [Fintype X] [MeasurableSpace X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (T : Set (Bits b × X)) :
    ((uniformLaw (Rows q n b)).prod μ).real (event q n b T) =
      survival q n b*((uniformLaw (Bits b)).prod μ).real T := by
  have weight := nonnegative q n b
  have sec (x : X) :
      (uniformLaw (Rows q n b)) ((fun u => (u,x)) ⁻¹' event q n b T) =
      ENNReal.ofReal (survival q n b)*(uniformLaw (Bits b)) ((fun u => (u,x)) ⁻¹' T) := by
    change (uniformLaw (Rows q n b)) {u | blockAccepts ((fun v : Bits b => (v,x)) ⁻¹' T) (blocks q n b u)} = _
    have eq := congrArg ENNReal.ofReal (fiber q n b ((fun u => (u,x)) ⁻¹' T))
    simpa only [measureReal_def,ENNReal.ofReal_mul weight,ENNReal.ofReal_toReal (measure_ne_top _ _)] using eq
  rw [measureReal_def,Measure.prod_apply_symm (Set.toFinite _).measurableSet,measureReal_def,
    Measure.prod_apply_symm T.toFinite.measurableSet]
  simp only [sec,lintegral_const_mul' _ _ ENNReal.ofReal_ne_top,ENNReal.toReal_mul,ENNReal.toReal_ofReal weight]

def tester (q n m b : ℕ) [NeZero q] (accept : Set (Bits b × Input q n m (ZMod q))) :=
  split q n m b ⁻¹' event q n b accept

def advantage (q n m b : ℕ) [NeZero q] (α : ℝ) (accept : Set (Bits b × Input q n m (ZMod q))) :=
  ((uniformLaw (Bits b)).prod (signal q n m α)).real accept -
  ((uniformLaw (Bits b)).prod (noise q n m)).real accept

theorem randomized_gap (q n m b : ℕ) [NeZero q] (α : ℝ) (accept : Set (Bits b × Input q n m (ZMod q))) :
    BDDDecision.acceptance q n (m+b) α (tester q n m b accept)-BDDResponse.null q n (m+b) (tester q n m b accept) =
      survival q n b * advantage q n m b α accept := by
  rw [tester,BDDRandomRows.advantage,padded,padded,advantage,mul_sub]

theorem even_gap (q n m b : ℕ) [NeZero q] (even : 2 ∣ q) (hn : 0<n)
    (α : ℝ) (accept : Set (Bits b × Input q n m (ZMod q))) :
    BDDDecision.acceptance q n (m+b) α (tester q n m b accept)-BDDResponse.null q n (m+b) (tester q n m b accept) =
      advantage q n m b α accept := by rw [randomized_gap,all_even q n b even hn,one_mul]

/-- One independent DGS vector is used for every row at every indexed
decision sample, including the b rows that supply the decision tape. -/
theorem gaussian_count (m b K : ℕ) (D : E n ≃L[ℝ] E n) (d : ℝ) :
    Fintype.card (Calls n K (BDDWalk.rounds D (d/6)) × Fin (m+b)) =
      ((2*n+1)*comparisons D d*(2*(K^32+1)*K^84))*(m+b) := by
  rw [Fintype.card_prod,call_count,Fintype.card_fin]

/-- A bounded-random-tape solver on m LWE rows drives the full-radius
BDD decoder. Each call uses m+b sampled rows. The original solver sees
the first m samples and b unbiased bits on retained ranks. -/
theorem randomized_decoder (q n m b K : ℕ) [NeZero q] (hq : 2≤q)
    (accept : Set (Bits b × Input q n m (ZMod q)))
    {C α r ξ ε d sepLength : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (cap : ‖target-freq D z‖ ≤ d) (outer : d ≤ BDDOHCP.radius C α q r)
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : d<sepLength/2)
    (hK : 64 ≤ K) (hm : m+b ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (kw : warmScale q n (m+b) r d ≤ K) (kf : finalScale q (m+b) D r d ≤ K)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K) (axis : 36*n ≤ K)
    (adv : 2/(K:ℝ) ≤ |advantage q n m b α accept|) :
    (outputs q (m+b) K D hr (α/C) d ε (tester q n m b accept) target).real {centers | answer D target d centers ≠ z} ≤
      (comparisons D d:ℝ)/(K:ℝ)^4 := by
  apply full_radius q n (m+b) K (tester q n m b accept) hc ha hr hξ wr he he1 D smooth z target hd cap outer
    separation half hK hm ec kw kf hn budget axis
  rw [randomized_gap,abs_mul,abs_of_nonneg (nonnegative q n b)]
  have bound := mul_le_mul (BDDFairCoins.half hq hn b) adv (by positivity) (nonnegative q n b)
  apply le_trans _ bound
  ring_nf
  exact le_rfl

end
end Frodo.Security.Lattice.BDDFairCoins
