import SecurityProofs.Figure5.ExpansionAtom
import SecurityProofs.Figure5.ExpansionLaw

/-! A table is exceptional if two distinct seeds produce the same first
ciphertext block for some public matrix seed. The event covers all
receivers simultaneously, independent of their adaptivity. -/
namespace Frodo.Security.Figure5ExpansionAtom
open Frodo Ietf AdaptiveNoise Figure5Expansion FailureLaw Figure5Profile
open scoped Classical ENNReal BigOperators
noncomputable section
set_option maxHeartbeats 1200000

def blockAt (p : KEM.Profile) (base : Primitives) (T : Table p) (a : Bytes 16) (r : Seed p) : Mat p :=
  firstBytes p (AlgebraicIetf.ofWords (Gen p base a)) (T .enc r)

def Bad (p : KEM.Profile) (base : Primitives) (T : Table p) : Prop :=
  ∃ a : Bytes 16, ∃ r t : Seed p, r ≠ t ∧ blockAt p base T a r = blockAt p base T a t

private theorem equal_mass {B : Type} [DecidableEq B] (law : PMF B) (b : B) :
    (law.map (fun v => decide (b=v))) true = law b := by
  rw [PMF.map_apply,tsum_eq_single b]
  · simp
  · intro x hx; simp [Ne.symm hx]

theorem distinct_collision (p : KEM.Profile) (base : Primitives) (a : Bytes 16) (r t : Seed p) (ne : r ≠ t) :
    (tableLaw p).toOuterMeasure {T | blockAt p base T a r = blockAt p base T a t} ≤
      ((2:ℝ≥0∞)^Spreadness.gamma (SamplerLaw.level p))⁻¹ := by
  let c := firstBytes p (AlgebraicIetf.ofWords (Gen p base a))
  let eq := fun (x y : Row p .enc) => decide (c x = c y)
  have event : (tableLaw p).toOuterMeasure {T | blockAt p base T a r = blockAt p base T a t} =
      ((tableLaw p).map (fun T => eq (T .enc r) (T .enc t))) true := by
    rw [← PMF.toOuterMeasure_apply_singleton,PMF.toOuterMeasure_map_apply]
    apply congrArg _; ext T; simp [eq,blockAt,c]
  rw [event,distinct_rows p .enc .enc r t (fun h => ne (congrArg Prod.snd h)) eq,mix,PMF.bind_apply]
  let rows := SeededEncryption.coins (2*Fintype.card (slots p.n .enc))
  change (∑' x, rows x * (rows.map (eq x)) true) ≤ _
  calc
    _ ≤ ∑' x, rows x * (((2:ℝ≥0∞)^Spreadness.gamma (SamplerLaw.level p))⁻¹) := by
      apply ENNReal.tsum_le_tsum; intro x; apply mul_le_mul_left'
      have same := equal_mass (rows.map c) (c x)
      rw [PMF.map_comp] at same
      exact same.le.trans (fresh_block p _ _)
    _ = _ := by rw [ENNReal.tsum_mul_right,rows.tsum_coe,one_mul]

theorem byte_card (n : ℕ) : Fintype.card (Bytes n) = 2^(8*n) := by
  rw [← Fintype.card_congr (SeededEncryption.bytesEquiv n),Fintype.card_fun,Fintype.card_fin,Fintype.card_fin,pow_mul]
  rfl

def exceptionalBound (p : KEM.Profile) : ℝ :=
  (2:ℝ)^(128+2*(8*p.seedSEBytes)) / (2:ℝ)^Spreadness.gamma (SamplerLaw.level p)

theorem bad_bound (p : KEM.Profile) (base : Primitives) :
    ((tableLaw p).toOuterMeasure {T | Bad p base T}).toReal ≤ exceptionalBound p := by
  let I := Bytes 16 × Seed p × Seed p
  let F := fun (k : I) => {T : Table p | k.2.1 ≠ k.2.2 ∧ blockAt p base T k.1 k.2.1 = blockAt p base T k.1 k.2.2}
  let b := ((2:ℝ≥0∞)^Spreadness.gamma (SamplerLaw.level p))⁻¹
  have cell (k : I) : (tableLaw p).toOuterMeasure (F k) ≤ b := by
    by_cases e : k.2.1 = k.2.2
    · simp [F,e,b]
    · have sub : F k ⊆ {T : Table p | blockAt p base T k.1 k.2.1 = blockAt p base T k.1 k.2.2} :=
        fun _ h => h.2
      exact (MeasureTheory.measure_mono sub).trans (distinct_collision p base k.1 k.2.1 k.2.2 e)
  have unite : {T | Bad p base T} = ⋃ k, F k := by
    ext T
    simp [Bad,F,I]
  have card : Fintype.card I = 2^(128+2*(8*p.seedSEBytes)) := by
    simp only [I,Fintype.card_prod,byte_card,← pow_add]
    congr 1; omega
  have bound : (tableLaw p).toOuterMeasure {T | Bad p base T} ≤ Fintype.card I * b := by
    rw [unite]
    apply (MeasureTheory.measure_iUnion_le F).trans
    rw [tsum_fintype]
    simpa only [Finset.sum_const,Finset.card_univ,nsmul_eq_mul] using (Finset.sum_le_sum (s := Finset.univ) (fun k _ => cell k))
  apply (ENNReal.toReal_mono (by dsimp [b]; finiteness) bound).trans_eq
  unfold exceptionalBound
  rw [ENNReal.toReal_mul,ENNReal.toReal_natCast,card]
  simp [b,div_eq_mul_inv]
end
end Frodo.Security.Figure5ExpansionAtom
