import SecurityProofs.AppendixC.STU
import SecurityProofs.PKE.NormalFormGame
import SecurityProofs.PKE.Normalization
import SecurityProofs.AppendixC.SaltCollision

/-! Two proof obligations in the modular analysis of SFO′. The prefix lemma
compares full-key and digest-indexed random coin tables restricted to u distinct
public keys. The second result tests the first GHS ST plaintext-checking game
hop with imperfect decryption and no adversarial random-oracle queries. -/
namespace Frodo.Security.TransformAudit
open scoped BigOperators ENNReal
noncomputable section

/-- Honest random coin rows may contain the entire function from
message/salt pairs to coins. Thus a single row includes repeat queries. -/
def rows (p : PMF Row) (n : ℕ) := Hybrid.inds n (fun _ => p)

def byDigest (p : PMF Row) (idAt : Fin u → Fin d) : PMF (Fin u → Row) :=
  (rows p d).map (fun table => table ∘ idAt)

theorem good_prefix (p : PMF Row) (idAt : Fin u → Fin d) (h : Function.Injective idAt) :
    byDigest p idAt = rows p u :=
  NormalGame.inds_select (fun _ => p) ⟨idAt,h⟩

/-- An arbitrary observer can see the prefix values and use the entire
chosen-key coin tables. Prefixes need only be sampled independently of G₂. -/
theorem prefix_gap (p : PMF Row) (ids : PMF (Fin u → Fin d))
    (observe : (Fin u → Fin d) → (Fin u → Row) → PMF Bool) :
    |Hybrid.win (ids.bind fun f => (byDigest p f).bind (observe f)) -
        Hybrid.win (ids.bind fun f => (rows p u).bind (observe f))| ≤
      (ids.toOuterMeasure {f | ¬Function.Injective f}).toReal := by
  classical
  let real := fun f => (byDigest p f).bind (observe f)
  let ideal := fun f => (rows p u).bind (observe f)
  have avg (g : (Fin u → Fin d) → PMF Bool) :
      Hybrid.win (ids.bind g) = ∑ f, (ids f).toReal * Hybrid.win (g f) := by
    rw [Hybrid.win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
    · simp only [ENNReal.toReal_mul, Hybrid.win]
    · intro f _; exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)
  have p01 (g : PMF Bool) : Hybrid.win g ∈ Set.Icc 0 1 :=
    ⟨ENNReal.toReal_nonneg, ENNReal.toReal_le_of_le_ofReal (by norm_num)
      (by simpa using g.coe_le_one true)⟩
  have hdiff (f : Fin u → Fin d) : |Hybrid.win (real f) - Hybrid.win (ideal f)| ≤
      if Function.Injective f then 0 else 1 := by
    by_cases h : Function.Injective f
    · simp [real, ideal, good_prefix _ _ h, h]
    · rw [if_neg h, abs_le]
      exact ⟨by linarith [(p01 (real f)).1, (p01 (ideal f)).2],
        by linarith [(p01 (ideal f)).1, (p01 (real f)).2]⟩
  change |Hybrid.win (ids.bind real) - Hybrid.win (ids.bind ideal)| ≤ _
  rw [avg, avg, ← Finset.sum_sub_distrib]
  apply (Finset.abs_sum_le_sum_abs _ _).trans
  calc
    _ ≤ ∑ f, (ids f).toReal * (if Function.Injective f then 0 else 1) := by
      apply Finset.sum_le_sum
      intro f _
      rw [← mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]
      exact mul_le_mul_of_nonneg_left (hdiff f) ENNReal.toReal_nonneg
    _ = _ := by
      rw [PMF.toOuterMeasure_apply, tsum_fintype, ENNReal.toReal_sum]
      · apply Finset.sum_congr rfl
        intro f _
        by_cases h : Function.Injective f <;> simp [Set.indicator_apply, h]
      · intro f _
        by_cases h : Function.Injective f <;> simp [Set.indicator_apply, h, PMF.apply_ne_top]

/-- At two distinct public keys sharing the same digest, one suffix receives
one shared answer. For actual full-key hashing it receives two independent
answers. This witness distinguishes the two table laws before any PKE is used. -/
theorem collision_separates {p : PMF Bool} {idAt : Fin 2 → Fin d}
    (h : idAt 0 = idAt 1) :
    (byDigest p idAt).map (fun t => decide (t 0 = t 1)) = PMF.pure true := by
  unfold byDigest
  rw [PMF.map_comp]
  simp only [Function.comp_def, h, decide_true, eq_self]
  exact PMF.map_const _ _

private def oneTape {u d : ℕ} : (Fin u → Fin d) ≃ SaltCollision.Tape 1 u (Fin d) where
  toFun f a := f a.2
  invFun t i := t (0,i)
  left_inv _ := rfl
  right_inv t := by funext a; obtain ⟨j,i⟩ := a; exact congrArg (fun k => t (k,i)) (Subsingleton.elim 0 j)

theorem uniform_prefix_risk (u d : ℕ) [NeZero d] :
    ((PMF.uniformOfFintype (Fin u → Fin d)).toOuterMeasure
      {f | ¬Function.Injective f}).toReal ≤ (u.choose 2:ℝ)/d := by
  classical
  let e := oneTape (u:=u) (d:=d)
  let b := SaltCollision.bad 1 u (Fin d)
  let ne := {f : Fin u → Fin d | ¬Function.Injective f}
  have heq (f : Fin u → Fin d) : f ∈ ne ↔ e f ∈ b := by
    change ¬Function.Injective f ↔ e f ∈ SaltCollision.bad 1 u (Fin d)
    rw [SaltCollision.mem_bad]
    constructor
    · contrapose!
      intro no i j eq
      by_contra nij
      rcases lt_or_gt_of_ne nij with less | more
      · exact no 0 i j less eq
      · exact no 0 j i more eq.symm
    · rintro ⟨_,i,j,lt,eq⟩ inj
      exact lt.ne (inj eq)
  have nc : Fintype.card ne = b.card := by
    let se : ne ≃ ↥b :=
      { toFun := fun f => ⟨e f.1,(heq _).mp f.2⟩
        invFun := fun t => ⟨e.symm t.1,(heq _).mpr (by simpa using t.2)⟩
        left_inv := fun f => Subtype.ext (e.symm_apply_apply _)
        right_inv := fun t => Subtype.ext (e.apply_symm_apply _) }
    exact (Fintype.card_congr se).trans (Fintype.card_coe b)
  change ((PMF.uniformOfFintype (Fin u → Fin d)).toOuterMeasure ne).toReal ≤ _
  rw [PMF.toOuterMeasure_uniformOfFintype_apply, ENNReal.toReal_div, ENNReal.toReal_natCast,
    ENNReal.toReal_natCast, nc, Fintype.card_congr e]
  have allpos : (0:ℝ) < Fintype.card (SaltCollision.Tape 1 u (Fin d)) := by exact_mod_cast Fintype.card_pos
  have dpos : (0:ℝ) < d := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne d)
  apply (div_le_div_iff₀ allpos dpos).mpr
  exact_mod_cast (by simpa only [Fintype.card_fin,one_mul] using SaltCollision.bad_count 1 u (Fin d))

namespace FinalHash

/-- At two distinct message labels for the same ciphertext, direct H has
independent entries. Let the observer report whether they agree. -/
def direct : PMF Bool := do
  let h₀ ← PKE.coin
  let h₁ ← PKE.coin
  return h₀ == h₁

/-- For the same ciphertext and distinct G₂ inputs let k₀,k₁ be the independent
one-bit key outputs. The final hash now queries F(ct,k₀), F(ct,k₁). -/
def derived : PMF Bool := do
  let k₀ ← PKE.coin
  let k₁ ← PKE.coin
  let f₀ ← PKE.coin
  let f₁ ← PKE.coin
  return (if k₀ then f₁ else f₀) == (if k₁ then f₁ else f₀)

private theorem fair_mean (T : Bool → PMF Bool) :
    Hybrid.win (PKE.coin.bind T) = (Hybrid.win (T false) + Hybrid.win (T true))/2 := by
  rw [Hybrid.win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp only [PKE.coin, PMF.uniformOfFintype_apply, Fintype.card_bool, Nat.cast_ofNat,
      ENNReal.toReal_mul, ENNReal.toReal_inv, ENNReal.toReal_ofNat, Fintype.sum_bool, Hybrid.win]
    ring
  · intro i _; exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- This is a separation of RO input conventions with fixed query labels.
It makes no hardness assertion about a PKE. -/
theorem distinct_transcripts : Hybrid.win direct = 1/2 ∧ Hybrid.win derived = 3/4 := by
  change Hybrid.win (PKE.coin.bind _) = _ ∧ Hybrid.win (PKE.coin.bind _) = _
  simp only [direct, derived, bind, fair_mean]
  norm_num [Hybrid.win, PMF.pure_apply]

end FinalHash

namespace PlaintextCheck

/-- Honest key generation uses one fair secret bit. Encryption ignores its
coins and transmits the bit. Bad keys flip the underlying decrypted bit. -/
def base : STU.Base Unit Bool Bool Bool Unit where
  keygen := do return ((), ← $ᵗ Bool)
  encrypt _ m _ := m
  decrypt bad c := some (if bad then !c else c)

def G (_m : Bool) (_s : Unit) : Unit := ()

/-- One plaintext-checking query on a known, honestly formed ciphertext. -/
def realPCO (bad : Bool) : Bool := decide (STU.checked base G () bad (false,()) = some false)
def publicPCO : Bool := decide (base.enc () false (G false ()) = false)

/-- A challenge reveals its random bit m, so the search adversary can
make its win bit equal the PCO response by returning m or its complement. -/
def searchWin (pco m : Bool) : Bool := decide ((if pco then m else !m) = m)

def experiment (respond : Bool → Bool) : PMF Bool :=
  PKE.coin.bind fun bad => PKE.coin.map (fun m => searchWin (respond bad) m)

theorem printed_pco_hop_fails :
    Hybrid.win (experiment realPCO) = 1/2 ∧
    Hybrid.win (experiment (fun _ => publicPCO)) = 1 ∧
    (0 : ℝ) * (1/2) < |Hybrid.win (experiment realPCO) -
                         Hybrid.win (experiment (fun _ => publicPCO))| := by
  have h (b m : Bool) : searchWin (realPCO b) m = !b := by cases b <;> cases m <;> decide
  have g (m : Bool) : searchWin publicPCO m = true := by cases m <;> decide
  have er : experiment realPCO = PKE.coin.map (!·) := by
    unfold experiment
    simp only [h]
    change (PKE.coin.bind fun b => PKE.coin.map (Function.const _ (!b))) = _
    simp only [PMF.map_const]
    rfl
  have es : experiment (fun _ => publicPCO) = PMF.pure true := by
    unfold experiment
    simp only [g]
    change (PKE.coin.bind fun _ => PKE.coin.map (Function.const _ true)) = _
    simp [PMF.map_const]
  rw [er, es]
  have mass : Hybrid.win (PKE.coin.map (!·)) = 1/2 := by
    rw [Hybrid.win, PMF.map_apply, tsum_fintype, Fintype.sum_bool]
    norm_num [PKE.coin, PMF.uniformOfFintype_apply]
  rw [mass]
  norm_num [Hybrid.win, PMF.pure_apply]

end PlaintextCheck
end
end Frodo.Security.TransformAudit
