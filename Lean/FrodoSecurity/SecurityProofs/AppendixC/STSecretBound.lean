import SecurityProofs.AppendixC.STSecret
import SecurityProofs.AppendixC.STEventBudget

/-! First touches of the untagged table are charged against failure for every
user. Once a table entry is good for every key, it remains safe at every revisit. -/
namespace Frodo.Security.STSecret
open Games OracleComp OracleSpec UChallenge CorrectnessBudget USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R : Type} [DecidableEq C] [DecidableEq M] [DecidableEq S]
variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]

abbrev gCost := STEventTrace.hashCost

abbrev pCost := USimulation.pcoCost (ι := Unit)

private def remaining (h : Hist u cap M) := ∑ j, (cap - (h.entries j).length)

private theorem recorded (h : Hist u cap M) (j : Fin u) (m : M) (room : (h.entries j).length < cap) :
    remaining (h.record j m room) + 1 = remaining h := by
  let d := fun i : Fin u => cap - ((h.record j m room).entries i).length
  calc
    _ = ∑ i : Fin u, (d i + if i = j then 1 else 0) := by simp [remaining,d,Finset.sum_add_distrib]
    _ = _ := by
      apply Finset.sum_congr rfl
      intro i _
      by_cases e : i = j
      · subst i; simp [d]; omega
      · simp [d,e]

private def good (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (m : M) (r : R) :=
  ∀ i, P.dec (ks i).2 (P.enc (ks i).1 m r) = some m

private def clean (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (cache : Cache (M × S) R) :=
  ∀ a r, cache () a = some r → good P ks a.1 r

private theorem update (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (cache : Cache (M × S) R) (hc : clean P ks cache) (a : M × S) (r : R)
    (h : good P ks a.1 r) : clean P ks (cache.cacheQuery () a r) := by
  intro b v hv
  by_cases e : b = a
  · subst b; simp at hv; exact hv ▸ h
  · exact hc b v (by simpa [e] using hv)

def rowLoss (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) : ℝ≥0∞ :=
  ∑ i, worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) (ks i)

private theorem first_risk (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (m : M) :
    (∑ r : R, probOutput ($ᵗ R) r * (if good P ks m r then 0 else 1)) ≤ rowLoss P ks := by
  let bad := fun i r => if P.dec (ks i).2 (P.enc (ks i).1 m r) = some m then (0:ℝ≥0∞) else 1
  calc
    _ ≤ ∑ r : R, probOutput ($ᵗ R) r * ∑ i : Fin u, bad i r := by
      apply Finset.sum_le_sum
      intro r _
      apply mul_le_mul_left'
      by_cases g : good P ks m r
      · simp [g]
      · simp only [g,if_false]
        obtain ⟨i,hi⟩ := not_forall.mp g
        simpa [bad,hi] using (Finset.single_le_sum (f:=fun i => bad i r) (fun _ _ => zero_le) (Finset.mem_univ i))
    _ = ∑ i : Fin u, AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks i) m := by
      simp only [Finset.mul_sum,AdaptivePCO.loss,tsum_fintype]
      rw [Finset.sum_comm]
      simp [bad,PMF.uniformOfFintype_apply]
    _ ≤ _ := Finset.sum_le_sum fun i _ => Finset.le_sup (Finset.mem_univ m)

private theorem mix (p : ProbComp X) (f g : X → ProbComp Bool) (e : X → ℝ≥0∞)
    (h : ∀ x, probOutput (f x) true ≤ probOutput (g x) true + e x) :
    probOutput (p >>= f) true ≤ probOutput (p >>= g) true + ∑' x, probOutput p x * e x := by
  simp only [probOutput_bind_eq_tsum, ← ENNReal.tsum_add]
  exact ENNReal.tsum_le_tsum fun x => by rw [← mul_add]; exact mul_le_mul_left' (h x) _

private theorem draw_le (p : ProbComp X) (f g : X → ProbComp Bool) (e : ℝ≥0∞)
    (h : ∀ x, probOutput (f x) true ≤ probOutput (g x) true + e) :
    probOutput (p >>= f) true ≤ probOutput (p >>= g) true + e := by
  apply (mix p f g (fun _ => e) h).trans
  apply add_le_add_right
  rw [ENNReal.tsum_mul_right]
  exact mul_le_of_le_one_left' tsum_probOutput_le_one

private theorem read_le (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (cache : Cache (M × S) R) (hc : clean P ks cache) (a : M × S)
    (f g : R → PublicComp (STCoinReplace.H M S R) Bool) (t q : ℕ) (ht : t+1 ≤ q)
    (k : ∀ (c : Cache (M × S) R) (r : R), clean P ks c → good P ks a.1 r →
      probOutput (close c (f r)) true ≤ probOutput (close c (g r)) true + t * rowLoss P ks) :
    probOutput (close cache (read a >>= f)) true ≤
      probOutput (close cache (read a >>= g)) true + q * rowLoss P ks := by
  have hle {a b : ℕ} (h : a ≤ b) :
      (a:ℝ≥0∞)*rowLoss P ks ≤ b*rowLoss P ks := mul_le_mul_right' (by exact_mod_cast h) _
  cases h : cache () a with
  | some r =>
    simp only [close_hit cache a r h]
    exact (k _ _ hc (hc a r h)).trans (add_le_add_right (hle (by omega)) _)
  | none =>
    simp only [close_miss cache a h]
    let e := fun r => t * rowLoss P ks + (if good P ks a.1 r then (0:ℝ≥0∞) else 1)
    apply (mix _ _ _ e (fun r => ?_)).trans
    · apply add_le_add_right
      simp only [e,mul_add,ENNReal.tsum_add,ENNReal.tsum_mul_right]
      calc
        _ ≤ t * rowLoss P ks + rowLoss P ks := add_le_add
          (mul_le_of_le_one_left' tsum_probOutput_le_one) (by rw [tsum_fintype]; exact first_risk _ _ _)
        _ = (t+1:ℕ) * rowLoss P ks := by push_cast; ring
        _ ≤ _ := hle ht
    · by_cases g0 : good P ks a.1 r
      · simpa [e,g0] using k _ r (update _ _ _ hc a r g0) g0
      · simp only [e,g0,if_false]
        exact probOutput_le_one.trans ((show (1:ℝ≥0∞) ≤ t*rowLoss P ks + 1 from le_add_self).trans le_add_self)


private theorem play_le (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (A : OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (g p : ℕ) (hg : Within gCost A g) (hp : Within pCost A p)
    (h : Hist u cap M) (cache : Cache (M × S) R) (hc : clean P ks cache) (x y : Bool) :
    probOutput (close cache (play P x ks A h)) true ≤
      probOutput (close cache (play P y ks A h)) true + (g+p+remaining h : ℕ) * rowLoss P ks := by
  induction A using OracleComp.inductionOn generalizing g p h cache with
  | pure v => exact le_self_add
  | failure => exact le_self_add
  | query_bind i z k ih =>
    obtain ⟨cg,kg⟩ := hg
    obtain ⟨cp,kp⟩ := hp
    rcases i with (n|⟨⟩)| (⟨⟩|⟨⟩)
    · change probOutput (close cache ((liftM (liftM (query (spec:=unifSpec) n z) : ProbComp _)) >>= _)) true ≤
        probOutput (close cache ((liftM (liftM (query (spec:=unifSpec) n z) : ProbComp _)) >>= _)) true + _
      rw [close_draw,close_draw]
      apply draw_le
      intro b
      exact ih b g p (kg _) (kp _) h cache hc
    · change probOutput (close cache (read z >>= _)) true ≤ probOutput (close cache (read z >>= _)) true + _
      apply read_le P ks cache hc z _ _ ((g-1)+p+remaining h)
      · change 1 ≤ g at cg; omega
      · intro c r ok _
        exact ih r (g-1) p (kg r) (kp r) h c ok
    · change probOutput (close cache (if hh : (h.entries z).length < cap then _ else failure)) true ≤
        probOutput (close cache (if hh : (h.entries z).length < cap then _ else failure)) true + _
      by_cases room : (h.entries z).length < cap
      · simp only [dif_pos room,close_draw]
        apply draw_le
        intro m
        apply draw_le
        intro s
        apply read_le P ks cache hc (m,s) _ _ (g+p+remaining (h.record z m room))
        · have := recorded h z m room; omega
        · intro c r ok _
          exact ih _ g p (kg _) (kp _) _ c ok
      · simp [room]
    · obtain ⟨j,m,ct,s⟩ := z
      change probOutput (close cache (read (m,s) >>= _)) true ≤ probOutput (close cache (read (m,s) >>= _)) true + _
      apply read_le P ks cache hc (m,s) _ _ (g+(p-1)+remaining h)
      · change 1 ≤ p at cp; omega
      · intro c r ok goodr
        have same : (decide (ct = P.enc (ks j).1 m r) && (!x || decide (P.dec (ks j).2 ct = some m))) =
            (decide (ct = P.enc (ks j).1 m r) && (!y || decide (P.dec (ks j).2 ct = some m))) := by
          by_cases e : ct = P.enc (ks j).1 m r
          · simp [e,goodr j]
          · simp [e]
        dsimp only
        rw [same]
        exact ih _ g (p-1) (kg _) (kp _) h c ok


variable [Fintype PK] [Fintype SK]

/-- The PMF given by the actual total key-generation program. -/
def keyLaw (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) : PMF (PK × SK) :=
  PMF.ofFintype (probOutput P.keygen) (by rw [← tsum_fintype (L := SummationFilter.unconditional _)]; exact tsum_probOutput_eq_one _ total)

/-- Expected worst-message decryption failure for one generated key. -/
def oneKeyFailure (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) : ℝ≥0∞ :=
  CorrectnessBudget.mean (keyLaw P total) (worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)))

private def keyDraw (d : ProbComp X) : (u : ℕ) → ProbComp (Fin u → X)
  | 0 => pure Fin.elim0
  | u+1 => do
    let x ← d
    let xs ← keyDraw d u
    return Fin.cases x xs

private theorem lift_keys {I : Type} {O : OracleSpec I} (d : ProbComp (PK × SK)) (u : ℕ) :
    drawKeys (H:=O) (liftM d) u = liftM (keyDraw d u) := by
  induction u with
  | zero => simp [keyDraw,drawKeys]
  | succ u ih =>
    simp only [keyDraw,drawKeys,ih]
    change _ = OracleComp.liftComp (_ >>= _) _
    simp only [OracleComp.liftComp_bind,OracleComp.liftComp_pure]
    rfl

private theorem key_prob (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) (ks : Fin u → PK × SK) :
    probOutput (keyDraw P.keygen u) ks = sampleKeys (keyLaw P total) u ks := by
  induction u with
  | zero => simp [keyDraw,sampleKeys,PMF.pure_apply,probOutput_pure,eq_comm]
  | succ u ih =>
    simp only [keyDraw, sampleKeys, probOutput_bind_eq_tsum, probOutput_pure, PMF.bind_apply,
      PMF.map_apply, keyLaw, PMF.ofFintype_apply, mul_ite,mul_one,mul_zero,ih]
    have hc (x : PK × SK) (v : Fin u → PK × SK) :
        (fun i => Fin.cases x v i) = Fin.cons x v := by
      funext i; refine Fin.cases ?_ (fun j => ?_) i <;> simp
    simp only [hc]
    apply tsum_congr
    intro a
    congr 1
    apply tsum_congr
    intro v
    by_cases e : ks = Fin.cons a v <;> simp [e]

private theorem row_mean (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u : ℕ) :
    CorrectnessBudget.mean (sampleKeys (keyLaw P total) u) (rowLoss P) = u * oneKeyFailure P total := by
  let law := sampleKeys (keyLaw P total) u
  let w := worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R))
  have marginal (j : Fin u) : (∑ ks, law ks * w (ks j)) = ∑ z, keyLaw P total z * w z := by
    have m := sampleKeys_marginal (keyLaw P total) j
    change law.map (fun ks => ks j) = _ at m
    conv_rhs => rw [← m]
    simp only [PMF.map_apply,tsum_fintype,Finset.sum_mul]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl
    intro ks _
    simp [ite_mul]
  unfold CorrectnessBudget.mean rowLoss
  change (∑ ks, law ks * ∑ j, w (ks j)) = _
  simp only [Finset.mul_sum]
  rw [Finset.sum_comm]
  simp only [marginal,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul]
  rfl

/-- The extracted one-key parameter agrees with Definition 8 at one user. -/
theorem oneKeyFailure_eq_delta_one (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    oneKeyFailure P total = multiUserFailure (keyLaw P total)
      (AdaptivePCO.loss P (PMF.uniformOfFintype R)) 1 := by
  have h := row_mean P total 1
  rw [Nat.cast_one,one_mul] at h
  rw [← h]
  unfold multiUserFailure CorrectnessBudget.mean rowLoss
  apply Finset.sum_congr rfl
  intro ks _
  simp only [show (Finset.univ : Finset (Fin 1)) = {0} by decide, Finset.sup_singleton,Finset.sum_singleton]

/-- Replacing Figure 6's secret check by its public candidate check charges
every fresh untagged G entry for every key. Key generation is averaged before
the loss is reported. The attacker may choose the receiving key adaptively. -/
theorem game_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap g p : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (hg : ∀ pub, Within gCost (A pub) g) (hp : ∀ pub, Within pCost (A pub) p) (x y : Bool) :
    probOutput (runROM (game P x u cap A)) true ≤ probOutput (runROM (game P y u cap A)) true +
      (g+p+u*cap:ℕ) * u * oneKeyFailure P total := by
  change probOutput (close ∅ (game P x u cap A)) true ≤ probOutput (close ∅ (game P y u cap A)) true + _
  simp only [game,lift_keys,close_draw]
  let n := g+p+u*cap
  apply (mix _ _ _ (fun ks => (n:ℝ≥0∞) * rowLoss P ks) (fun ks => ?_)).trans_eq
  · congr 1
    rw [tsum_fintype]
    simp only [key_prob P total]
    calc
      _ = n * CorrectnessBudget.mean (sampleKeys (keyLaw P total) u) (rowLoss P) := by
        unfold CorrectnessBudget.mean
        rw [Finset.mul_sum]
        exact Finset.sum_congr rfl (fun _ _ => by ring)
      _ = _ := by rw [row_mean]; ring
  · simpa [n,remaining,Hist.empty] using
      play_le P ks _ g p (hg _) (hp _) (cap:=cap) Hist.empty ∅ (by simp [clean]) x y


theorem oneKeyFailure_le_one (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    oneKeyFailure P total ≤ 1 := by
  let χ := PMF.uniformOfFintype R
  have per (k : PK × SK) : worstMessage (AdaptivePCO.loss P χ) k ≤ 1 := by
    apply Finset.sup_le
    intro m _
    calc
      _ ≤ ∑' r, χ r := ENNReal.tsum_le_tsum (fun r => by split <;> simp)
      _ = 1 := χ.tsum_coe
  calc
    _ ≤ ∑ k, keyLaw P total k := Finset.sum_le_sum (fun k _ => mul_le_of_le_one_right' (per k))
    _ = 1 := by rw [← tsum_fintype (L := SummationFilter.unconditional _)]; exact (keyLaw P total).tsum_coe

theorem game_le_real (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap g p : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (hg : ∀ pub, Within gCost (A pub) g) (hp : ∀ pub, Within pCost (A pub) p) (x y : Bool) :
    Games.searchAdvantage (runROM (game P x u cap A)) ≤ Games.searchAdvantage (runROM (game P y u cap A)) +
      (g+p+u*cap:ℕ) * (u:ℝ) * (oneKeyFailure P total).toReal := by
  have fin := ne_top_of_le_ne_top ENNReal.one_ne_top (oneKeyFailure_le_one P total)
  have h := game_le P total u cap g p A hg hp x y
  have fin' : ((g+p+u*cap : ℕ):ℝ≥0∞) * u * oneKeyFailure P total ≠ ⊤ := by finiteness
  simpa only [Games.searchAdvantage,ENNReal.toReal_add probOutput_ne_top fin',ENNReal.toReal_mul,
    ENNReal.toReal_natCast] using (ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,fin'⟩) h)


private theorem play_no_checks (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (A : OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) (hp : Within pCost A 0)
    (h : Hist u cap M) (x y : Bool) : play P x ks A h = play P y ks A h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure => rfl
  | failure => rfl
  | query_bind i z k ih =>
    obtain ⟨cp,kp⟩ := hp
    rcases i with i | (⟨⟩|⟨⟩)
    · change (_ >>= _) = (_ >>= _)
      congr 1
      funext t
      exact ih t (kp t) h
    · change (if hh : (h.entries z).length < cap then _ else failure) =
        (if hh : (h.entries z).length < cap then _ else failure)
      split
      · congr 1; funext m; congr 1; funext s; congr 1; funext r
        exact ih _ (kp _) _
      · rfl
    · exact False.elim (by exact (by decide : ¬ 1 ≤ 0) cp)

/-- No plaintext-check calls means that turning the secret check on or off
preserves the entire open program, even for imperfect encryption. -/
theorem game_no_checks (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (hp : ∀ pub, Within pCost (A pub) 0) (x y : Bool) : game P x u cap A = game P y u cap A := by
  unfold game
  congr 1; funext ks
  exact play_no_checks P ks _ (hp _) _ x y

theorem game_le_budget (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap g p : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (hg : ∀ pub, Within gCost (A pub) g) (hp : ∀ pub, Within pCost (A pub) p) (x y : Bool) :
    Games.searchAdvantage (runROM (game P x u cap A)) ≤ Games.searchAdvantage (runROM (game P y u cap A)) +
      (if p = 0 then 0 else (g+p+u*cap:ℕ) * (u:ℝ) * (oneKeyFailure P total).toReal) := by
  by_cases h : p = 0
  · subst p
    simp [game_no_checks P u cap A hp x y]
  · simpa [h] using game_le_real P total u cap g p A hg hp x y

end
end Frodo.Security.STSecret
