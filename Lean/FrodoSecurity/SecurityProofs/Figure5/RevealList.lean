import SecurityProofs.Figure5.RevealOW

/-! Direct list recovery from adaptive Figure 5 public G₂ inputs. An ordinary
left-or-right CPA participant knows both of the messages it submits and can
test its random target against the entire decoded list of public queries. -/
namespace Frodo.Security.Figure5RevealList
open OracleComp OracleSpec Games Figure5Public Figure5Split Figure5Reveal DeferredSampling USimulation UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {D R K SS PK SK C M S Z α : Type}
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS] [Fintype M] [Nonempty M] [DecidableEq M]
  [Fintype S] [Nonempty S]

/-- Decode every public G₂ input made by the postchallenge observer. -/
def candidates (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (d : D) (s : S) (p : Post R K SS α) : ProbComp (List M) := do
  let ys ← Figure5Reveal.log p (∅ : Cache D R K SS) []
  return ys.filterMap (parse w decode d s)

/-- Simulate the public observer using only a public key and a base ciphertext. -/
def attack (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (A : PK → Observe C S R K SS) (pk : PK) (ct : C) : ProbComp (List M) := do
  let s ← Games.uniform S
  let z ← $ᵗ SS
  let d ← $ᵗ D
  candidates w decode d s (A pk (ct,s) z)

def test (q : ℕ) (m : M) (ys : List M) : ProbComp Bool :=
  pure (decide (m ∈ ys.take q))

private theorem fixed (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (pk : PK) (d : D) (r : R) (k : K)
    (m : M) (s : S) (q : ℕ) (p : Post R K SS α) (budget : Within gCost p q) :
    probOutput (JointROM.close (initial (w.pk pk) (addr w m s d) d (r,k))
      (embed (watch (addr w m s d) p))) true ≤
      probOutput (candidates w decode d s p >>= test q m) true := by
  apply (fixed_log w pk d r k m s p).trans
  simp only [candidates,bind_assoc,pure_bind,probEvent_eq_tsum_ite,probOutput_bind_eq_tsum]
  apply ENNReal.tsum_le_tsum; intro ys
  by_cases hit : addr w m s d ∈ ys
  · rw [if_pos hit]
    by_cases hs : ys ∈ (Figure5Reveal.log p (∅ : Cache D R K SS) []).support
    · have len : ys.length ≤ q := by simpa using log_length p _ [] q budget ys hs
      have len' := (List.length_filterMap_le (parse w decode d s) ys).trans len
      have hm : m ∈ ys.filterMap (parse w decode d s) := List.mem_filterMap.mpr
        ⟨addr w m s d,hit,parse_addr w decode left d m s⟩
      simp [test,List.take_of_length_le len',hm]
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp hs]
  · simp [hit]

private def point (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (m : M) (A : Observe C S R K SS) (pk : PK)
    (q : ℕ) (s : S) (z : SS) (d : D) (r : R) : ℝ :=
  (probOutput (candidates w decode d s (A (P.encrypt pk m r,s) z) >>= test q m) true).toReal

private theorem given_salt (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (m : M)
    (A : Observe C S R K SS) (pk : PK) (s : S) (q : ℕ) (budget : ∀ ct z, Within gCost (A ct z) q) :
    Pr (runROM (revealAt P w pk m s A)) ≤
      mean (fun z => mean (fun d => mean (point P w decode m A pk q s z d))) := by
  simp only [revealAt,closed_coin,Pr,uniform_then]
  apply mean_le; intro z
  rw [lookup,uniform_then]
  apply mean_le; intro d
  rw [fresh_pair_law (fun r k => JointROM.close (initial (w.pk pk) (addr w m s d) d (r,k))
    (embed (watch (addr w m s d) (A (P.encrypt pk m r,s) z)))) true,uniform_then]
  apply mean_le; intro r
  rw [uniform_then]
  apply (mean_le _ (fun _ : K => point P w decode m A pk q s z d r) _).trans_eq (mean_const _)
  intro k; exact ENNReal.toReal_mono probOutput_ne_top (fixed w decode left pk d r k m s q _ (budget _ _))

private theorem for_pk (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (A : PK → Observe C S R K SS) (pk : PK) (q : ℕ) (budget : ∀ ct z, Within gCost (A pk ct z) q) :
    Pr (revealBranch P w pk (A pk)) ≤ Pr (do
      let m ← Games.uniform M
      let r ← $ᵗ R
      let vs ← attack w decode A pk (P.encrypt pk m r)
      test q m vs) := by
  unfold revealBranch
  simp only [Pr,uniform_mass,uniform_then]
  apply mean_le; intro m
  have h : (fun r => (probOutput (attack w decode A pk (P.encrypt pk m r) >>= test q m) true).toReal) =
      (fun r => mean (fun s => mean (fun z => mean (fun d => point P w decode m (A pk) pk q s z d r)))) := by
    funext r; simp only [attack,bind_assoc,uniform_mass,uniform_then,point]
  rw [h,←swap_four (point P w decode m (A pk) pk q)]
  exact mean_le _ _ fun s => given_salt P w decode left m (A pk) pk s q budget

/-- A query of the exact Figure 5 G₂ input yields list recovery in the
ordinary one-ciphertext experiment, including when the G₂ budget is zero. -/
theorem to_list_recover (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (A : PK → Observe C S R K SS) (q : ℕ) (budget : ∀ pk ct z, Within gCost (A pk ct z) q) :
    Pr (P.keygen >>= fun ks => revealBranch P w ks.1 (A ks.1)) ≤
      searchAdvantage (do
        let ks ← P.keygen
        let m ← Games.uniform M
        let r ← $ᵗ R
        let vs ← attack w decode A ks.1 (P.encrypt ks.1 m r)
        test q m vs) := by
  apply ENNReal.toReal_mono probOutput_ne_top
  simp only [probOutput_bind_eq_tsum]
  apply ENNReal.tsum_le_tsum; intro ks
  apply mul_le_mul_left'
  have h := (ENNReal.toReal_le_toReal probOutput_ne_top probOutput_ne_top).mp
    (for_pk P w decode left A ks.1 q (budget ks.1))
  simpa only [probOutput_bind_eq_tsum] using h

end
end Frodo.Security.Figure5RevealList
