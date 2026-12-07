import SecurityProofs.Figure5.MaskReplay
import SecurityProofs.Figure5.EarlierBound
import SecurityProofs.Figure5.CrossRejectBudget

/-! An independent salt alone bounds an earlier ciphertext replay in the
two-phase transfer, for any underlying encryption scheme. -/
namespace Frodo.Security.Figure5MaskReplay
open Games OracleComp OracleSpec Figure5Game Figure5Mask USimulation
open Figure5Public (Pr)
open STChallenge
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 800000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
    [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
open private Figure5Earlier.closed Figure5Earlier.score Figure5Earlier.bind_limit Figure5Earlier.uniform_score
  Figure5Earlier.score_le_one Figure5Earlier.salt_charge from SecurityProofs.Figure5.EarlierBound

private theorem trace_limit (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (a : OracleComp (Q D R K SS C S) X) (qD : ℕ) (hd : Within (projected Figure5CrossReject.decapsCost) a qD)
    (seen : List (C×S)) (c : (Oracles D R K SS).QueryCache) (k : Option X × List (C×S) → PublicComp (Oracles D R K SS) Bool)
    (n : ℝ) (hn : 0 ≤ n) (next : ∀ t c', t.2.length ≤ seen.length + qD → Figure5Earlier.score (k t) c' ≤ n) :
    Figure5Earlier.score (trace P w pk sk fb a seen >>= k) c ≤ n := by
  induction a using OracleComp.inductionOn generalizing qD seen c with
  | pure x => exact next (some x,seen) c (by simp)
  | failure => exact next (none,seen) c (by simp)
  | query_bind i x tail ih =>
    change Figure5Earlier.score ((((expandQuery P w pk sk fb).impl (query i x)) >>= _) >>= _) c ≤ n
    rw [bind_assoc]
    apply Figure5Earlier.bind_limit _ _ _ _ hn
    intro v c'
    apply ih v _ (hd.2 v) (remember i x seen) c'
    intro t c'' len; apply next t c''
    rcases i with j|⟨⟩
    · simpa [remember,projected,Figure5CrossReject.decapsCost] using len
    · change t.2.length ≤ (x::seen).length + (qD-1) at len
      have hd1 : 1 ≤ qD := hd.1
      simp only [List.length_cons] at len; omega

theorem salt_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pre : Pre PK D R K SS C S X)
    (qD : ℕ) (hd : ∀ pk, Within (projected Figure5CrossReject.decapsCost) (pre pk) qD) :
    Pr (replayGame P w pre) ≤ (qD:ℝ) / Fintype.card S := by
  unfold replayGame
  apply STChance.bounded_continuation _ _ _ (by positivity); rintro ⟨pk,sk⟩
  apply STChance.bounded_continuation _ _ _ (by positivity); intro fb
  rw [rom_eq]
  apply trace_limit P w pk sk fb (pre pk) qD (hd pk) [] _ _ _ (by positivity)
  rintro ⟨res,seen⟩ c seenLen
  simp only [saltedFO,bind_assoc]
  apply Figure5Earlier.bind_limit _ _ _ _ (by positivity); intro m c'
  rw [Figure5Earlier.uniform_score]
  apply (zero_add ((qD:ℝ)/Fintype.card S)) ▸ Figure5Earlier.salt_charge (seen.map Prod.snd) qD (by simpa using seenLen)
    _ 0 le_rfl (fun s => Figure5Earlier.score_le_one (H:=Oracles D R K SS) (sfoEncAt (SS:=SS) P w pk m s >>= fun e => pure (decide (e.1 ∈ seen))) c') _
  intro salt absent
  unfold sfoEncAt
  simp only [bind_assoc,pure_bind]
  apply Figure5Earlier.bind_limit _ _ _ _ le_rfl; intro d c''
  apply Figure5Earlier.bind_limit _ _ _ _ le_rfl; rintro ⟨r,k⟩ c'''
  simp only [bind_assoc,pure_bind]
  apply Figure5Earlier.bind_limit _ _ _ _ le_rfl; intro v c''''
  have miss : (P.encrypt pk m r,salt) ∉ seen := fun h => absent (List.mem_map_of_mem h)
  simp [Figure5Earlier.score,Figure5Earlier.closed,close_pure,miss]

end
end Frodo.Security.Figure5MaskReplay
