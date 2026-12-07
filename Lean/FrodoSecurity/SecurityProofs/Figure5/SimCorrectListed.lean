import SecurityProofs.Figure5.SimCorrectRisk
import SecurityProofs.Figure5.SimDecAudit

/-! A listed failure on a simulated decapsulation must have been present
in the public G₂ transcript. The prefix that allocates the challenge G₂
row is accounted for separately by the surrounding game. -/
namespace Frodo.Security.Figure5SimCorrect
open Games OracleComp OracleSpec Figure5SimDec Figure5DecapGuess USimulation
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1300000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K SS Z X : Type} [DecidableEq C] [DecidableEq S]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

def cleanLog (bad : List Bool → R → Prop) (rows : Rows R K) : Prop :=
  ∀ a v, (a,v) ∈ rows → ¬ bad a v.1

private theorem no_listed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (msg : List Bool → Option M) (left : ∀ d m s, msg (addr w m s d) = some m)
    (pk : PK) (sk : SK) (d : D) (ct : C×S) (rows : Rows R K)
    (good : cleanLog (badRow P (pk,sk) msg) rows) : ¬ ListedWrong P w pk sk d ct rows := by
  rintro ⟨m,v,hm,enc,fail⟩
  exact good _ v hm ⟨m,left ..,enc ▸ fail⟩

private theorem read_le (c : Cache D R K SS) (i : HashIndex) (a : (Raw D R K SS).domain i)
    (f k : (Raw D R K SS).range i → Alg D R K SS Bool)
    (le : ∀ v c', probOutput (JointROM.close c' (f v)) true ≤ probOutput (JointROM.close c' (k v)) true) :
    probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr i) a) >>= f)) true ≤ probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr i) a) >>= k)) true := by
  cases hc : c i a with
  | some v => erw [JointROM.hit_step c i a v hc,JointROM.hit_step c i a v hc]; exact le v c
  | none =>
    erw [JointROM.miss_step c i a hc,JointROM.miss_step c i a hc]
    simp only [probOutput_bind_eq_tsum]
    exact ENNReal.tsum_le_tsum fun v => mul_le_mul_left' (le v _) _

theorem listed_le_of_clean (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : List Bool → Option M) (fails : List Bool → R → Prop)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) (rows : Rows R K)
    (good : cleanLog fails rows) (c : Cache D R K SS)
    (exclude : ∀ rs, cleanLog fails rs → ∀ j ct, ct ∉ h.entries j → ¬ListedWrong P w pk sk d ct rs) :
    probOutput (JointROM.close c (detect (listedTest P w pk sk d) (compile P w decode pk d fb h A rows))) true ≤
      probOutput (JointROM.close c (watch fails (run P w decode pk d fb h A rows))) true := by
  induction A using OracleComp.inductionOn generalizing rows c with
  | pure | failure => exact le_rfl
  | query_bind i x k ih =>
    rcases i with (n|(⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · change probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) x) >>= _)) true ≤
        probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) x) >>= _)) true
      erw [JointROM.private_step,JointROM.private_step]
      simp only [probOutput_bind_eq_tsum]
      exact ENNReal.tsum_le_tsum fun v => mul_le_mul_left' (ih v rows good c) _
    · change probOutput (JointROM.close c (hquery .G₁ x >>= fun v => detect _ (compile P w decode pk d fb h (k v) rows))) true ≤
        probOutput (JointROM.close c (hquery .G₁ x >>= fun v => watch _ (run P w decode pk d fb h (k v) rows))) true
      apply read_le c .G₁ x
      exact fun v c' => ih v rows good c'
    · change probOutput (JointROM.close c (hquery .G₂ x >>= fun v => detect _ (compile P w decode pk d fb h (k v) ((x,v)::rows)))) true ≤
        probOutput (JointROM.close c (hquery .G₂ x >>= fun v : R×K => if fails x v.1 then pure true else watch _ (run P w decode pk d fb h (k v) ((x,v)::rows)))) true
      apply read_le c .G₂ x
      intro v c'
      by_cases bad : fails x v.1
      · change _ ≤ probOutput (JointROM.close c' (if fails x v.1 then pure true else _)) true
        rw [if_pos bad]; apply probOutput_le_one.trans_eq; simp [JointROM.close]
      · change _ ≤ probOutput (JointROM.close c' (if fails x v.1 then pure true else _)) true
        rw [if_neg bad]
        apply ih v ((x,v)::rows) _ c'
        intro a z mem
        rcases List.mem_cons.mp mem with eq | old
        · obtain ⟨rfl,rfl⟩ := Prod.mk.inj eq; exact bad
        · exact good a z old
    · change probOutput (JointROM.close c (hquery .F x >>= fun v => detect _ (compile P w decode pk d fb h (k v) rows))) true ≤
        probOutput (JointROM.close c (hquery .F x >>= fun v => watch _ (run P w decode pk d fb h (k v) rows))) true
      apply read_le c .F x
      exact fun v c' => ih v rows good c'
    · exact le_rfl
    · obtain ⟨j,ct⟩ := x
      by_cases ban : ct ∈ h.entries j
      · change probOutput (JointROM.close c (detect _ (if ct ∈ h.entries j then _ else _))) true ≤
          probOutput (JointROM.close c (watch _ (if ct ∈ h.entries j then _ else _))) true
        simp only [if_pos ban]; exact ih none rows good c
      · have no := exclude rows good j ct ban
        change probOutput (JointROM.close c (detect _ (if ct ∈ h.entries j then _ else _))) true ≤
          probOutput (JointROM.close c (watch _ (if ct ∈ h.entries j then _ else _))) true
        simp only [ban,if_false]
        change probOutput (JointROM.close c ((pure (decide (ListedWrong P w pk sk d ct rows)) : Alg D R K SS Bool) >>= fun b => if b then pure true else _)) true ≤ _
        simp only [pure_bind,decide_eq_false no,Bool.false_eq_true,if_false]
        apply read_le c .F (endAddress P w decode pk d fb ct rows)
        exact fun z c' => ih (some z) rows good c'


theorem listed_le_watch (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode msg : List Bool → Option M) (left : ∀ d m s, msg (addr w m s d) = some m)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) (rows : Rows R K)
    (good : cleanLog (badRow P (pk,sk) msg) rows) (c : Cache D R K SS) :
    probOutput (JointROM.close c (detect (listedTest P w pk sk d) (compile P w decode pk d fb h A rows))) true ≤
      probOutput (JointROM.close c (watch (badRow P (pk,sk) msg) (run P w decode pk d fb h A rows))) true :=
  listed_le_of_clean P w decode _ pk sk d fb h A rows good c (fun rs yes _ ct _ =>
    no_listed P w msg left pk sk d ct rs yes)

end
end Frodo.Security.Figure5SimCorrect
