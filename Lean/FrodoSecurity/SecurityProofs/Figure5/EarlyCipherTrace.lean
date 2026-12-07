import SecurityProofs.Figure5.MaskReplay
import SecurityProofs.Figure5.G2CollisionTracked
import Batteries.Tactic.OpenPrivate

/-! The live G₂ support and number of candidate ciphertexts after a genuine
prechallenge Figure 5 decapsulation trace. -/
namespace Frodo.Security.Figure5EarlyCipher
open Games OracleComp OracleSpec USimulation JointROM Figure5Mask Figure5MaskReplay
open Figure5G2Tracked (rowCost)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK SK C M S D R K Z SS X Y : Type} [DecidableEq C]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
private abbrev Cache (D R K SS : Type) := (Oracles D R K SS).QueryCache
def Covered (c : Cache D R K SS) (gs : Finset (List Bool)) := ∀ a : List Bool, (c .G₂ a).isSome → a∈gs

private theorem other (c : Cache D R K SS) (gs : Finset (List Bool)) (cover : Covered c gs)
    (i : HashIndex) (ne : i ≠ .G₂) (x : (Oracles D R K SS).domain i) (v : (Oracles D R K SS).range i) :
    Covered (c.cacheQuery i x v) gs := by
  intro a ha
  exact cover a (by simpa [QueryCache.cacheQuery,Function.update,Ne.symm ne] using ha)

private theorem put (c : Cache D R K SS) (gs : Finset (List Bool)) (cover : Covered c gs)
    (x : List Bool) (v : R×K) : Covered (c.cacheQuery .G₂ x v) (insert x gs) := by
  intro a ha
  by_cases same : a=x
  · simp [same]
  · apply Finset.mem_insert_of_mem
    exact cover a (by simpa [QueryCache.cacheQuery,Function.update,same] using ha)

private theorem grow (a : PublicComp (Oracles D R K SS) X) (q : ℕ) (budget : Within rowCost a q)
    (c : Cache D R K SS) (gs : Finset (List Bool)) (cover : Covered c gs)
    (f : X → PublicComp (Oracles D R K SS) Bool) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ x c' gs', Covered c' gs' → gs'.card ≤ gs.card+q → (probOutput (close c' (f x)) true).toReal ≤ b) :
    (probOutput (close c (a >>= f)) true).toReal ≤ b := by
  induction a using OracleComp.inductionOn generalizing c gs q with
  | pure x => rw [pure_bind]; exact next x c gs cover (by omega)
  | failure => simp [close,hb,StateT.run'_eq,StateT.run_failure']
  | query_bind i x k ih =>
    obtain ⟨hd,tail⟩ := budget
    rw [bind_assoc]
    rcases i with n|j
    · erw [private_step (H:=Oracles D R K SS)]
      exact STChance.bounded_continuation _ _ _ hb (fun v => ih v q (tail v) c gs cover next)
    · cases eq : c j x with
      | some v =>
        erw [hit_step (H:=Oracles D R K SS) c j x v eq]
        exact ih v _ (tail v) c gs cover fun y c' s' h len => next y c' s' h (by omega)
      | none =>
        erw [miss_step (H:=Oracles D R K SS) c j x eq]
        apply STChance.bounded_continuation _ _ _ hb; intro v
        cases j with
        | G₁ => exact ih v q (tail v) _ gs (other c gs cover .G₁ (by decide) x v) next
        | G₂ =>
          change List Bool at x
          change 1 ≤ q at hd
          apply ih v (q-1) (tail v) _ (insert x gs) (put c gs cover x v)
          intro y c' s' h len
          have sz := Finset.card_insert_le x gs
          exact next y c' s' h (by omega)
        | F => exact ih v q (tail v) _ gs (other c gs cover .F (by decide) x v) next

private theorem head_cost (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (i) (x : (Q D R K SS C S).domain i) :
    Within rowCost ((expandQuery P w pk sk fb).impl (query i x))
      (Figure5MaskReplay.projected Figure5DecapGuess.gCost i + Figure5MaskReplay.projected Figure5CrossReject.decapsCost i) := by
  rcases i with j|⟨⟩
  · change Within rowCost (OracleComp.lift (query (spec:=PublicOracles (Oracles D R K SS)) j x)) _
    have eq : Figure5MaskReplay.projected Figure5DecapGuess.gCost (.inl j) +
        Figure5MaskReplay.projected Figure5CrossReject.decapsCost (.inl j) = rowCost j := by
      rcases j with n|(⟨⟩|⟨⟩|⟨⟩) <;> rfl
    rw [eq]; exact Within.one (O:=PublicOracles (Oracles D R K SS)) (w:=rowCost) j x
  · obtain ⟨c,s⟩ := x
    change Within rowCost ((hquery .G₁ _ >>= fun d => Figure5GameSelected.selectedDec P w (sk,pk,fb,d) (c,s) >>= fun v => pure (some v))) 1
    simp only [Figure5GameSelected.selectedDec,bind_assoc,pure_bind]
    exact ⟨by decide,fun _ => ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩⟩

theorem trace_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (a : OracleComp (Q D R K SS C S) X)
    (seen : List (C×S)) (next : Option X × List (C×S) → PublicComp (Oracles D R K SS) Bool)
    (c : Cache D R K SS) (gs : Finset (List Bool)) (cover : Covered c gs)
    (qG qD : ℕ) (hg : Within (Figure5MaskReplay.projected Figure5DecapGuess.gCost) a qG)
    (hd : Within (Figure5MaskReplay.projected Figure5CrossReject.decapsCost) a qD)
    (b : ℝ) (hb : 0 ≤ b)
    (finish : ∀ y c' gs', Covered c' gs' → gs'.card ≤ gs.card+qG+qD → y.2.length ≤ seen.length+qD →
      (probOutput (close c' (next y)) true).toReal ≤ b) :
    (probOutput (close c (trace P w pk sk fb a seen >>= next)) true).toReal ≤ b := by
  induction a using OracleComp.inductionOn generalizing seen c gs qG qD with
  | pure x => exact finish (some x,seen) c gs cover (by omega) (by simp)
  | failure => exact finish (none,seen) c gs cover (by omega) (by simp)
  | query_bind i x k ih =>
    obtain ⟨cg,tg⟩ := hg; obtain ⟨cd,td⟩ := hd
    change (probOutput (close c ((((expandQuery P w pk sk fb).impl (query i x)) >>= _) >>= _)) true).toReal ≤ b
    rw [bind_assoc]
    apply grow _ _ (head_cost P w pk sk fb i x) c gs cover _ b hb
    intro v c' gs' h sz
    apply ih v (remember i x seen) c' gs' h _ _ (tg v) (td v)
    intro y c'' gs'' hh sl yl
    apply finish y c'' gs'' hh (by omega)
    rcases i with j|⟨⟩
    · simp only [remember] at yl
      exact yl
    · change y.2.length ≤ (x::seen).length + (qD-1) at yl
      change 1 ≤ qD at cd
      simp only [List.length_cons] at yl
      omega
end
end Frodo.Security.Figure5EarlyCipher
