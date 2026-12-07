import SecurityProofs.Figure5.EarlierFinal

/-! Track both kinds of ordinary cached address while observing the first
overlap ending on an honest challenge. An earlier match ending on an ordinary
query stops with zero score. -/
namespace Frodo.Security.Figure5EarlierFinal
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5CrossReject
open Figure5G2Tracked (Covers rowCost put_one put_two)
open USimulation (Within)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {D R K SS X Y : Type} [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

theorem put_f (fc : FCache SS) (fs : Finset Bits) (a : Bits) (v : SS) (h : FCovers fc fs) :
    FCovers (fc.cacheQuery () a v) (insert a fs) := by
  intro x hx
  change Bits at x
  by_cases he : x = a
  · simp [he]
  · apply Finset.mem_insert_of_mem
    apply h x
    simpa [QueryCache.cacheQuery,Function.update,he] using hx

/-- New rows in the G₂ and F caches are each limited by their own oracle
budgets, including when the source chooses future queries adaptively. -/
theorem ordinaryBoth (p : PublicComp (hashSpec D R K SS) X) (k : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid rows fs : Finset Bits) (hrow : Covers gc rows) (hfs : FCovers fc fs)
    (qG qF : ℕ) (grow : Within rowCost p qG) (frow : Within fCost p qF) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ x gc' fc' rows' fs', Covers gc' rows' → FCovers fc' fs' →
      rows'.card ≤ rows.card+qG → fs'.card ≤ fs.card+qF → score (k x) gc' fc' hid ≤ b) :
    score (liftOriginal p >>= k) gc fc hid ≤ b := by
  induction p using OracleComp.inductionOn generalizing gc fc rows fs qG qF with
  | pure x => simpa [liftOriginal] using next x gc fc rows fs hrow hfs (by omega) (by omega)
  | failure =>
    change (probOutput (pure false : ProbComp Bool) true).toReal ≤ b
    simpa using hb
  | query_bind i t f ih =>
    obtain ⟨g₁,g₂⟩ := grow
    obtain ⟨f₁,f₂⟩ := frow
    change score ((OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) t) >>= fun v => liftOriginal (f v)) >>= k) _ _ _ ≤ _
    rw [bind_assoc]
    rcases i with n|(⟨⟩|⟨⟩|⟨⟩)
    · exact STChance.bounded_continuation _ _ _ hb (fun y => ih y gc fc rows fs hrow hfs qG qF (g₂ y) (f₂ y) next)
    · change Bits at t
      change (probOutput (match gc .G₁ t with | some y => _ | none => _) true).toReal ≤ b
      cases eq : gc .G₁ t with
      | some y => exact ih y gc fc rows fs hrow hfs qG qF (g₂ y) (f₂ y) next
      | none => exact STChance.bounded_continuation _ _ _ hb (fun y => ih y _ fc rows fs (put_one gc rows t y hrow)
          hfs qG qF (g₂ y) (f₂ y) next)
    · change Bits at t
      change (probOutput (match gc .G₂ t with | some y => _ | none => _) true).toReal ≤ b
      have one : 1 ≤ qG := g₁
      cases eq : gc .G₂ t with
      | some y =>
        apply ih y gc fc rows fs hrow hfs (qG-1) qF (g₂ y) (f₂ y)
        exact fun x g c r fs' cov cf sz sf => next x g c r fs' cov cf (by omega) sf
      | none =>
        apply STChance.bounded_continuation _ _ _ hb; intro y
        apply ih y _ fc (insert t rows) fs (put_two gc rows t y hrow) hfs (qG-1) qF (g₂ y) (f₂ y)
        intro x g c r fs' cov cf sz sf
        exact next x g c r fs' cov cf (by have := Finset.card_insert_le (α:=Bits) t rows; omega) sf
    · change Bits at t
      change (win (advance early (D:=D) (R:=R) (K:=K) (SS:=SS) (.inl (.inr .F)) t
        (fun v => observe early (liftOriginal (f v) >>= k)) gc fc hid)).toReal ≤ b
      simp only [advance]
      by_cases mem : t ∈ hid
      · rw [if_pos mem]
        change (probOutput (pure false : ProbComp Bool) true).toReal ≤ b
        simpa using hb
      rw [if_neg mem]
      have one : 1 ≤ qF := f₁
      cases eq : fc () t with
      | some y =>
        apply ih y gc fc rows fs hrow hfs qG (qF-1) (g₂ y) (f₂ y)
        exact fun x g c r fs' cov cf sz sf => next x g c r fs' cov cf sz (by omega)
      | none =>
        apply STChance.bounded_continuation _ _ _ hb; intro y
        apply ih y gc _ rows (insert t fs) hrow (put_f fc fs t y hfs) qG (qF-1) (g₂ y) (f₂ y)
        intro x g c r fs' cov cf sz sf
        exact next x g c r fs' cov cf sz (by have := Finset.card_insert_le (α:=Bits) t fs; omega)

end
end Frodo.Security.Figure5EarlierFinal
