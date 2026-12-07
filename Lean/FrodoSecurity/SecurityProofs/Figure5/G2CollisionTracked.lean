import SecurityProofs.Figure5.ChallengeRepeatGame
import SecurityProofs.Figure5.CrossRejectBudget
import Batteries.Tactic.OpenPrivate

/-! Track a finite cover of allocated G₂ rows while executing an ordinary
subprogram inside the stopped first-repeat interpreter. -/
namespace Frodo.Security.Figure5G2Tracked
open Games OracleComp OracleSpec Figure5Game Figure5GameROM Figure5GameStage Figure5ChallengeRepeat
  URepeated
open USimulation (Within)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000
variable {D R K SS X Y : Type} [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

def Covers (g : GCache D R K) (old : Finset Bits) := ∀ a : Bits, (g .G₂ a).isSome → a ∈ old

theorem put_one (gc : GCache D R K) (g : Finset Bits) (a : Bits) (d : D) (h : Covers gc g) :
    Covers (gc.cacheQuery .G₁ a d) g := by
  intro t ht
  exact h t (by simpa [QueryCache.cacheQuery,Function.update] using ht)

theorem put_two (gc : GCache D R K) (g : Finset Bits) (a : Bits) (v : R × K) (h : Covers gc g) :
    Covers (gc.cacheQuery .G₂ a v) (insert a g) := by
  intro t ht
  by_cases eq : t=a
  · simp [eq]
  · apply Finset.mem_insert_of_mem
    apply h t
    simpa [QueryCache.cacheQuery,Function.update,eq] using ht

theorem covers_insert (gc : GCache D R K) (g : Finset Bits) (a : Bits) (h : Covers gc g) :
    Covers gc (insert a g) := fun x hx => Finset.mem_insert_of_mem (h x hx)

def rowCost : ℕ ⊕ HashIndex → ℕ | .inr .G₂ => 1 | _ => 0

open private step draw ordinaryF from SecurityProofs.Figure5.ChallengeRepeat

private theorem cached_one (a : Bits) (f : D → Program D R K SS X) (gc : GCache D R K)
    (fc : FCache SS) (hid rows : Finset Bits) (h : Covers gc rows) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ y g, Covers g rows → score (f y) g fc hid ≤ b) :
    score (liftOriginal (originalQuery .G₁ a) >>= f) gc fc hid ≤ b := by
  unfold score
  change (probOutput (watchTree ((simulateQ labels (OracleComp.lift (query (spec:=Marked D R K SS)
    (.inl (.inr .G₁)) a) >>= f)).run' gc).run fc hid) true).toReal ≤ b
  rw [step]
  change (probOutput (watchTree (((cached (H:=((Bits ⊕ Bits) →ₒ SS)) .G₁ a).run gc >>=
      fun (y,g) => (simulateQ labels (f y)).run' g).run) fc hid) true).toReal ≤ b
  cases eq : gc .G₁ a with
  | some v =>
    have hrun : (cached (D:=D) (R:=R) (K:=K) (H:=((Bits ⊕ Bits) →ₒ SS)) .G₁ a).run gc = pure (v, gc) := by
      unfold cached StateT.run; rw [eq]
    rw [hrun, pure_bind]
    exact next v gc h
  | none =>
    have hrun : (cached (D:=D) (R:=R) (K:=K) (H:=((Bits ⊕ Bits) →ₒ SS)) .G₁ a).run gc =
        (liftM ($ᵗ ((GSpec D R K).range .G₁)) >>= fun v => pure (v, gc.cacheQuery .G₁ a v)) := by
      unfold cached StateT.run; rw [eq]
    rw [hrun, bind_assoc]
    simp only [pure_bind, watchTree, first_draw]
    exact STChance.bounded_continuation _ _ _ hb (fun y => next y _ (put_one gc rows a y h))

theorem first_read (a : Bits) (f : D → Program D R K SS X) (gc : GCache D R K)
    (fc : FCache SS) (hid rows : Finset Bits) (h : Covers gc rows) (b : ℝ) (hb : 0 ≤ b)
    (next : ∀ y g, Covers g rows → score (f y) g fc hid ≤ b) :
    score (liftOriginal (originalQuery .G₁ a) >>= f) gc fc hid ≤ b :=
  cached_one a f gc fc hid rows h b hb next

def rawTwo (a : Bits) (f : R × K → Program D R K SS X) : Program D R K SS X :=
  liftOriginal (originalQuery .G₂ a) >>= f

/-- On a fresh G₂ input the two output components are sampled together. The
continuation sees the row stored under exactly this input. -/
theorem two_cases [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
    (a : Bits) (f : R × K → Program D R K SS X) (gc : GCache D R K)
    (fc : FCache SS) (hid : Finset Bits) :
    score (rawTwo a f) gc fc hid = match gc .G₂ a with
    | some v => score (f v) gc fc hid
    | none => DeferredSampling.mean fun v => score (f v) (gc.cacheQuery .G₂ a v) fc hid := by
  unfold rawTwo score
  change (probOutput (watchTree ((simulateQ labels (OracleComp.lift (query (spec:=Marked D R K SS)
    (.inl (.inr .G₂)) a) >>= f)).run' gc).run fc hid) true).toReal = _
  rw [step]
  change (probOutput (watchTree (((cached (H:=((Bits ⊕ Bits) →ₒ SS)) .G₂ a).run gc >>=
      fun (y,g) => (simulateQ labels (f y)).run' g).run) fc hid) true).toReal = _
  cases eq : gc .G₂ a with
  | some v => simp only [StateT.run,cached,eq,pure_bind]
  | none =>
    simp only [StateT.run,cached,eq,bind_assoc,pure_bind,watchTree,first_draw]
    exact DeferredSampling.uniform_then (O:=R×K) _ _

theorem ordinary [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
    (p : PublicComp (hashSpec D R K SS) X) (k : X → Program D R K SS Y)
    (gc : GCache D R K) (fc : FCache SS) (hid rows : Finset Bits) (h : Covers gc rows)
    (q : ℕ) (cost : Within rowCost p q) (b : ℝ) (hb : 0 ≤ b)
    (hf : ∀ x gc' fc' rows', Covers gc' rows' → rows'.card ≤ rows.card+q → score (k x) gc' fc' hid ≤ b) :
    score (liftOriginal p >>= k) gc fc hid ≤ b := by
  induction p using OracleComp.inductionOn generalizing gc fc rows q with
  | pure x => simpa [liftOriginal] using hf x gc fc rows h (by omega)
  | failure => simpa [liftOriginal,score,StateT.run'_eq,StateT.run_failure',watchTree,firstTree] using hb
  | query_bind i a f ih =>
    obtain ⟨le,tail⟩ := cost
    change score ((OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) a) >>= fun y => liftOriginal (f y)) >>= k) _ _ _ ≤ _
    rw [bind_assoc]
    rcases i with n | (⟨⟩|⟨⟩|⟨⟩)
    · change score (liftOriginal (liftM (OracleComp.lift (query (spec:=unifSpec) n a))) >>= _) _ _ _ ≤ _
      rw [draw]
      exact STChance.bounded_continuation _ _ _ hb (fun y => ih y gc fc rows h q (tail y) hf)
    · apply first_read a _ gc fc hid rows h b hb
      intro v g cov
      exact ih v g fc rows cov q (tail v) hf
    · change Bits at a
      change score (rawTwo a _) gc fc hid ≤ _
      rw [two_cases]
      have room : 1 ≤ q := le
      cases eq : gc .G₂ a with
      | some v =>
        apply ih v gc fc rows h (q-1) (tail v)
        exact fun x g c r cv sz => hf x g c r cv (by omega)
      | none =>
        apply (DeferredSampling.mean_le _ (fun _ => b) _).trans_eq (DeferredSampling.mean_const b)
        intro v
        apply ih v _ fc (insert a rows) (put_two gc rows a v h) (q-1) (tail v)
        intro x g c r cv sz
        exact hf x g c r cv (by have := Finset.card_insert_le (α:=Bits) a rows; omega)
    · apply ordinaryF a _ gc fc hid b hb
      exact fun v c => ih v gc c rows h q (tail v) hf

end
end Frodo.Security.Figure5G2Tracked
