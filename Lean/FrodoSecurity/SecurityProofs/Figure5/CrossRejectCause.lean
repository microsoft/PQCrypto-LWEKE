import SecurityProofs.Figure5.CrossRejectROM
import SecurityProofs.Figure5.ChallengeRepeatGame

/-! Classify the trigger of the first final-hash overlap. The observer
exposes its chronology and raw address and otherwise follows the same lazy
G₁, G₂ and F lookups as the selected-address Figure 5 experiment. -/
namespace Frodo.Security.Figure5CrossReject
open OracleComp OracleSpec Games Figure5Game Figure5GameStage Figure5GameROM
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000
variable {D R K SS α β : Type}
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

inductive Trigger | laterOrdinary | earlierOrdinary | repeated deriving DecidableEq
abbrev Rule := Trigger → Bits → Bool
abbrev FCache (SS : Type) := UChallenge.Cache Bits SS

def advance (rule : Rule) (i : (ℕ ⊕ HashIndex) ⊕ Unit) (q : (Marked D R K SS).domain i)
    (next : (Marked D R K SS).range i → GCache D R K → FCache SS → Finset Bits → ProbComp Bool)
    (gc : GCache D R K) (fc : FCache SS) (hidden : Finset Bits) : ProbComp Bool :=
  match i,q,next with
    | .inl (.inl n),t,k => (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun v => k v gc fc hidden
    | .inl (.inr .G₁),x,k => match gc .G₁ x with
      | some v => k v gc fc hidden
      | none => ($ᵗ D) >>= fun v => k v (gc.cacheQuery .G₁ x v) fc hidden
    | .inl (.inr .G₂),x,k => match gc .G₂ x with
      | some v => k v gc fc hidden
      | none => ($ᵗ (R×K)) >>= fun v => k v (gc.cacheQuery .G₂ x v) fc hidden
    | .inl (.inr .F),x,k =>
      if x ∈ hidden then pure (rule .laterOrdinary x) else
      match fc () x with
      | some v => k v gc fc hidden
      | none => ($ᵗ SS) >>= fun v => k v gc (fc.cacheQuery () x v) hidden
    | .inr (),x,k =>
      if x ∈ hidden then pure (rule .repeated x) else if (fc () x).isSome then pure (rule .earlierOrdinary x) else
        ($ᵗ SS) >>= fun v => k v gc fc (insert x hidden)

def observe (rule : Rule) (a : Program D R K SS α) : GCache D R K → FCache SS → Finset Bits → ProbComp Bool :=
  a.construct' (fun _ _ _ _ => pure false) (fun i q _ next => advance rule i q next) (fun _ _ _ => pure false)

theorem observe_query (rule : Rule) (i : (ℕ ⊕ HashIndex) ⊕ Unit) (q : (Marked D R K SS).domain i)
    (k : (Marked D R K SS).range i → Program D R K SS α) (gc : GCache D R K) (fc : FCache SS) (h : Finset Bits) :
    observe rule (liftM (query (spec:=Marked D R K SS) i q) >>= k) gc fc h =
      advance rule i q (fun v => observe rule (k v)) gc fc h := rfl

def counted (prior : Bool) : Rule
  | .laterOrdinary,_ => true
  | .earlierOrdinary,_ => prior
  | .repeated,_ => false

abbrev nonrepeat := counted true
def fallbackScore (e : Bits → Prop) [DecidablePred e] : Rule
  | .laterOrdinary,x => decide (e x)
  | _,_ => false
def remainder (prior : Bool) (e : Bits → Prop) [DecidablePred e] : Rule
  | .laterOrdinary,x => !decide (e x)
  | .earlierOrdinary,_ => prior
  | .repeated,_ => false

abbrev residualScore := remainder true

abbrev win (p : ProbComp Bool) := probOutput p true

theorem draw_eq (d : ProbComp X) (f g : X → ProbComp Bool) (h : ∀ x, win (f x) = win (g x)) :
    win (d >>= f) = win (d >>= g) := by simp only [win,probOutput_bind_eq_tsum, h]

theorem split_draw (d : ProbComp X) (f g h : X → ProbComp Bool)
    (eq : ∀ x, win (f x) = win (g x) + win (h x)) :
    win (d >>= f) = win (d >>= g) + win (d >>= h) := by
  simp only [win,probOutput_bind_eq_tsum,eq,mul_add,ENNReal.tsum_add]

theorem split_observe (prior : Bool) (e : Bits → Prop) [DecidablePred e] (a : Program D R K SS α)
    (gc : GCache D R K) (fc : FCache SS) (h : Finset Bits) :
    win (observe (counted prior) a gc fc h) =
      win (observe (fallbackScore e) a gc fc h) + win (observe (remainder prior e) a gc fc h) := by
  induction a using OracleComp.inductionOn generalizing gc fc h with
  | pure | failure => change win (pure false) = win (pure false) + win (pure false); simp
  | query_bind i x k ih =>
    rcases i with (n| (⟨⟩|⟨⟩|⟨⟩)) | ⟨⟩
    · exact split_draw _ _ _ _ (fun v => ih v gc fc h)
    · change win (match gc .G₁ x with | some v => _ | none => _) = win (match gc .G₁ x with | some v => _ | none => _) + win (match gc .G₁ x with | some v => _ | none => _)
      cases gc .G₁ x with
      | some v => exact ih v gc fc h
      | none => exact split_draw _ _ _ _ (fun v => ih v _ fc h)
    · change win (match gc .G₂ x with | some v => _ | none => _) = win (match gc .G₂ x with | some v => _ | none => _) + win (match gc .G₂ x with | some v => _ | none => _)
      cases gc .G₂ x with
      | some v => exact ih v gc fc h
      | none => exact split_draw _ _ _ _ (fun v => ih v _ fc h)
    · change win (if x∈h then _ else _) = win (if x∈h then _ else _) + win (if x∈h then _ else _)
      by_cases old : x ∈ h
      · by_cases tail : e x <;> simp [old,counted,fallbackScore,remainder,tail]
      · simp only [old,if_false]
        cases fc () x with
        | some v => exact ih v gc fc h
        | none => exact split_draw _ _ _ _ (fun v => ih v gc _ h)
    · change win (if x∈h then _ else _) = win (if x∈h then _ else _) + win (if x∈h then _ else _)
      by_cases old : x ∈ h
      · simp [old,counted,fallbackScore,remainder]
      · simp only [old,if_false]
        split
        · simp [counted,fallbackScore,remainder]
        · exact split_draw _ _ _ _ (fun v => ih v gc fc _)


theorem observe_partition (e : Bits → Prop) [DecidablePred e] (a : Program D R K SS α)
    (gc : GCache D R K) (fc : FCache SS) (h : Finset Bits) :
    win (observe nonrepeat a gc fc h) =
      win (observe (fallbackScore e) a gc fc h) + win (observe (residualScore e) a gc fc h) :=
  split_observe true e a gc fc h

end
end Frodo.Security.Figure5CrossReject
