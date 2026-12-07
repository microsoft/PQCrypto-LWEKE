import SecurityProofs.AppendixC.UCandidateLog
import SecurityProofs.AppendixC.UIncorrectAverage

/-! Select a public hash message using only visible target ciphertexts and
the answers to plaintext checks. Private challenge plaintexts enter solely
in the success and correctness predicates. -/
namespace Frodo.Security.UCandidateSelect
open Games OracleSpec OracleComp UChallengeGame UCandidateLog UKeySeparation DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M C S CT : Type} [DecidableEq M] [DecidableEq CT]

def inTargets (cts : List CT) (a : M × CT) : Bool := decide (a.2 ∈ cts)

@[simp] theorem inTargets_iff (cts : List CT) (a : M × CT) : inTargets cts a = true ↔ a.2 ∈ cts := by simp [inTargets]

/-- First in the supplied public list, which Figure 4's transcript stores
most-recent-first. The acceptance bit can be recorded on the public call. -/
def select (accept : M × CT → Bool) (cts : List CT) (xs : List (M × CT)) : Option M :=
  ((xs.filter accept).find? (inTargets cts)).map Prod.fst

def accepts (d : CT → Option M) (a : M × CT) := decide (d a.2 = some a.1)

variable [DecidableEq C] [DecidableEq S]

def won (d : C × S → Option M) (j : Fin u) (z : Output u cap M C S) : Prop :=
  ∃ m, select (accepts d) ((z.2.entries j).map Prod.snd) z.1 = some m ∧ m ∈ (z.2.entries j).map Prod.fst

def pick (dummy : M) (d : C × S → Option M) (j : Fin u) (z : Output u cap M C S) : M :=
  (select (accepts d) ((z.2.entries j).map Prod.snd) z.1).getD dummy

def recovered (dummy : M) (d : C × S → Option M) (j : Fin u) (z : Output u cap M C S) : Prop :=
  pick dummy d j z ∈ (z.2.entries j).map Prod.fst

theorem won_recovered (dummy : M) (d : C × S → Option M) (j : Fin u) (z : Output u cap M C S)
    (win : won d j z) : recovered dummy d j z := by
  obtain ⟨m,picked,mem⟩ := win
  simpa only [recovered,pick,picked,Option.getD_some] using mem

def bad (d : C × S → Option M) (j : Fin u) (h : Hist u cap (Address M C S)) : Prop :=
  ∃ a ∈ h.entries j, d a.2 ≠ some a.1

/-- An accepted public address with a target ciphertext contains the honest
plaintext unless checked decryption failed for some honest entry in that row. -/
theorem found_won_or_bad (d : C × S → Option M) (j : Fin u) (z : Output u cap M C S) :
    found j z → won d j z ∨ bad d j z.2 := by
  intro hit
  by_cases err : bad d j z.2
  · exact Or.inr err
  left
  have correct (a : Address M C S) (ha : a ∈ z.2.entries j) : d a.2 = some a.1 :=
    by_contra fun e => err ⟨a,ha,e⟩
  obtain ⟨a,ax,ah⟩ := hit
  let xs := z.1.filter (accepts d)
  let ok := inTargets (M:=M) ((z.2.entries j).map Prod.snd)
  have someHit : (xs.find? ok).isSome :=
    List.find?_isSome.mpr ⟨a,List.mem_filter.mpr ⟨ax,by simp [accepts,correct a ah]⟩,
      (inTargets_iff _ _).mpr (List.mem_map_of_mem (f:=Prod.snd) ah)⟩
  cases e : xs.find? ok with
  | none => simp [e] at someHit
  | some x =>
    have hx := List.find?_some e
    have px := (List.mem_filter.mp (List.mem_of_find?_eq_some e : x ∈ xs)).2
    have hct : x.2 ∈ (z.2.entries j).map Prod.snd := (inTargets_iff _ _).mp hx
    obtain ⟨a,mem,ct⟩ := List.mem_map.mp hct
    have check : d x.2 = some x.1 := of_decide_eq_true px
    have eq : a.1 = x.1 := Option.some.inj ((correct a mem).symm.trans (ct ▸ check))
    refine ⟨x.1,?_,?_⟩
    · change (xs.find? ok).map Prod.fst = some x.1; simp [e]
    · rw [← eq]; exact List.mem_map_of_mem (f:=Prod.fst) mem

/-- Pointwise union bound, before any change to the oracle tables. -/
theorem found_le_won_bad (p : ProbComp (Output u cap M C S)) (d : C × S → Option M) (j : Fin u) :
    (probEvent p (found j)).toReal ≤
      (probEvent p (won d j)).toReal + (probEvent p (fun z => bad d j z.2)).toReal := by
  rw [← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top]
  apply ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probEvent_ne_top,probEvent_ne_top⟩)
  simp only [probEvent_eq_tsum_ite,← ENNReal.tsum_add]
  apply ENNReal.tsum_le_tsum; intro z
  by_cases h : found j z
  · rcases found_won_or_bad d j z h with ok | err
    · simp [h,ok]
    · simp [h,err]
  · simp [h]

end
end Frodo.Security.UCandidateSelect
