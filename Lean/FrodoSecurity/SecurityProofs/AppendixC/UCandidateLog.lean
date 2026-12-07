import SecurityProofs.AppendixC.UKeySeparationBound

/-! Completed ideal transcript for the full adaptive multi-user KEM. Ordinary
hash reads and decapsulations share one fixed table. Each challenge returns an
independent key. The private transcript retains the plaintext and ciphertext
of each challenge, including on paths ending in failure or a full row. -/
namespace Frodo.Security.UCandidateLog
open OracleComp OracleSpec Games UChallengeGame UKeySeparation DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K α : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

abbrev Output (u cap : ℕ) (M C S : Type) := List (Address M C S) × Hist u cap (Address M C S)

def found (j : Fin u) (z : Output u cap M C S) : Prop := ∃ a ∈ z.1, a ∈ z.2.entries j

def anyFound (z : Output u cap M C S) : Prop := ∃ j, found j z

def trace (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (ks : Keys u PK SK M) (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (Address M C S) → List (Address M C S) → ProbComp (Output u cap M C S) :=
  A.construct' (fun _ h xs => pure (xs,h)) (fun i t _ next h xs => match i,t,next with
    | .inl (.inl n),t,k => OracleComp.lift (query (spec:=unifSpec) n t) >>= fun y => k y h xs
    | .inl (.inr (.inl ())),a,k => k (G a) h xs
    | .inl (.inr (.inr ())),a,k => k (F a) h (a::xs)
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← STU.draw M
        let s ← STU.draw S
        let z ← $ᵗ K
        let ct := (P.enc (ks j).1 m (G (m,s)),s)
        k (ct,z) (h.record j (m,ct) room) xs
      else pure (xs,h)
    | .inr (.inr ()),(j,ct),k =>
        if ct ∈ (h.entries j).map Prod.snd then k none h xs
        else k (some (F (receive P (fun m s => G (m,s)) ks j ct,ct))) h xs)
    (fun h xs => pure (xs,h))

/-- All keys, including their fallback messages, are sampled before the attacker
receives its public keys. All other honest draws occur inside the transcript. -/
def logged (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) : ProbComp (Output u cap M C S) := do
  let ks ← STEventTrace.keys (keyDraw P) u
  trace P G F ks (A fun j => (ks j).1) Hist.empty []

/-- Every matching transcript has a target user. This union bound makes no
independence assumption about the rows or the adaptive schedule. -/
theorem any_le_sum (d : ProbComp (Output u cap M C S)) :
    probEvent d anyFound ≤ ∑ j, probEvent d (found j) := by
  simp only [probEvent_eq_tsum_ite]
  rw [← tsum_fintype (L := SummationFilter.unconditional _),ENNReal.tsum_comm]
  apply ENNReal.tsum_le_tsum; intro x
  rw [tsum_fintype]
  by_cases hit : anyFound x
  · obtain ⟨j,hj⟩ := hit
    rw [if_pos (show anyFound x from ⟨j,hj⟩)]
    calc
      _ = (if found j x then probOutput d x else 0) := by simp [hj]
      _ ≤ _ := Finset.single_le_sum (f:=fun i => if found i x then probOutput d x else 0) (fun _ _ => zero_le) (Finset.mem_univ j)
  · simp [hit]

theorem any_le_sum_real (d : ProbComp (Output u cap M C S)) :
    (probEvent d anyFound).toReal ≤ ∑ j, (probEvent d (found j)).toReal := by
  rw [← ENNReal.toReal_sum (fun _ _ => probEvent_ne_top)]
  exact ENNReal.toReal_mono (ENNReal.sum_ne_top.mpr fun _ _ => probEvent_ne_top) (any_le_sum d)

end
end Frodo.Security.UCandidateLog
