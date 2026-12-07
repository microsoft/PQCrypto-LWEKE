import SecurityProofs.AppendixC.UCandidateLog
import SecurityProofs.AppendixC.UCandidateRows
import SecurityProofs.AppendixC.UQueryExtraction

/-! The completed Figure 4 log as a program with one distinguished user.
For this user legal decapsulation needs only a ciphertext. All other hash
reads have known addresses. The program never inspects the distinguished
user's secret key or fallback. -/
namespace Frodo.Security.UCandidateMachine
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UCandidateRows USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type} [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

private def program (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (pk : Fin u → PK)
    (other : (i : Fin u) → i ≠ j → C × S → M) (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (Address M C S) → List (Address M C S) →
      OracleComp (Spec M (C × S) K) (UCandidateLog.Output u cap M C S) :=
  A.construct' (fun _ h xs => pure (xs,h)) (fun i t _ next h xs => match i,t,next with
    | .inl (.inl n),t,k => draw (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun y => k y h xs
    | .inl (.inr (.inl ())),a,k => k (G a) h xs
    | .inl (.inr (.inr ())),a,k => known a >>= fun v => k v.1 h (a::xs)
    | .inr (.inl ()),i,k => if room : (h.entries i).length < cap then do
        let m ← draw (STU.draw M)
        let s ← draw (STU.draw S)
        let z ← draw ($ᵗ K)
        let ct := (P.enc (pk i) m (G (m,s)),s)
        k (ct,z) (h.record i (m,ct) room) xs
      else pure (xs,h)
    | .inr (.inr ()),(i,ct),k =>
        if ct ∈ (h.entries i).map Prod.snd then k none h xs
        else if ne : i = j then hidden ct >>= fun v => k (some v) h xs
        else known (other i ne ct,ct) >>= fun v => k (some v.1) h xs)
    (fun h xs => pure (xs,h))

def run (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S)) :=
  program P G j (fun i => (ks i).1) (fun i _ ct => receive P (fun m s => G (m,s)) ks i ct) A h xs

theorem run_congr (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u)
    (ks ls : Keys u PK SK M) (pub : ∀ i, (ks i).1 = (ls i).1) (other : ∀ i, i ≠ j → ks i = ls i)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S)) :
    run P G j ks A h xs = run P G j ls A h xs := by
  have he : (fun i (_ : i ≠ j) ct => receive P (fun m s => G (m,s)) ks i ct) =
      (fun i (_ : i ≠ j) ct => receive P (fun m s => G (m,s)) ls i ct) := by
    funext i hn ct
    simp only [receive,other i hn]
  unfold run
  rw [funext pub,he]

def decoder (P : STU.Base PK SK C M R) (G : M × S → R) (ks : Keys u PK SK M) (j : Fin u) :=
  STU.checked P (fun m s => G (m,s)) (ks j).2.1.2 (ks j).2.1.1

theorem raw_run (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (j : Fin u) (ks : Keys u PK SK M) (A : OracleComp (Source u M S C R K) α)
    (h : Hist u cap (Address M C S)) (xs : List (Address M C S)) :
    raw (decoder P G ks j) (ks j).2.2 F (run P G j ks A h xs) = UCandidateLog.trace P G F ks A h xs := by
  induction A using OracleComp.inductionOn generalizing h xs with
  | pure | failure => exact raw_pure .. 
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change raw _ _ _ (draw _ >>= _) = _
      rw [raw_bind,raw_draw]
      exact congrArg (fun v => OracleComp.lift (query (spec:=unifSpec) n t) >>= v) (funext fun y => ih y h xs)
    · exact ih (G t) h xs
    · change raw _ _ _ (known t >>= _) = _
      rw [raw_bind,raw_known,pure_bind]
      exact ih (F t) h (t::xs)
    · change raw _ _ _ (if r : (h.entries t).length < cap then _ else _) = (if r : (h.entries t).length < cap then _ else _)
      split <;> rename_i r
      · simp only [raw_bind,raw_draw]
        apply congrArg (STU.draw M).bind; funext m
        apply congrArg (STU.draw S).bind; funext s
        apply congrArg (fun v => ($ᵗ K) >>= v); funext z
        exact ih _ _ _
      · exact raw_pure ..
    · rcases t with ⟨i,ct⟩
      change raw _ _ _ (if ct ∈ _ then _ else _) = (if ct ∈ _ then _ else _)
      split
      · exact ih none h xs
      · by_cases eq : i = j
        · subst i
          simp only [dif_pos rfl,raw_bind,raw_hidden,pure_bind]
          exact ih _ _ _
        · simp only [dif_neg eq,raw_bind,raw_known,pure_bind]
          exact ih _ _ _

private theorem free_draw (d : ProbComp X) : Within knownCost (draw d : OracleComp (Spec M (C × S) K) X) 0 := by
  induction d using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨Nat.zero_le _,ih⟩

private theorem free_bind (d : ProbComp X) (k : X → OracleComp (Spec M (C × S) K) Y) (q : ℕ)
    (h : ∀ x, Within knownCost (k x) q) : Within knownCost (draw d >>= k) q :=
  Nat.zero_add q ▸ Within.bind (free_draw d) h

theorem run_budget (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (qF qD : ℕ) (hf : Within UQueryExtraction.fCost A qF) (hd : Within UQueryExtraction.dCost A qD) :
    Within knownCost (run P G j ks A h xs) (qF+qD) := by
  induction A using OracleComp.inductionOn generalizing h xs qF qD with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨cf,kf⟩ := hf
    obtain ⟨cd,kd⟩ := hd
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · apply free_bind; intro v; exact ih v h xs _ _ (kf v) (kd v)
    · exact ih (G t) h xs _ _ (kf _) (kd _)
    · change 1 ≤ qF at cf
      change Within knownCost (known t >>= _) _
      refine ⟨by change 1 ≤ qF+qD; omega,fun v => ?_⟩
      have a := ih v.1 h (t::xs) _ _ (kf v.1) (kd v.1)
      apply a.mono; change qF-1+qD ≤ qF+qD-1; omega
    · change Within knownCost (if r : (h.entries t).length < cap then _ else _) _
      split
      · apply free_bind; intro m; apply free_bind; intro s; apply free_bind; intro z
        exact ih _ _ _ _ _ (kf _) (kd _)
      · trivial
    · rcases t with ⟨i,ct⟩
      change 1 ≤ qD at cd
      change Within knownCost (if ct ∈ (h.entries i).map Prod.snd then _ else _) _
      split
      · apply (ih none h xs _ _ (kf none) (kd none)).mono; change qF+(qD-1) ≤ qF+qD; omega
      · split
        · refine ⟨Nat.zero_le _,fun v => ?_⟩
          apply (ih (some v) h xs _ _ (kf _) (kd _)).mono; change qF+(qD-1) ≤ qF+qD; omega
        · refine ⟨by change 1 ≤ qF+qD; omega,fun v => ?_⟩
          apply (ih (some v.1) h xs _ _ (kf _) (kd _)).mono; change qF+(qD-1) ≤ qF+qD-1; omega

/-- With one user, no decapsulation reveals an address the simulator must
route by a plaintext check. All known-address reads are public F queries. -/
theorem one_budget (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin 1) (ks : Keys 1 PK SK M)
    (A : OracleComp (Source 1 M S C R K) α) (h : Hist 1 cap (Address M C S)) (xs : List (Address M C S))
    (qF : ℕ) (hf : Within UQueryExtraction.fCost A qF) :
    Within knownCost (run P G j ks A h xs) qF := by
  induction A using OracleComp.inductionOn generalizing h xs qF with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨cf,kf⟩ := hf
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · apply free_bind; intro v; exact ih v h xs qF (kf v)
    · exact ih (G t) h xs qF (kf _)
    · exact ⟨cf,fun v => ih v.1 h (t::xs) _ (kf _)⟩
    · change Within knownCost (if r : (h.entries t).length < cap then _ else _) _
      split
      · apply free_bind; intro m; apply free_bind; intro s; apply free_bind; intro z
        exact ih _ _ _ qF (kf _)
      · trivial
    · rcases t with ⟨i,ct⟩
      change Within knownCost (if ct ∈ (h.entries i).map Prod.snd then _ else _) _
      split
      · exact ih none h xs qF (kf _)
      · simp only [dif_pos (Subsingleton.elim i j)]
        exact ⟨Nat.zero_le _,fun v => ih (some v) h xs qF (kf _)⟩

def knownLimit (u qF qD : ℕ) := qF + if u = 1 then 0 else qD

theorem known_budget (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (qF qD : ℕ) (hf : Within UQueryExtraction.fCost A qF) (hd : Within UQueryExtraction.dCost A qD) :
    Within knownCost (run P G j ks A h xs) (knownLimit u qF qD) := by
  by_cases e : u = 1
  · subst u; simpa only [knownLimit,if_true,Nat.add_zero] using one_budget P G j ks A h xs qF hf
  · simpa only [knownLimit,if_neg e] using run_budget P G j ks A h xs qF qD hf hd

end
end Frodo.Security.UCandidateMachine
