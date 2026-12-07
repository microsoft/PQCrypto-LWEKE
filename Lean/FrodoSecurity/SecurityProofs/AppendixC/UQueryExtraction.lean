import SecurityProofs.AppendixC.Lemma2Corrected
import SecurityProofs.AppendixC.URepeatedEvent

/-! Extraction from the public final-hash queries of an adaptive multi-user
attacker that has no decapsulation calls. Both its explicit failure and an
excess challenge terminate the transcript, retaining all earlier guesses. -/
namespace Frodo.Security.UQueryExtraction
open OracleComp OracleSpec Games UChallenge UChallengeGame STChallenge DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1400000
variable {PK SK M S C R K α β : Type}
abbrev Target (u : ℕ) (M S C R : Type) := STCoinReplace.Full u M S C R
abbrev Table (M S C K : Type) := UChallenge.Cache (Address M C S) K

def fCost : (ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr (.inr ())) => 1
  | _ => 0

def gCost : (ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr (.inl ())) => 1
  | _ => 0

def dCost : (ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

def coins (d : ProbComp α) : OracleComp (Target u M S C R) α :=
  (liftM d : PublicComp (STCoinReplace.H M S R) α).liftComp (Target u M S C R)

variable [DecidableEq M] [DecidableEq C] [DecidableEq S] [SelectableType K]

/-- The OW participant forwards G, privately caches F, and supplies an
independent uniform key on each successful Figure 6 challenge. -/
def record (A : OracleComp (Source u M S C R K) α) :
    Counter u cap → Table M S C K → List M → OracleComp (Target u M S C R) (List M) :=
  A.construct' (fun _ _ _ xs => pure xs) (fun i x _ next st F xs => match i,x,next with
    | .inl (.inl n),t,k => OracleComp.lift (query (spec:=Target u M S C R) (.inl (.inl n)) t) >>= fun y => k y st F xs
    | .inl (.inr (.inl ())),a,k => OracleComp.lift (query (spec:=Target u M S C R) (.inl (.inr ())) a) >>= fun y => k y st F xs
    | .inl (.inr (.inr ())),a,k => match F () a with
      | some z => k z st F (a.1 :: xs)
      | none => coins ($ᵗ K) >>= fun z => k z st (F.cacheQuery () a z) (a.1 :: xs)
    | .inr (.inl ()),j,k => if room : (st.entries j).length < cap then do
        let ct ← OracleComp.lift (query (spec:=Target u M S C R) (.inr (.inl ())) j)
        let z ← coins ($ᵗ K)
        k (ct,z) (st.record j () room) F xs
      else pure xs
    | .inr (.inr ()),_,_ => pure xs)
    (fun _ _ xs => pure xs)

def solver {u q : ℕ} [NeZero u] [NeZero q] (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pk : Fin u → PK) :
    OracleComp (Target u M S C R) (Fin u × M) := do
  let xs ← record (A pk) (Hist.empty : Counter u cap) ∅ []
  let i ← coins (Games.uniform (Fin u × Fin q))
  return (i.1,xs.getD i.2 dummy)

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

/-- Conditional on G and the public keys, this is the completed log of public
plaintext candidates and the private Figure 6 transcript behind the replies. -/
def trace (P : STU.Base PK SK C M R) (G : M × S → R) (pub : Fin u → PK)
    (A : OracleComp (Source u M S C R K) α) :
    Hist u cap M → Table M S C K → List M → ProbComp (List M × Hist u cap M) :=
  A.construct' (fun _ h _ xs => pure (xs,h)) (fun i x _ next h F xs => match i,x,next with
    | .inl (.inl n),t,k => OracleComp.lift (query (spec:=unifSpec) n t) >>= fun y => k y h F xs
    | .inl (.inr (.inl ())),a,k => k (G a) h F xs
    | .inl (.inr (.inr ())),a,k => match F () a with
      | some z => k z h F (a.1 :: xs)
      | none => ($ᵗ K) >>= fun z => k z h (F.cacheQuery () a z) (a.1 :: xs)
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← Games.uniform M
        let s ← Games.uniform S
        let z ← $ᵗ K
        k ((P.enc (pub j) m (G (m,s)),s),z) (h.record j m room) F xs
      else pure (xs,h)
    | .inr (.inr ()),_,_ => pure (xs,h))
    (fun h _ xs => pure (xs,h))

def found (l : List M) (h : Hist u cap M) : Prop := ∃ j, ∃ m ∈ l, m ∈ h.entries j

/-- The list experiment sees both predicates only through final scoring. -/
def logged (P : STU.Base PK SK C M R) (G : M × S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) : ProbComp Bool := do
  let keys ← STEventTrace.keys P.keygen u
  let pk := fun j => (keys j).1
  let (xs,h) ← trace P G pk (A pk) (Hist.empty : Hist u cap M) ∅ []
  return decide (found xs h)

theorem fixed_draw (G : M × S → R) (d : ProbComp α) (k : α → PublicComp (STCoinReplace.H M S R) β) :
    fixed G (liftM d >>= k) = (d >>= fun x => fixed G (k x)) := by
  simp only [fixed,simulateQ_bind,unif_forward,Function.comp_def]

private theorem fixed_coins (P : STU.Base PK SK C M R) (G : M × S → R) (ks : Fin u → PK × SK)
    (d : ProbComp α) (f : α → OracleComp (Target u M S C R) (Fin u × M)) (h : Hist u cap M) :
    fixed G (STSecret.play P true ks (coins d >>= f) h) =
      (d >>= fun x => fixed G (STSecret.play P true ks (f x) h)) := by
  induction d using OracleComp.inductionOn with
  | pure x => simp [coins]
  | failure => simp [coins,STSecret.play,OracleComp.construct',fixed]
  | query_bind n t k ih =>
    cases t
    change fixed G (coin n () >>= _) =
      ((OracleComp.lift (query (spec:=unifSpec) n ()) >>= k) >>= _)
    rw [MixedROM.fixed_coin,bind_assoc]
    congr 1
    exact funext ih

private theorem run_record (P : STU.Base PK SK C M R) (G : M × S → R) (keys : Fin u → PK × SK)
    (A : OracleComp (Source u M S C R K) α) (fin : List M → OracleComp (Target u M S C R) (Fin u × M))
    (h : Hist u cap M) (st : Counter u cap) (F : Table M S C K) (xs : List M)
    (same : ∀ j, (st.entries j).length = (h.entries j).length) :
    fixed G (STSecret.play P true keys (record A st F xs >>= fin) h) =
    (trace P G (fun j => (keys j).1) A h F xs >>= fun (l,h') =>
      fixed G (STSecret.play P true keys (fin l) h')) := by
  induction A using OracleComp.inductionOn generalizing h st F xs with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · cases x
      change fixed G (coin n () >>= _) = ((OracleComp.lift (query (spec:=unifSpec) n ()) >>= _) >>= _)
      rw [MixedROM.fixed_coin,bind_assoc]
      congr 1; funext y; exact ih y _ _ _ _ same
    · change fixed G (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) (.inr ()) x) >>= _) = _
      simp only [fixed,simulateQ_query_bind]
      exact ih (G x) _ _ _ _ same
    · change fixed G (STSecret.play P true keys ((match F () x with | some z => _ | none => _) >>= fin) h) =
        ((match F () x with | some z => _ | none => _) >>= _)
      cases e : F () x with
      | none => simp only [bind_assoc,fixed_coins]; congr 1; funext z; exact ih z _ _ _ _ same
      | some z => exact ih z _ _ _ _ same
    · by_cases room : (h.entries x).length < cap
      · have rr := (same x).symm ▸ room
        change fixed G (STSecret.play P true keys ((if r : (st.entries x).length < cap then _ else _) >>= _) h) =
          ((if r : (h.entries x).length < cap then _ else _) >>= _)
        rw [dif_pos rr,dif_pos room]
        change fixed G (if r : (h.entries x).length < cap then _ else _) = _
        rw [dif_pos room]
        simp only [fixed_draw,MixedROM.fixed_read,bind_assoc,pure_bind]
        congr 1; funext m; congr 1; funext s
        change fixed G (STSecret.play P true keys ((coins ($ᵗ K) >>= fun z =>
          record (k ((P.enc (keys x).1 m (G (m,s)),s),z)) (st.record x () rr) F xs) >>= fin)
          (h.record x m room)) = _
        rw [bind_assoc,fixed_coins]; congr 1; funext z
        apply ih
        intro j
        by_cases e : j = x
        · subst j; simp [same]
        · simp [e,same]
      · have rr : ¬ (st.entries x).length < cap := (same x).symm ▸ room
        change fixed G (STSecret.play P true keys ((if r : (st.entries x).length < cap then _ else _) >>= _) h) =
          ((if r : (h.entries x).length < cap then _ else _) >>= _)
        rw [dif_neg rr,dif_neg room]; rfl
    · rfl

private theorem trace_length (P : STU.Base PK SK C M R) (G : M × S → R) (pk : Fin u → PK)
    (A : OracleComp (Source u M S C R K) α) (n : ℕ) (bound : Within fCost A n)
    (h : Hist u cap M) (F : Table M S C K) (xs : List M)
    (z : List M × Hist u cap M) (mem : z ∈ (trace P G pk A h F xs).support) :
    z.1.length ≤ xs.length + n := by
  induction A using OracleComp.inductionOn generalizing h F xs n with
  | pure a => change z ∈ (pure (xs,h) : ProbComp _).support at mem; simp only [support_pure, Set.mem_singleton_iff] at mem; simp [mem]
  | failure => change z ∈ (pure (xs,h) : ProbComp _).support at mem; simp only [support_pure, Set.mem_singleton_iff] at mem; simp [mem]
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := bound
    rcases i with (t|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · change z ∈ ((_ >>= fun y => trace P G pk (k y) h F xs) : ProbComp _).support at mem
      obtain ⟨w,_,hw⟩ := (mem_support_bind_iff ..).mp mem
      exact ih w n (hk w) h F xs hw
    · exact ih (G x) n (hk _) h F xs mem
    · change z ∈ (match F () x with | some y => trace P G pk (k y) h F (x.1 :: xs) | none => _).support at mem
      change 1 ≤ n at hc
      cases e : F () x with
      | some w =>
        rw [e] at mem
        have b := ih w (n-1) (hk w) h F (x.1 :: xs) mem
        simp only [List.length_cons] at b; omega
      | none =>
        rw [e] at mem
        obtain ⟨w,_,hw⟩ := (mem_support_bind_iff ..).mp mem
        have b := ih w (n-1) (hk w) h (F.cacheQuery () x w) (x.1 :: xs) hw
        simp only [List.length_cons] at b; omega
    · change z ∈ (if room : (h.entries x).length < cap then _ else pure (xs,h) : ProbComp _).support at mem
      split at mem
      next room =>
        obtain ⟨m,_,hm⟩ := (mem_support_bind_iff ..).mp mem
        obtain ⟨s,_,hs⟩ := (mem_support_bind_iff ..).mp hm
        obtain ⟨y,_,hy⟩ := (mem_support_bind_iff ..).mp hs
        exact ih _ n (hk _) (h.record x m room) F xs hy
      next => simp only [support_pure, Set.mem_singleton_iff] at mem; simp [mem]
    · change z ∈ (pure (xs,h) : ProbComp _).support at mem
      simp only [support_pure, Set.mem_singleton_iff] at mem; simp [mem]

private def lottery {u q : ℕ} [NeZero u] [NeZero q] (dummy : M) (l : List M) (h : Hist u cap M) : ProbComp Bool := do
  let i ← Games.uniform (Fin u × Fin q)
  return decide (l.getD i.2 dummy ∈ h.entries i.1)

private theorem lottery_bound {u q : ℕ} [NeZero u] [NeZero q] (dummy : M) (l : List M) (h : Hist u cap M)
    (hl : l.length ≤ q) :
    probOutput (pure (decide (found l h)) : ProbComp Bool) true ≤
      (u*q:ℕ) * probOutput (lottery (q:=q) dummy l h) true := by
  by_cases hit : found l h
  · obtain ⟨j,m,hlm,hm⟩ := hit
    have hit : found l h := ⟨j,m,hlm,hm⟩
    obtain ⟨n,hn,he⟩ := List.getElem_of_mem hlm
    let i : Fin q := ⟨n,lt_of_lt_of_le hn hl⟩
    have sel : l.getD i dummy = m := by simpa [i,List.getD_getElem?,hn] using he
    let g : (Fin u × Fin q) → ProbComp Bool := fun t => pure (decide (l.getD t.2 dummy ∈ h.entries t.1))
    have one := Finset.single_le_sum (s:=Finset.univ) (f:=fun t : Fin u × Fin q =>
      probOutput (Games.uniform (Fin u × Fin q)) t * probOutput (g t) true) (fun _ _ => zero_le) (Finset.mem_univ (j,i))
    have step : ((u*q : ℕ) : ℝ≥0∞)⁻¹ ≤ probOutput (lottery (q:=q) dummy l h) true := by
      rw [lottery,probOutput_bind_eq_sum_fintype]
      simp only [List.getD_eq_getElem?_getD] at sel
      simpa [g,sel,hm,Games.uniform, Fintype.card_prod, one_div] using one
    simp only [hit,decide_true,probOutput_pure,ite_true]
    calc
      (1 : ℝ≥0∞) = ((u*q : ℕ):ℝ≥0∞) * ((u*q : ℕ):ℝ≥0∞)⁻¹ :=
        (ENNReal.mul_inv_cancel (by exact_mod_cast Nat.mul_ne_zero (NeZero.ne u) (NeZero.ne q)) (ENNReal.natCast_ne_top _)).symm
      _ ≤ _ := mul_le_mul_left' step _
  · simp [hit]

private theorem bind_bound (p : ProbComp X) (f g : X → ProbComp Bool) (scale : ℝ≥0∞)
    (h : ∀ x ∈ p.support, probOutput (f x) true ≤ scale * probOutput (g x) true) :
    probOutput (p >>= f) true ≤ scale * probOutput (p >>= g) true := by
  simp only [probOutput_bind_eq_tsum,← ENNReal.tsum_mul_left]
  apply ENNReal.tsum_le_tsum
  intro x
  by_cases has : x ∈ p.support
  · simpa only [mul_left_comm] using mul_le_mul_left' (h x has) (probOutput p x)
  · simp [(not_mem_support_iff_probOutput_eq_zero p x).mp has]

theorem logged_to_solver {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (G : M × S → R) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hf : ∀ pk, Within fCost (A pk) q) :
    probOutput (logged P G u cap A) true ≤ (u*q:ℕ) *
      probOutput (fixed G (STSecret.game P true u cap (solver (q:=q) cap dummy A))) true := by
  unfold STSecret.game
  rw [STEventTrace.lift_keys,fixed_draw]
  unfold logged
  apply bind_bound
  intro ks _
  let pk := fun j => (ks j).1
  unfold solver
  rw [run_record P G ks (A pk) _ _ _ _ _ (by intro; rfl)]
  apply bind_bound
  intro z hz
  obtain ⟨l,h⟩ := z
  dsimp only
  rw [fixed_coins]
  have b := trace_length P G pk (A pk) q (hf pk) Hist.empty ∅ [] (l,h) hz
  exact lottery_bound dummy l h (by simpa using b)

/-- No final-hash reads means that no public candidate is available, even if
the observer requests arbitrarily many challenges. -/
theorem logged_no_F (P : STU.Base PK SK C M R) (G : M × S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (hf : ∀ pk, Within fCost (A pk) 0) :
    probOutput (logged P G u cap A) true = 0 := by
  apply (not_mem_support_iff_probOutput_eq_zero _ _).mp
  intro mem
  obtain ⟨ks,_,ht⟩ := (mem_support_bind_iff ..).mp mem
  obtain ⟨⟨xs,h⟩,hx,score⟩ := (mem_support_bind_iff ..).mp ht
  let pk := fun j => (ks j).1
  have b := trace_length P G pk (A pk) 0 (hf pk) (cap:=cap) Hist.empty ∅ [] (xs,h) hx
  have empty : xs = [] := List.length_eq_zero_iff.mp (by simpa using b)
  subst xs
  simp [found] at score

private def srcWeight (g : ℕ) : (ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr (.inl ())) => g
  | _ => 0
private def tgtWeight (g p : ℕ) : (ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr ()) => g
  | .inr (.inr ()) => p
  | _ => 0

private theorem free_coins (d : ProbComp α) (g p : ℕ) :
    Within (tgtWeight g p) (coins (u:=u) (M:=M) (S:=S) (R:=R) (C:=C) d) 0 := by
  induction d using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind n t k ih => exact ⟨Nat.zero_le _,ih⟩

private theorem record_budget (A : OracleComp (Source u M S C R K) α) (g p n : ℕ)
    (hyp : Within (srcWeight g) A n) (st : Counter u cap) (F : Table M S C K) (xs : List M) :
    Within (tgtWeight g p) (record A st F xs) n := by
  induction A using OracleComp.inductionOn generalizing st F xs n with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := hyp
    rcases i with (t|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)
    · exact ⟨hc,fun y => ih y _ (hk y) _ _ _⟩
    · exact ⟨hc,fun y => ih y _ (hk y) _ _ _⟩
    · change Within _ (match F () x with | some z => _ | none => _) _
      cases e : F () x with
      | some z => exact ih z n (hk z) _ _ _
      | none =>
        exact (Within.bind (free_coins ($ᵗ K) _ _) (fun z => ih z n (hk z) _ _ _)).mono (by omega)
    · change Within _ (if room : (st.entries x).length < cap then _ else pure xs) n
      split
      · exact ⟨Nat.zero_le _,fun ct => (Within.bind (free_coins ($ᵗ K) _ _)
            (fun z => ih (ct,z) n (hk _) _ _ _)).mono (by change 0+n ≤ n-0; omega)⟩
      · trivial
    · trivial

private theorem solver_weight {q u : ℕ} [NeZero u] [NeZero q] (cap : ℕ) (d : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pk : Fin u → PK) (g p n : ℕ)
    (bound : Within (srcWeight g) (A pk) n) :
    Within (tgtWeight g p) (solver (q:=q) cap d A pk) n := by
  apply (Within.bind (record_budget (A pk) g p n bound _ _ _) (fun _ => (Within.bind
    (free_coins (Games.uniform (Fin u × Fin q)) g p) (fun _ => (by trivial : Within _ (pure (_,_)) 0))))).mono
  omega

/-- The solver never uses the target plaintext-checking interface. -/
theorem solver_no_pco {q u : ℕ} [NeZero u] [NeZero q] (cap : ℕ) (d : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pk : Fin u → PK) :
    Within USimulation.pcoCost (solver (q:=q) cap d A pk) 0 := by
  have eq : tgtWeight 0 1 = USimulation.pcoCost (ι:=Unit) := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  rw [←eq]; apply solver_weight
  induction (A pk) using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih => rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> exact ⟨Nat.zero_le _,ih⟩

/-- Each source G call is forwarded once. Private hash answers, challenge
keys and the final choice consume no G calls. -/
theorem solver_g_budget {q u : ℕ} [NeZero u] [NeZero q] (cap : ℕ) (d : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pk : Fin u → PK) (n : ℕ)
    (bound : Within gCost (A pk) n) :
    Within STEventTrace.hashCost (solver (q:=q) cap d A pk) n := by
  have eq : tgtWeight 1 0 = STEventTrace.hashCost := by
    funext i; rcases i with (t|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  rw [←eq]; exact solver_weight cap d A pk 1 0 n bound

variable [Fintype C] [Fintype R] [Fintype K] [DecidableEq R]
  [Nonempty R] [Nonempty K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Quantitative extraction against Figure 7 in the shared ROM. The two
uniform indices cost a factor of users times the maximum number of public
final-hash queries. The candidate may precede its matching challenge. -/
theorem logged_to_owPCA {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hf : ∀ pk, Within fCost (A pk) q) :
    mean (fun G : M × S → R => searchAdvantage (logged P G u cap A)) ≤ ((u*q:ℕ):ℝ) *
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap
        (fun pk => STSecret.withG (solver (q:=q) cap dummy A pk)))) := by
  rw [STSecret.game_secret]
  unfold searchAdvantage
  calc
    _ ≤ mean (fun G : M × S → R => ((u*q:ℕ):ℝ) *
          (probOutput (fixed G (STSecret.game P true u cap (solver (q:=q) cap dummy A))) true).toReal) := by
      apply mean_le
      intro G
      have hb := ENNReal.toReal_mono (ENNReal.mul_ne_top (ENNReal.natCast_ne_top _) probOutput_ne_top)
          (logged_to_solver P G cap dummy A hf)
      simpa only [ENNReal.toReal_mul,ENNReal.toReal_natCast] using hb
    _ = ((u*q:ℕ):ℝ) * mean (fun G : M × S → R =>
        (probOutput (fixed G (STSecret.game P true u cap (solver (q:=q) cap dummy A))) true).toReal) := by
      simp only [mean,← Finset.mul_sum,mul_div_assoc]
    _ = _ := congrArg (fun x : ℝ => ((u*q:ℕ):ℝ) * x)
      (MixedROM.runROM_as_mean (STSecret.game P true u cap (solver (q:=q) cap dummy A)) true).symm

end
end Frodo.Security.UQueryExtraction
