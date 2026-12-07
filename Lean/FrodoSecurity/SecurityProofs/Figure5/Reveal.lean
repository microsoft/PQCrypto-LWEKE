import SecurityProofs.Figure5.Public

/-! Extract the challenge message from a public G₂ query to the exact Figure 5
input. The participant simulates independent lazy hash tables, records every
G₂ address even on paths where the original observer aborts, and samples one
slot. It has no access to the secret key or encryption coins. -/
namespace Frodo.Security.Figure5Reveal
open OracleComp OracleSpec Games Figure5Public Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
variable {D R K SS PK SK C M S Z α X Y : Type}
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS]

def gCost : Unit ⊕ Unit → ℕ
  | .inl _ => 1
  | .inr _ => 0

abbrev Cache (D R K SS : Type) := (hashSpec D R K SS).QueryCache

def fetch (c : Cache D R K SS) (i : HashIndex) (a : (hashSpec D R K SS).domain i)
    (cont : (hashSpec D R K SS).range i → Cache D R K SS → ProbComp Y) : ProbComp Y :=
  match c i a with
  | some y => cont y c
  | none => ($ᵗ ((hashSpec D R K SS).range i)) >>= fun y => cont y (c.cacheQuery i a y)

/-- Completed public transcript, with locally memoized G₂ and F answers. -/
def log (p : Post R K SS α) : Cache D R K SS → List Bits → ProbComp (List Bits) :=
  p.construct' (fun _ _ xs => pure xs) (fun j a _ next c xs => match j,a,next with
    | .inl (),b,k => fetch c .G₂ b (fun y c' => k y c' (b::xs))
    | .inr (),b,k => fetch c .F b (fun y c' => k y c' xs)) (fun _ xs => pure xs)

private theorem certain_draw [SelectableType X] (f : X → ProbComp Y) (p : Y → Prop)
    (h : ∀ x, probEvent (f x) p = 1) : probEvent (($ᵗ X) >>= f) p = 1 := by
  simp only [probEvent_bind_eq_tsum,h,mul_one]
  exact tsum_probOutput_eq_one _ SelectableType.probFailure_selectElem

private theorem log_certain (p : Post R K SS α) (c : Cache D R K SS) (xs : List Bits) (a : Bits) (hit : a ∈ xs) :
    probEvent (log p c xs) (a ∈ ·) = 1 := by
  induction p using OracleComp.inductionOn generalizing c xs with
  | pure | failure => simp [log,OracleComp.construct',hit]
  | query_bind i x k ih =>
    rcases i with ⟨⟩ | ⟨⟩
    · change probEvent (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) c .G₂ x (fun y c1 => log (k y) c1 (x::xs))) _ = _
      unfold fetch
      cases hc : c .G₂ x with
      | some y => exact ih y c (x::xs) (List.mem_cons_of_mem x hit)
      | none =>
        exact certain_draw _ _ (fun y => ih y _ _ (List.mem_cons_of_mem x hit))
    · change probEvent (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) c .F x (fun y c1 => log (k y) c1 xs)) _ = _
      unfold fetch
      cases hc : c .F x with
      | some y => exact ih y c xs hit
      | none =>
        exact certain_draw _ _ (fun y => ih y _ _ hit)

private def agrees (a : Bits) (c l : Cache D R K SS) : Prop :=
  (∀ x, x ≠ a → c .G₂ x = l .G₂ x) ∧ (∀ x, c .F x = l .F x)

private theorem add_g {a : Bits} {c l : Cache D R K SS} (eq : agrees a c l) (b : Bits) (v : R×K) :
    agrees a (c.cacheQuery .G₂ b v) (l.cacheQuery .G₂ b v) := by
  constructor
  · intro x h; by_cases same : x=b <;> simp [QueryCache.cacheQuery,Function.update,same,eq.1 x h]
  · intro x; simp [QueryCache.cacheQuery,Function.update,eq.2 x]

private theorem add_f {a : Bits} {c l : Cache D R K SS} (eq : agrees a c l) (b : Bits) (v : SS) :
    agrees a (c.cacheQuery .F b v) (l.cacheQuery .F b v) := by
  constructor
  · intro x h; simp [QueryCache.cacheQuery,Function.update,eq.1 x h]
  · intro x; by_cases same : x=b <;> simp [QueryCache.cacheQuery,Function.update,same,eq.2 x]

private theorem lift_le (d : ProbComp X) (f : X → ProbComp Bool) (g : X → ProbComp Y) (p : Y → Prop)
    (le : ∀ y, probOutput (f y) true ≤ probEvent (g y) p) :
    probOutput (d >>= f) true ≤ probEvent (d >>= g) p := by
  simp only [probOutput_bind_eq_tsum,probEvent_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum fun x => mul_le_mul_left' (le x) _

/-- Until the first query of the challenge input, the locally simulated hash
tables agree with the true shared random oracles at every observed address. -/
private theorem watch_le (p : Post R K SS α) (a : Bits) (c l : Cache D R K SS) (xs : List Bits)
    (eq : agrees a c l) :
    probOutput (JointROM.close c (embed (watch a p))) true ≤ probEvent (log p l xs) (a ∈ ·) := by
  induction p using OracleComp.inductionOn generalizing c l xs with
  | pure | failure => simp [watch,embed,OracleComp.construct',JointROM.close,StateT.run'_eq]
  | query_bind j x k ih =>
    rcases j with ⟨⟩ | ⟨⟩
    · change probOutput (JointROM.close c (embed (if x = a then pure true else
        OracleComp.lift (query (spec:=Spec Bits Bits R K SS) (.inl ()) x) >>= fun y => watch a (k y)))) true ≤
        probEvent (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) l .G₂ x (fun y c1 => log (k y) c1 (x::xs))) _
      by_cases hit : x = a
      · subst x; rw [if_pos rfl]
        unfold fetch; cases hc : l .G₂ a with
        | some y => rw [log_certain _ _ _ a (List.mem_cons_self ..)]; exact probOutput_le_one
        | none =>
          apply probOutput_le_one.trans_eq
          symm; apply certain_draw
          intro y; exact log_certain (k y) _ _ a (List.mem_cons_self ..)
      · rw [if_neg hit]
        change probOutput (JointROM.close c ((liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .G₂) x)) >>= _)) true ≤ _
        unfold fetch
        cases h : l .G₂ x with
        | some y =>
          erw [JointROM.hit_step (H:=hashSpec D R K SS) c .G₂ x y ((eq.1 x hit).trans h)]
          exact ih y c l (x::xs) eq
        | none =>
          erw [JointROM.miss_step (H:=hashSpec D R K SS) c .G₂ x ((eq.1 x hit).trans h)]
          exact lift_le _ _ _ _ (fun y => ih y _ _ (x::xs) (add_g eq x y))
    · change probOutput (JointROM.close c ((liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .F) x)) >>= _)) true ≤
        probEvent (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) l .F x (fun y c1 => log (k y) c1 xs)) _
      unfold fetch
      cases h : l .F x with
      | some y =>
        erw [JointROM.hit_step (H:=hashSpec D R K SS) c .F x y ((eq.2 x).trans h)]
        exact ih y c l xs eq
      | none =>
        erw [JointROM.miss_step (H:=hashSpec D R K SS) c .F x ((eq.2 x).trans h)]
        exact lift_le _ _ _ _ (fun y => ih y _ _ xs (add_f eq x y))

theorem log_length (p : Post R K SS α) (c : Cache D R K SS) (xs : List Bits)
    (n : ℕ) (budget : Within gCost p n) (ys : List Bits) (mem : ys ∈ (log p c xs).support) : ys.length ≤ xs.length + n := by
  induction p using OracleComp.inductionOn generalizing c xs n with
  | pure | failure => change ys ∈ (pure xs : ProbComp _).support at mem; simp only [support_pure,Set.mem_singleton_iff] at mem; simp [mem]
  | query_bind j x k ih =>
    obtain ⟨hc,hk⟩ := budget
    rcases j with ⟨⟩ | ⟨⟩
    · change ys ∈ (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) c .G₂ x (fun y c1 => log (k y) c1 (x::xs))).support at mem
      unfold fetch at mem; change 1 ≤ n at hc
      have b : ys.length ≤ (x::xs).length + (n-1) := by
        cases h : c .G₂ x with
        | some v => rw [h] at mem; exact ih v c _ _ (hk v) mem
        | none =>
          rw [h] at mem; obtain ⟨v,_,hm⟩ := (mem_support_bind_iff ..).mp mem
          exact ih v _ _ _ (hk v) hm
      simp only [List.length_cons] at b; omega
    · change ys ∈ (fetch (D:=D) (R:=R) (K:=K) (SS:=SS) c .F x (fun y c1 => log (k y) c1 xs)).support at mem
      unfold fetch at mem
      cases h : c .F x with
      | some v => rw [h] at mem; exact ih v c _ _ (hk v) mem
      | none =>
        rw [h] at mem; obtain ⟨v,_,hm⟩ := (mem_support_bind_iff ..).mp mem
        exact ih v _ _ _ (hk v) hm

/-- Read the candidate plaintext bits between the fixed digest and salt fields.
Other bitstrings can produce an extra guess. -/
def parse (w : Wire PK C M S D K Z) (decode : Bits → Option M) (d : D) (s : S) (x : Bits) : Option M :=
  decode ((x.drop (w.digest d).length).take (x.length - (w.digest d).length - (w.salt s).length))

theorem parse_addr (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (d : D) (m : M) (s : S) :
    parse w decode d s (addr w m s d) = some m := by
  simp [parse,addr,List.append_assoc,left]

def guess {q : ℕ} [NeZero q] (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (dummy : M) (d : D) (s : S) (ys : List Bits) : ProbComp M := do
  let i ← Games.uniform (Fin q)
  return ((ys[i.val]?).bind (parse w decode d s)).getD dummy

private theorem lottery {q : ℕ} [NeZero q] (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (dummy : M) (d : D) (m : M) (s : S) (ys : List Bits)
    (hlen : ys.length ≤ q) (hit : addr w m s d ∈ ys) :
    1 ≤ (q:ℝ≥0∞) * probOutput (guess (q:=q) w decode dummy d s ys) m := by
  obtain ⟨n,hn,he⟩ := List.getElem_of_mem hit
  let i : Fin q := ⟨n,lt_of_lt_of_le hn hlen⟩
  let out := fun j : Fin q => ((ys[j.val]?).bind (parse w decode d s)).getD dummy
  have ok : out i = m := by simp [out,i,List.getElem?_eq_getElem hn,he,parse_addr w decode left]
  have one := Finset.single_le_sum (s:=Finset.univ) (f:=fun j : Fin q =>
       probOutput (uniform (Fin q)) j * probOutput (pure (out j) : ProbComp M) m) (fun _ _ => zero_le) (Finset.mem_univ i)
  have inv : (q:ℝ≥0∞)⁻¹ ≤ probOutput (guess (q:=q) w decode dummy d s ys) m := by
    rw [guess,probOutput_bind_eq_sum_fintype]
    change _ ≤ ∑ j, probOutput (uniform (Fin q)) j * probOutput (pure (out j) : ProbComp M) m
    apply le_trans _ one
    change _ ≤ probOutput (uniform (Fin q)) i * probOutput (pure (out i) : ProbComp M) m
    simp [ok,uniform,one_div]
  exact (ENNReal.mul_inv_cancel (by exact_mod_cast NeZero.ne q) (ENNReal.natCast_ne_top _)).symm.le.trans (mul_le_mul_left' inv _)

/-- Guess a public-query slot after running only the independent local tables. -/
def attempt {q : ℕ} [NeZero q] (w : Wire PK C M S D K Z) (decode : Bits → Option M) (dummy : M)
    (d : D) (s : S) (p : Post R K SS α) : ProbComp M :=
  log p (∅ : Cache D R K SS) [] >>= guess (q:=q) w decode dummy d s

/-- The exact public G₂ challenge input appears in the completed local log
whenever the seeded game observes it before stopping. -/
theorem fixed_log (w : Wire PK C M S D K Z) (pk : PK) (d : D) (r : R) (k : K)
    (m : M) (s : S) (p : Post R K SS α) :
    probOutput (JointROM.close (Figure5Public.initial (w.pk pk) (addr w m s d) d (r,k))
      (embed (watch (addr w m s d) p))) true ≤
      probEvent (log p (∅ : Cache D R K SS) []) (addr w m s d ∈ ·) := by
  let a := addr w m s d
  let ci := Figure5Public.initial (SS:=SS) (w.pk pk) a d (r,k)
  have ok : agrees a ci ∅ := by
    constructor
    · intro b ne; simp [ci,Figure5Public.initial,QueryCache.cacheQuery,Function.update,ne]
    · intro b; simp [ci,Figure5Public.initial,QueryCache.cacheQuery,Function.update]
  exact watch_le p a ci ∅ [] ok

theorem fixed_bound {q : ℕ} [NeZero q] (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (dummy : M) (pk : PK) (d : D) (r : R) (k : K)
    (m : M) (s : S) (p : Post R K SS α) (budget : Within gCost p q) :
    (probOutput (JointROM.close (Figure5Public.initial (w.pk pk) (addr w m s d) d (r,k)) (embed (watch (addr w m s d) p))) true).toReal ≤
      (q:ℝ) * (probOutput (attempt (q:=q) w decode dummy d s p) m).toReal := by
  let a := addr w m s d
  let ci := Figure5Public.initial (SS:=SS) (w.pk pk) a d (r,k)
  suffices h : probOutput (JointROM.close ci (embed (watch a p))) true ≤ (q:ℝ≥0∞) * probOutput (attempt (q:=q) w decode dummy d s p) m by
    simpa only [ENNReal.toReal_mul,ENNReal.toReal_natCast] using ENNReal.toReal_mono
      (ENNReal.mul_ne_top (ENNReal.natCast_ne_top _) probOutput_ne_top) h
  apply (fixed_log w pk d r k m s p).trans
  unfold attempt
  rw [probEvent_eq_tsum_ite,probOutput_bind_eq_tsum,←ENNReal.tsum_mul_left]
  apply ENNReal.tsum_le_tsum; intro ys
  by_cases hit : a ∈ ys
  · rw [if_pos hit]
    by_cases hs : ys ∈ (log p (∅ : Cache D R K SS) []).support
    · have len : ys.length ≤ q := by simpa using log_length p _ [] q budget ys hs
      have gg := lottery (q:=q) w decode left dummy d m s ys len hit
      simpa only [mul_left_comm,mul_one] using mul_le_mul_left' gg (probOutput (log p (∅ : Cache D R K SS) []) ys)
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp hs]
  · simp [show addr w m s d ∉ ys from hit]

variable [Fintype S] [Nonempty S]

/-- The ordinary OW participant receives only the public key and a base
ciphertext. It supplies the independent salt, session word, digest and simulated
oracles, then decodes a uniformly chosen G₂-query slot. -/
def attack {q : ℕ} [NeZero q] (w : Wire PK C M S D K Z) (decode : Bits → Option M) (dummy : M)
    (A : PK → Observe C S R K SS) (pk : PK) (ct : C) : ProbComp M := do
  let s ← Games.uniform S
  let z ← $ᵗ SS
  let d ← $ᵗ D
  attempt (q:=q) w decode dummy d s (A pk (ct,s) z)

end
end Frodo.Security.Figure5Reveal
