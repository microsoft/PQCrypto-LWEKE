import SecurityProofs.GHS.Solver

/-! On-demand sampling for the multi-user OW-PCA solver. One cache serves
all users, including decapsulations before or after a public H query.
The proof averages over full tables only after fixing the public G table. -/
namespace Frodo.Security.GHS.Extract
open Games OracleComp OracleSpec UChallenge UChallengeGame USimulation
open DeferredSampling UCCAAverage
open scoped Classical
noncomputable section
set_option maxHeartbeats 1000000

variable {PK SK M C S R K α : Type} {u cap : ℕ}

abbrev Cell (PK M C S : Type) := ((PK × C) × S) × Option M
abbrev CellCache (PK M C S K : Type) := UChallenge.Cache (Cell PK M C S) K

private abbrev mass (p : ProbComp Bool) := (probOutput p true).toReal

private theorem mixed_bind {X T : Type} [Fintype X] [Fintype T] (d : ProbComp X)
    (a : X → ProbComp Bool) (b : T → X → ProbComp Bool)
    (h : ∀ x, mass (a x) = mean (fun t => mass (b t x))) :
    mass (d >>= a) = mean (fun t => mass (d >>= b t)) := by
  simp only [mass,bind_mass,mean_expect]
  exact congrArg (expect d) (funext h)

def complete (c : UChallenge.Cache D K) (T : D → K) (x : D) : K :=
  (c () x).getD (T x)

theorem complete_update [DecidableEq D] (c : UChallenge.Cache D K)
    (x : D) (miss : c () x = none) (y : K) (T : D → K) :
    complete c (Function.update T x y) = complete (c.cacheQuery () x y) T := by
  funext z
  by_cases eq : z = x
  · subst z
    simp [complete,miss]
  · simp [complete,eq]

variable [DecidableEq PK] [DecidableEq M] [DecidableEq C] [DecidableEq S] [SelectableType K]

def lazyCell : CellReader (CellCache PK M C S K) u PK M S C R K :=
  fun cache x k => match cache () x with
    | some y => k y cache
    | none => Theorem7.draw ($ᵗ K) fun y => k y (cache.cacheQuery () x y)

private theorem lazyCell_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (coins : ∀ n, w (.inl (.inl n)) = 0) (cache : CellCache PK M C S K) (x : Cell PK M C S)
    (k : K → CellCache PK M C S K → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M))
    (q : ℕ) (h : ∀ v c, Within w (k v c) q) : Within w (lazyCell cache x k) q := by
  unfold lazyCell
  split
  · exact h _ _
  · exact Theorem7.draw_budget w coins _ _ _ fun _ => h _ _

variable [NeZero u]

/-- Each explicit H query or legal decapsulation accesses one private
cell. Repeated accesses to a cell consume no fresh private randomness. -/
def lazyBody (cache : CellCache PK M C S K) (p : Fin u → PK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α) :
    Hist u cap ((PK × C) × S) → List (Address M (PK × C) S) →
      OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) :=
  bodyWith lazyCell p dummy a cache

theorem lazyBody_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (coins : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
    (cache : CellCache PK M C S K) (p : Fin u → PK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap ((PK × C) × S)) (xs : List (Address M (PK × C) S))
    (q : ℕ) (ha : Within (charge w) a q) :
    Within w (lazyBody cache p dummy a h xs) q :=
  body_budget w coins chal _ (lazyCell_budget w coins) cache p dummy a h xs q ha

variable [Fintype PK] [Fintype M] [Fintype S] [Fintype C] [Fintype K]
  [Nonempty M] [Nonempty S] [Nonempty K]

private abbrev play (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (hist : Hist u cap M)
    (a : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) : ProbComp Bool :=
  fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks) a) hist)

omit [NeZero u] in
private theorem lazyCell_fixed (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (hist : Hist u cap M)
    (cache : CellCache PK M C S K) (x : Cell PK M C S)
    (k : K → CellCache PK M C S K → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M))
    (l : K → (Cell PK M C S → K) → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M))
    (ih : ∀ y c, mass (play P g ks hist (k y c)) =
      mean (fun T => mass (play P g ks hist (l y (complete c T))))) :
    mass (play P g ks hist (lazyCell cache x k)) =
      mean (fun T => mass (play P g ks hist (l (complete cache T x) (complete cache T)))) := by
  unfold lazyCell
  cases hit : cache () x with
  | some y =>
    have same (T) : complete cache T x = y := by simp [complete,hit]
    simp only [same]
    exact ih y cache
  | none =>
    have fresh (T) : complete cache T x = T x := by simp [complete,hit]
    simp only [fresh]
    rw [MixedROM.swap_mean x (fun T y => mass (play P g ks hist (l y (complete cache T))))]
    change mass (fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (fun j => (ks j).1)
      (Theorem7.draw ($ᵗ K) _)) hist)) = _
    rw [Theorem7.draw_fixed]
    unfold mass
    rw [uniform_then]
    apply congrArg mean
    funext y
    simp only [complete_update cache x hit]
    exact ih y _

omit [NeZero u] [Fintype PK] [Fintype C] [Fintype K] [Nonempty K] [DecidableEq S] in
private theorem challenge_play (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (hist : Hist u cap M) (j : Fin u)
    (k : C × S → K → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    play P g ks hist (OracleComp.lift (query (spec := Theorem7.Source u PK M S C R)
      (.inr (.inl ())) j) >>= fun ct => Theorem7.draw ($ᵗ K) (k ct)) =
    if room : (hist.entries j).length < cap then do
      let m ← Games.uniform M
      let s ← Games.uniform S
      let z ← $ᵗ K
      let c := P.enc (pub ks j) m (g (m,s) (pub ks j))
      play P g ks (hist.record j m room) (k (c,s) z)
    else failure := by
  change fixed g (if r : (hist.entries j).length < cap then _ else failure) = _
  split
  · change fixed g (liftM (Games.uniform M) >>= _) = _
    rw [UQueryExtraction.fixed_draw]
    congr 1
    funext m
    change fixed g (liftM (Games.uniform S) >>= _) = _
    rw [UQueryExtraction.fixed_draw]
    congr 1
    funext s
    change fixed g (read (m,s) >>= _) = _
    rw [MixedROM.fixed_read]
    exact Theorem7.draw_fixed P ks _ g _ _
  · rfl

private theorem lazy_fixed_cache (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap ((PK × C) × S)) (xs : List (Address M (PK × C) S))
    (hist : Hist u cap M) (cache : CellCache PK M C S K) :
    mass (play P g ks hist (lazyBody cache (pub ks) dummy a h xs)) =
      mean (fun T => mass (play P g ks hist (body (complete cache T) (pub ks) dummy a h xs))) := by
  induction a using OracleComp.inductionOn generalizing cache h xs hist with
  | pure | failure =>
    exact (mean_const (X := Cell PK M C S → K)
      (mass (play P g ks hist (pure (pick (pub ks) dummy h.entries xs))))).symm
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · cases t
      let next := fun y => STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (lazyBody cache (pub ks) dummy (k y) h xs)) hist
      let eager := fun T y => STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (body (complete cache T) (pub ks) dummy (k y) h xs)) hist
      change mass (fixed g (coin n () >>= next)) =
        mean (fun T => mass (fixed g (coin n () >>= eager T)))
      simp_rw [MixedROM.fixed_coin]
      exact mixed_bind _ _ _ (fun y => ih y h xs hist cache)
    · rcases t with ⟨⟨pk,m⟩,s⟩
      let next := fun row : PK → R => STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (lazyBody cache (pub ks) dummy (k (row pk)) h xs)) hist
      let eager := fun T (row : PK → R) => STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (body (complete cache T) (pub ks) dummy (k (row pk)) h xs)) hist
      change mass (fixed g (read (m,s) >>= next)) =
        mean (fun T => mass (fixed g (read (m,s) >>= eager T)))
      simp_rw [MixedROM.fixed_read]
      exact ih _ _ _ _ _
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      let ct := ((pk,c),s)
      let slot := fun ok : Bool => (ct, if ok then none else some m)
      let log := fun ok : Bool => if ok then (m,ct)::xs else xs
      let next := fun ok (y : K) cache' => lazyBody cache' (pub ks) dummy (k y) h (log ok)
      let eager := fun ok (y : K) T => body T (pub ks) dummy (k y) h (log ok)
      change mass (play P g ks hist (check (pub ks) m ct fun ok =>
          lazyCell cache (slot ok) (next ok))) =
        mean (fun T => mass (play P g ks hist (check (pub ks) m ct fun ok =>
          eager ok (complete cache T (slot ok)) (complete cache T))))
      unfold play
      simp_rw [check_fixed]
      let ok := accepted (decoder P g ks) (m,ct)
      exact lazyCell_fixed P g ks hist cache (slot ok) (next ok) (eager ok)
        (fun y c => ih y h (log ok) hist c)
    · let ask := OracleComp.lift (query (spec := Theorem7.Source u PK M S C R) (.inr (.inl ())) t)
      let next := fun (r : (h.entries t).length < cap) (ct : C × S) z =>
        lazyBody cache (pub ks) dummy (k (ct,z)) (h.record t ((pub ks t,ct.1),ct.2) r) xs
      let eager := fun T (r : (h.entries t).length < cap) (ct : C × S) z =>
        body (complete cache T) (pub ks) dummy (k (ct,z)) (h.record t ((pub ks t,ct.1),ct.2) r) xs
      let stop : OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) :=
        pure (pick (pub ks) dummy h.entries xs)
      change mass (play P g ks hist (if r : (h.entries t).length < cap then
          ask >>= fun ct => Theorem7.draw ($ᵗ K) (next r ct) else stop)) =
        mean (fun T => mass (play P g ks hist (if r : (h.entries t).length < cap then
          ask >>= fun ct => Theorem7.draw ($ᵗ K) (eager T r ct) else stop)))
      by_cases r : (h.entries t).length < cap
      · simp only [dite_eq_left r]
        rw [challenge_play P g ks hist t (next r)]
        conv_rhs =>
          arg 1
          ext T
          rw [challenge_play P g ks hist t (eager T r)]
        by_cases room : (hist.entries t).length < cap
        · simp only [dite_eq_left room]
          apply mixed_bind
          intro m
          apply mixed_bind
          intro s
          apply mixed_bind
          intro z
          exact ih _ _ _ _ _
        · simp only [dite_eq_right room,mean_const]
      · simp only [dite_eq_right r,mean_const]
    · rcases t with ⟨j,c,s⟩
      let ct := ((pub ks j,c),s)
      let next := fun y cache' => lazyBody cache' (pub ks) dummy (k (some y)) h xs
      let eager := fun y T => body T (pub ks) dummy (k (some y)) h xs
      change mass (play P g ks hist (if ct ∈ h.entries j then
          lazyBody cache (pub ks) dummy (k none) h xs else lazyCell cache (ct,none) next)) =
        mean (fun T => mass (play P g ks hist (if ct ∈ h.entries j then
          body (complete cache T) (pub ks) dummy (k none) h xs
          else eager (complete cache T (ct,none)) (complete cache T))))
      by_cases blocked : ct ∈ h.entries j
      · simp only [ite_eq_left blocked]
        exact ih none h xs hist cache
      · simp only [ite_eq_right blocked]
        exact lazyCell_fixed P g ks hist cache (ct,none) next eager
          (fun y c => ih (some y) h xs hist c)

/-- The empty-cache solver has the same success probability as drawing
an entire private table, even conditional on all public coins and keys. -/
theorem lazy_fixed (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap ((PK × C) × S)) (xs : List (Address M (PK × C) S))
    (hist : Hist u cap M) :
    (probOutput (fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (pub ks) (lazyBody ∅ (pub ks) dummy a h xs)) hist)) true).toReal =
    mean (fun T => (probOutput (fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (pub ks) (body T (pub ks) dummy a h xs)) hist)) true).toReal) :=
  lazy_fixed_cache P g ks dummy a h xs hist ∅

end
end Frodo.Security.GHS.Extract
