import SecurityProofs.AppendixC.UEmbedPrivate
import SecurityProofs.AppendixC.UCandidateSolverLaw

/-! Deferred sampling of the simulator's private rows, under the genuine
Figure 6 challenger. The table persists across all keys and challenge calls. -/
namespace Frodo.Security.UEmbedLazyLaw
open Games OracleSpec OracleComp UAfterChallengeST UEmbedPrivate UCandidateSolverLaw
open DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000
variable {PK SK M S C R K α D : Type}

private abbrev mass (p : ProbComp Bool) := (probOutput p true).toReal

/-- The external step may sample fresh coins, alter the challenger's state,
or fail. Its randomness is independent of the private table. -/
private theorem mixed_bind {Y T : Type} [Fintype T] [Nonempty T] (d : ProbComp Y)
    (a : Y → ProbComp Bool) (b : T → Y → ProbComp Bool)
    (h : ∀ y, mass (a y) = mean (fun t => mass (b t y))) :
    mass (d >>= a) = mean (fun t => mass (d >>= b t)) := by
  have hw (y : Y) : probOutput (a y) true = probOutput (Games.uniform T >>= fun t => b t y) true := by
    apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
    exact (h y).trans (uniform_mass _ _).symm
  calc
    _ = mass (d >>= fun y => Games.uniform T >>= fun t => b t y) := by
      simp only [mass,probOutput_bind_eq_tsum d,hw]
    _ = mass (Games.uniform T >>= fun t => d >>= b t) :=
      congrArg ENNReal.toReal (STChance.output_comm d (Games.uniform T) (fun y t => b t y) true)
    _ = _ := uniform_mass _ _

private def filled (cache : D → Option K) (T : D → K) (a : D) : K := (cache a).getD (T a)

private theorem fill_update [DecidableEq D] (cache : D → Option K) (a : D) (miss : cache a = none)
    (y : K) (T : D → K) :
    filled cache (Function.update T a y) = filled (Function.update cache a (some y)) T := by
  funext t; by_cases eq : t = a
  · subst t; simp [filled,miss]
  · simp [filled,Function.update_of_ne eq]

variable [DecidableEq M] [DecidableEq C] [DecidableEq S] [Fintype C] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

private theorem see_over (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (k : C × S → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M)
    (over : ¬(h.entries 0).length < cap) :
    see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1)) >>= k) h = failure := by
  change UChallenge.fixed G (if room : (h.entries 0).length < cap then
    (liftM (Games.uniform M) : PublicComp (STCoinReplace.H M S R) M) >>= fun m =>
    (liftM (Games.uniform S) : PublicComp (STCoinReplace.H M S R) S) >>= fun s =>
    UChallenge.read (m,s) >>= fun r =>
    STSecret.play P true (fun _ => x) (k (P.enc x.1 m r,s)) (h.record 0 m room) else failure) = _
  simp [over,UChallenge.fixed]

/-- Continue an arbitrary cached execution by drawing only unseen entries.
The right-hand side completes all unknown entries by one uniform table. -/
theorem fixed_lazy_cache (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (p : OracleComp (Extra M S C R K) (Fin 1 × M))
    (h : Hist 1 cap M) (cache : UEmbedPrivate.Cache M C S K) :
    mass (see P G x (lazy p cache) h) =
      mean (fun T => mass (see P G x (eager (filled cache T) p) h)) := by
  induction p using OracleComp.inductionOn generalizing h cache with
  | pure v =>
    change mass (see P G x (pure v) h) = mean (fun _ => mass (see P G x (pure v) h))
    rw [mean_const]
  | failure =>
    change mass (see P G x failure h) = mean (fun _ => mass (see P G x failure h))
    rw [mean_const]
  | query_bind i t k ih =>
    rcases i with ((n|⟨⟩)|(⟨⟩|⟨⟩))|⟨⟩
    · change mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= fun y => lazy (k y) cache) h) =
        mean (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>=
          fun y => eager (filled cache T) (k y)) h))
      rw [see_coin]
      have hrhs : (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>=
          fun y => eager (filled cache T) (k y)) h)) =
          fun T => mass (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun y => see P G x (eager (filled cache T) (k y)) h) :=
        funext fun T => congrArg mass (see_coin P G x n t _ h)
      rw [hrhs]
      exact mixed_bind _ _ _ (fun y => ih y h cache)
    · change mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) t) >>= fun y => lazy (k y) cache) h) =
        mean (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) t) >>=
          fun y => eager (filled cache T) (k y)) h))
      rw [see_G]
      have hrhs : (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) t) >>=
          fun y => eager (filled cache T) (k y)) h)) =
          fun T => mass (see P G x (eager (filled cache T) (k (G t))) h) :=
        funext fun T => congrArg mass (see_G P G x t _ h)
      rw [hrhs]
      exact ih (G t) h cache
    · have target : t = (0:Fin 1) := Subsingleton.elim (α:=Fin 1) _ _
      subst t
      change mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1)) >>= fun y => lazy (k y) cache) h) =
        mean (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1)) >>=
          fun y => eager (filled cache T) (k y)) h))
      by_cases room : (h.entries 0).length < cap
      · simp_rw [see_challenge P G x _ h room]
        apply mixed_bind; intro m
        exact mixed_bind _ _ _ (fun s => ih _ (h.record 0 m room) cache)
      · simp [see_over P G x _ h room]
    · rcases t with ⟨j,m,ct⟩
      have target : j = (0:Fin 1) := Subsingleton.elim _ _
      subst j
      change mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,ct)) >>= fun y => lazy (k y) cache) h) =
        mean (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,ct)) >>=
          fun y => eager (filled cache T) (k y)) h))
      rw [see_pco]
      have hrhs : (fun T => mass (see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,ct)) >>=
          fun y => eager (filled cache T) (k y)) h)) =
          fun T => mass (see P G x (eager (filled cache T) (k (decide (STU.checked P (fun m s => G (m,s)) x.1 x.2 ct = some m)))) h) :=
        funext fun T => congrArg mass (see_pco P G x m ct _ h)
      rw [hrhs]
      exact ih _ h cache
    · change mass (see P G x (match cache t with
        | some y => lazy (k y) cache
        | none => privateDraw (Games.uniform K) >>= fun y => lazy (k y) (Function.update cache t (some y))) h) =
        mean (fun T => mass (see P G x (eager (filled cache T) (k (filled cache T t))) h))
      cases hit : cache t with
      | some y =>
        simp only [filled,hit,Option.getD_some]
        exact ih y h cache
      | none =>
        rw [see_draw,show (fun T => mass (see P G x (eager (filled cache T) (k (filled cache T t))) h)) =
          (fun T => mass (see P G x (eager (filled cache T) (k (T t))) h)) by simp [filled,hit]]
        rw [show mass (Games.uniform K >>= _) = _ from uniform_mass _ true]
        rw [MixedROM.swap_mean (D:=Slot M C S) (K:=K) t (fun T y => mass (see P G x (eager (filled cache T) (k y)) h))]
        apply congrArg mean; funext y
        simp only [fill_update cache t hit]
        exact ih y h _

/-- The initially empty masked table has exactly the success law of a uniform
full private table, for every public table, external key and initial history. -/
theorem fixed_lazy (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (p : OracleComp (Extra M S C R K) (Fin 1 × M)) (h : Hist 1 cap M) :
    (probOutput (see P G x (lazy p (fun _ => none)) h) true).toReal =
      mean (fun T => (probOutput (see P G x (eager T p) h) true).toReal) :=
  fixed_lazy_cache P G x p h _

end
end Frodo.Security.UEmbedLazyLaw
