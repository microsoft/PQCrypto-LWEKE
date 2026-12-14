import SecurityProofs.GHS.PointGame

/-! Equality of the actual GHS point-query experiment and its row implementation.
The comparison is pointwise in the public function and generated key pairs.
The proof permits repeated public keys, failed decryptions, and interleaving
of public reads, challenges and plaintext checks. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge STCoinReplace
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S]

private def store (ks : Fin u → PK × SK) (j : Fin u) : PK × (SK × PK) :=
  ((ks j).1,(ks j).2,(ks j).1)

private def score (z : (Fin u × M) × Hist u cap M) : Bool :=
  decide (z.1.2 ∈ z.2.entries z.1.1)

private def step (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (q : OracleQuery (Source u PK M S C R) β) (h : Hist u cap M) :
    PublicComp (H (PK × M) S R) (β × Hist u cap M) :=
  ((idOracle ++ₛₒ pcaHandler (limit:=cap) (st P) (store ks) :
    QueryImpl _ (Handler (H (PK × M) S R) (Hist u cap M))).impl q).run h

private theorem step_bind (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (i : _) (x : (Source u PK M S C R).domain i)
    (k : (Source u PK M S C R).range i → OracleComp (Source u PK M S C R) α)
    (h : Hist u cap M) :
    Games.play (pcaHandler (st P) (store ks)) (liftM (query i x) >>= k) h =
      (step P ks (query i x) h >>= fun y =>
        Games.play (pcaHandler (st P) (store ks)) (k y.1) y.2) := by
  simp only [Games.play, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
  rfl

private theorem step_public (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (i : ℕ ⊕ Unit) (x : (PublicOracles (H (PK × M) S R)).domain i) (h : Hist u cap M) :
    step P ks (query (spec:=Source u PK M S C R) (.inl i) x) h =
      (OracleComp.lift (query (spec:=PublicOracles (H (PK × M) S R)) i x) >>= fun r => pure (r,h)) := by
  change ((StateT.lift (OracleComp.lift (query i x))).run h) = _
  rw [StateT.run_lift]

private theorem step_check (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (G : ((PK × M) × S) → R) (h : Hist u cap M) (j : Fin u) (m : M) (c : C) (s : S) :
    fixed G (step P ks (query (spec:=Source u PK M S C R) (.inr (.inr ())) (j,m,c,s)) h) =
      pure (decide (STU.checked P (fun x t => G (((ks j).1,x),t)) (ks j).1 (ks j).2 (c,s) = some m),h) := by
  change fixed G ((st (S:=S) P).dec ((ks j).2,(ks j).1) (c,s) >>= _) = _
  cases d : P.dec (ks j).2 c <;>
    simp only [st, Games.PKE.dec, d, STU.checked, Option.bind_none, Option.bind_some,
      bind_assoc, pure_bind, fixed, UChallenge.read, simulateQ_query_bind, simulateQ_pure]
  rfl

private theorem step_challenge (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (G : ((PK × M) × S) → R) (h : Hist u cap M) (j : Fin u) :
    fixed G (step P ks (query (spec:=Source u PK M S C R) (.inr (.inl ())) j) h) =
      (if room : (h.entries j).length < cap then do
        let m ← Games.uniform M
        let s ← Games.uniform S
        pure ((P.enc (ks j).1 m (G (((ks j).1,m),s)),s),h.record j m room)
       else failure) := by
  change fixed G (challenge j _ h) = _
  by_cases room : (h.entries j).length < cap
  · simp only [challenge, dite_eq_left room, st, Games.PKE.enc, bind_assoc, pure_bind, fixed,
      UChallenge.read, simulateQ_bind, Function.comp_def, simulateQ_query, UChallengeGame.unif_forward, simulateQ_pure]
    rfl
  · simp [challenge, room, fixed]

private theorem play_law (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (G : ((PK × M) × S) → R) (a : OracleComp (Source u PK M S C R) (Fin u × M))
    (h : Hist u cap M) :
    (fixed G (Games.play (pcaHandler (st P) (store ks)) a h) >>= fun z => pure (score z)) =
      fixed (rows PK M S R G) (STSecret.play (tagged P) true ks
        (encodeAt (fun j => (ks j).1) a) h) := by
  induction a using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rw [step_bind]
    have bind_fixed {D V A B : Type} (g : D → V) (a : PublicComp (D →ₒ V) A)
        (f : A → PublicComp (D →ₒ V) B) :
        fixed g (a >>= f) = (fixed g a >>= fun y => fixed g (f y)) := simulateQ_bind ..
    rw [bind_fixed, bind_assoc]
    rcases i with (n|⟨⟩) | (⟨⟩|⟨⟩)
    · cases x
      rw [step_public]
      change (fixed G (coin n () >>= _) >>= _) =
        fixed _ (coin n () >>= _)
      rw [MixedROM.fixed_coin, MixedROM.fixed_coin, bind_assoc]
      congr 1
      funext y
      exact ih y h
    · rcases x with ⟨⟨pk,m⟩,s⟩
      rw [step_public]
      change (fixed G (read ((pk,m),s) >>= _) >>= _) = fixed _ (read (m,s) >>= _)
      rw [MixedROM.fixed_read, MixedROM.fixed_read]
      exact ih _ h
    · rw [step_challenge]
      change ((if room : (h.entries x).length < cap then _ else _) >>= _) =
        fixed _ (if room : (h.entries x).length < cap then _ else _)
      by_cases room : (h.entries x).length < cap
      · simp only [dite_eq_left room, fixed, simulateQ_bind, Function.comp_def, UChallenge.read, simulateQ_query,
          UChallengeGame.unif_forward, bind_assoc, pure_bind]
        congr 1; funext m; congr 1; funext s
        exact ih _ _
      · simp [room, fixed]
    · rcases x with ⟨j,m,c,s⟩
      rw [step_check]
      change (pure _ >>= _) = fixed _ (read (m,s) >>= _)
      rw [pure_bind, MixedROM.fixed_read]
      have both (p q : Prop) [Decidable p] [Decidable q] :
          decide (p ∧ q) = (decide p && decide q) := by by_cases h : p <;> simp [h]
      simp only [AdaptivePCO.checked_iff, both, tagged, STU.Base.enc, STU.Base.dec, Prod.mk.injEq, true_and,
        Bool.not_true, Bool.false_or]
      exact ih _ _

private theorem keys_law (P : STU.Base PK SK C M R) (G : ((PK × M) × S) → R)
    (n : ℕ) :
    fixed G (drawKeys (st P).keygen n) =
      (fixed (rows PK M S R G) (drawKeys (liftM P.keygen) n) >>= fun ks => pure (store ks)) := by
  induction n with
  | zero =>
    simp only [drawKeys, fixed, simulateQ_pure, pure_bind]
    congr 1; funext i; exact i.elim0
  | succ n ih =>
    unfold fixed at *
    simp only [drawKeys, simulateQ_bind, Function.comp_def, ih, bind_assoc, pure_bind, simulateQ_pure]
    simp only [st, simulateQ_bind, Function.comp_def, UChallengeGame.unif_forward, simulateQ_pure, bind_assoc, pure_bind]
    apply congrArg P.keygen.bind; funext k
    apply congrArg (fixed (rows PK M S R G) (drawKeys (liftM P.keygen) n)).bind
    funext ks
    congr 1; funext i; refine Fin.cases ?_ (fun j => ?_) i <;> rfl

theorem fixed_law (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R)
    (G : ((PK × M) × S) → R) :
    fixed G (Games.owPCA (st P) u cap A) =
      fixed (rows PK M S R G) (STSecret.game (tagged P) true u cap (encode A)) := by
  have keys := keys_law P G u
  unfold fixed at *
  simp only [Games.owPCA, owPCATrace, STSecret.game, simulateQ_bind, Function.comp_def, keys, bind_assoc, pure_bind,
    simulateQ_pure]
  congr 1; funext ks
  exact play_law P ks G _ _

/-- Exact equality in the cached random oracle model. The table
permutation is a bijection even when two users have the same key. -/
theorem game_law [Fintype PK] [DecidableEq S] [Fintype R] [Nonempty R]
    [SelectableType R] [SelectableType (PK → R)]
    (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R) :
    searchAdvantage (runROM (Games.owPCA (st P) u cap A)) =
      searchAdvantage (runROM (STSecret.game (tagged P) true u cap (encode A))) := by
  unfold searchAdvantage
  refine (MixedROM.runROM_as_mean (Games.owPCA (st P) u cap A) true).trans
    (Eq.trans ?_ (MixedROM.runROM_as_mean (STSecret.game (tagged P) true u cap (encode A)) true).symm)
  simp only [fixed_law, DeferredSampling.mean]
  rw [(rows PK M S R).sum_comp (fun g =>
    (probOutput (fixed g (STSecret.game (tagged P) true u cap (encode A))) true).toReal),
    Fintype.card_congr (rows PK M S R)]

end
end Frodo.Security.GHS.Theorem7
