import SecurityProofs.AppendixC.STEventTrace
import SecurityProofs.AppendixC.UQueryExtraction
import SecurityProofs.GHS.PointLaw
import SecurityProofs.GHS.PointCoin
import SecurityProofs.GHS.PointCheck

/-! Preserve the public-key coordinate throughout the plaintext-check
simulation. The second program simulates re-encryption publicly and
draws fresh coins for each challenge. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge STChallenge USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000

variable {PK SK C M S R α : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

abbrev Points (PK M S R : Type) := STCoinReplace.H (PK × M) S R
abbrev PublicSearch (u : ℕ) (PK M S C R : Type) :=
  (Fin u → PK) → STEventIND.Body u (PK × M) S R C (Fin u × M)

def pointGame (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : Attack u PK M S C R) : PublicComp (Points PK M S R) Bool := do
  let ks ← drawKeys (liftM P.keygen) u
  play P true ks (A fun j => (ks j).1) (Hist.empty (limit:=cap))

private theorem rows_play (P : STU.Base PK SK C M R) (G : (PK × M) × S → R)
    (ks : Fin u → PK × SK) (a : OracleComp (Source u PK M S C R) (Fin u × M))
    (h : Hist u cap M) :
    fixed G (play P true ks a h) =
    fixed (rows PK M S R G) (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) a) h) := by
  induction a using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · cases x
      change fixed G (coin n () >>= _) = fixed _ (coin n () >>= _)
      rw [MixedROM.fixed_coin, MixedROM.fixed_coin]
      congr 1; funext y; exact ih y h
    · rcases x with ⟨⟨pk,m⟩,s⟩
      change fixed G (read ((pk,m),s) >>= _) = fixed _ (read (m,s) >>= _)
      rw [MixedROM.fixed_read, MixedROM.fixed_read]
      exact ih _ h
    · change fixed G (if room : (h.entries x).length < cap then _ else _) =
        fixed _ (if room : (h.entries x).length < cap then _ else _)
      by_cases room : (h.entries x).length < cap
      · simp only [dite_eq_left room, fixed, simulateQ_bind, Function.comp_def, UChallenge.read,
          simulateQ_query, UChallengeGame.unif_forward]
        congr 1; funext m; congr 1; funext s
        exact ih _ _
      · simp [room, fixed]
    · rcases x with ⟨j,m,c,s⟩
      change fixed G (read (((ks j).1,m),s) >>= _) = fixed _ (read (m,s) >>= _)
      rw [MixedROM.fixed_read, MixedROM.fixed_read]
      simp only [tagged, STU.Base.enc, STU.Base.dec, Prod.mk.injEq, true_and]
      exact ih _ _

theorem point_secret [Fintype PK] [Nonempty PK] [Fintype R] [Nonempty R]
    (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R) :
    searchAdvantage (runROM (owPCA (st P) u cap A)) =
    searchAdvantage (runROM (pointGame P cap A)) := by
  unfold searchAdvantage
  rw [MixedROM.runROM_as_mean, MixedROM.runROM_as_mean]
  apply congrArg DeferredSampling.mean
  funext g
  rw [fixed_law]
  simp only [pointGame, Points, STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw]
  have law (ks : Fin u → PK × SK) := rows_play (cap:=cap) P g ks (A fun j => (ks j).1) Hist.empty
  simp only [encode, law]
  rfl

/-- Each plaintext check reads the entry for the requested user and
candidate. The public simulator never sees any other coordinate. -/
def compileAt (P : STU.Base PK SK C M R) (pk : Fin u → PK)
    (a : OracleComp (Source u PK M S C R) α) : STEventIND.Body u (PK × M) S R C α :=
  let O := PublicOracles (Points PK M S R) ++ₒ OWSpec u (C × S)
  a.construct' pure (fun i x _ next => match i,x,next with
    | .inl i,a,k => OracleComp.lift (query (spec:=O) (.inl i) a) >>= k
    | .inr (.inl ()),j,k => OracleComp.lift (query (spec:=O) (.inr ()) j) >>= k
    | .inr (.inr ()),(j,m,c,s),k => do
      let r ← OracleComp.lift (query (spec:=O) (.inl (.inr ())) ((pk j,m),s))
      k (decide (c = P.enc (pk j) m r))) failure

def compile (P : STU.Base PK SK C M R) (A : Attack u PK M S C R) : PublicSearch u PK M S C R :=
  fun pk => compileAt P pk (A pk)

abbrev jointCost := STEventTrace.hashCost + USimulation.pcoCost (ι:=Unit)
abbrev challengeCost := fun i : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) => if i = .inr (.inl ()) then 1 else 0
abbrev publicChallenge := fun i : ((ℕ ⊕ Unit) ⊕ Unit) => if i = .inr () then 1 else 0

private theorem compile_weight (P : STU.Base PK SK C M R) (pk : Fin u → PK)
    (a : OracleComp (Source u PK M S C R) α) (q : ℕ) (w : ((ℕ ⊕ Unit) ⊕ Unit) → ℕ)
    (h : Within (fun i => w (match i with
      | .inl j => .inl j
      | .inr (.inl _) => .inr ()
      | .inr (.inr _) => .inl (.inr ()))) a q) :
    Within w (compileAt P pk a) q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨least, rest⟩ := h
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · exact ⟨least, fun y => ih y _ (rest y)⟩
    · exact ⟨least, fun y => ih y _ (rest y)⟩
    · exact ⟨least, fun y => ih y _ (rest y)⟩
    · rcases x with ⟨j,m,c,s⟩
      exact ⟨least, fun r => ih (decide (c = P.enc (pk j) m r)) _ (rest _)⟩

theorem compile_cost (P : STU.Base PK SK C M R) (pk : Fin u → PK)
    (a : OracleComp (Source u PK M S C R) α) (q : ℕ)
    (h : Within jointCost a q) : Within STEventTrace.ordinaryCost (compileAt P pk a) q := by
  apply compile_weight
  convert h using 1
  funext i
  rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩) <;> rfl

theorem compile_challenges (P : STU.Base PK SK C M R) (pk : Fin u → PK)
    (a : OracleComp (Source u PK M S C R) α) (q : ℕ)
    (h : Within challengeCost a q) : Within publicChallenge (compileAt P pk a) q := by
  apply compile_weight
  convert h using 1
  funext i
  rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩) <;> rfl

private def won (z : (Fin u × M) × Hist u cap M) := decide (z.1.2 ∈ z.2.entries z.1.1)

def freshGame (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : Attack u PK M S C R) : PublicComp (Points PK M S R) Bool := do
  let ks ← drawKeys (liftM P.keygen) u
  play P false ks (A fun j => (ks j).1) (Hist.empty (limit:=cap))

private theorem public_play (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (a : OracleComp (Source u PK M S C R) (Fin u × M)) (h : Hist u cap M) :
    play P false ks a h =
      (Games.play (pcaHandler (freshScheme P S) ks)
        (STFigure6.embed (compileAt P (fun j => (ks j).1) a)) h >>= fun z => pure (won z)) := by
  let O := PublicOracles (Points PK M S R) ++ₒ OWSpec u (C × S)
  induction a using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure =>
    simp [play,compileAt,STFigure6.embed,Games.play,StateT.run_failure']
    rfl
  | query_bind i x k ih =>
    rcases i with i | (⟨⟩ | ⟨⟩)
    · change (OracleComp.lift (query (spec:=PublicOracles (Points PK M S R)) i x) >>= _) =
        (Games.play _ (STFigure6.embed (liftM (query (spec:=O) (.inl i) x) >>= _)) h >>= _)
      rw [embed_public,bind_assoc]
      congr 1; funext y; exact ih _ _
    · change (if room : (h.entries x).length < cap then _ else _) =
        (Games.play _ (STFigure6.embed (liftM (query (spec:=O) (.inr ()) x) >>= _)) h >>= _)
      rw [embed_challenge]
      by_cases room : (h.entries x).length < cap
      · simp only [dite_eq_left room, freshScheme, Games.PKE.enc, ite_eq_right Bool.false_ne_true, bind_assoc, pure_bind]
        congr 1; funext m; congr 1; funext s; congr 1; funext r; exact ih _ _
      · simp [room]
    · rcases x with ⟨j,m,c,s⟩
      change (read (((ks j).1,m),s) >>= _) =
        (Games.play _ (STFigure6.embed (liftM (query (spec:=O) (.inl (.inr ())) (((ks j).1,m),s)) >>= _)) h >>= _)
      rw [embed_public,bind_assoc]
      congr 1
      funext r
      exact ih _ _

theorem point_public (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R) :
    freshGame P cap A =
      owPCA (freshScheme P S) u cap (fun pk => STFigure6.embed (compile P A pk)) := by
  unfold freshGame Games.owPCA Games.owPCATrace
  simp only [bind_assoc]
  congr 1; funext ks; exact public_play P ks _ _

end
end Frodo.Security.GHS.Theorem7
