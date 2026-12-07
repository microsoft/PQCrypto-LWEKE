import SecurityProofs.Shared.NoiseTapeLaw
import SecurityProofs.AppendixC.NoiseFullProfile
import SecurityProofs.Shared.NoiseSignedAverage

/-! Ordinary base IND-CPA with the key generator, encryptor and adaptive
test sharing one domain-separated, seeded expansion oracle. -/
namespace Frodo.Security.NoiseINDGame
open Games OracleComp OracleSpec AdaptiveNoise NoiseTape STChallenge UChallenge
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

variable {p : Profile} {Z PK SK M C α : Type}

abbrev Calls (p : Profile) (u : ℕ) (M C : Type) :=
  (PublicOracles STBaseIND.Trivial ++ₒ cpaSpec u M C) ++ₒ Expand p

def freeze (T : Tables p) (B : OracleComp (Calls p u M C) α) :
    INDComp STBaseIND.Trivial u M C α :=
  simulateQ ⟨fun | query i a => match i,a with
    | .inl j,x => OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial ++ₒ cpaSpec u M C) j x)
    | .inr d,s => pure (T d s)⟩ B

variable [SelectableType (Seed p)]

/-- An over-cap query aborts before drawing an encryption seed. The dummy
public oracle's cache is carried separately from the per-user LR counters. -/
def play (P : Model p Z PK SK C M) (pub : Fin u → PK) (b : Bool)
    (B : OracleComp (Calls p u M C) α) (post : α → Bool) :
    Counter u cap → Cache Unit Unit → OracleComp (profileOracle p) Bool :=
  B.construct' (fun z _ _ => pure (post z)) (fun i x _ next h c => match i,x,next with
    | .inl (.inl (.inl n)),t,k => draw (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun y => k y h c
    | .inl (.inl (.inr ())),a,k => match c () a with
      | some v => k v h c
      | none => do let v ← draw ($ᵗ Unit); k v h (c.cacheQuery () a v)
    | .inl (.inr ()),(j,m₀,m₁),k => if room : (h.entries j).length < cap then do
        let seed ← draw ($ᵗ (Seed p))
        let ct ← encrypt P (pub j) (if b then m₁ else m₀) seed
        k ct (h.record j () room) c
      else failure
    | .inr d,s,k => sample d s >>= fun v => k v h c)
    (fun _ _ => failure)

/-- The shared LR bit is hidden from the test. Its only key-generation
input is the vector of public keys. -/
def experiment (P : Model p Z PK SK C M) (cap : ℕ)
    (B : (Fin u → PK) → OracleComp (Calls p u M C) Bool) :
    OracleComp (profileOracle p) Bool := do
  let b ← draw (Games.uniform Bool)
  let ks ← keys P u
  let pub := fun j => (ks j).1
  play P pub b (B pub) (fun z => z == b) (Hist.empty : Counter u cap) ∅

theorem fixed_play (T : Tables p) (P : Model p Z PK SK C M) (pub : Fin u → PK) (b : Bool)
    (B : OracleComp (Calls p u M C) α) (post : α → Bool)
    (h : Counter u cap) (c : Cache Unit Unit) :
    fixed T (play P pub b B post h c) =
      close c (Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b) (freeze T B) h >>=
        fun z => pure (post z.1)) := by
  induction B using OracleComp.inductionOn generalizing h c with
  | pure z =>
    change pure (post z) = close c (Games.play _ (pure z) h >>= _)
    simp [Games.play,close,StateT.run'_eq]
  | failure =>
    change failure = close c (Games.play _ failure h >>= _)
    simp [Games.play,close,StateT.run'_eq,StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with ((n|⟨⟩)|⟨⟩)|d
    · change fixed T (draw (OracleComp.lift (query (spec:=unifSpec) n x)) >>= fun v => play P pub b (k v) post h c) =
        close c (Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b)
          (OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial ++ₒ cpaSpec u M C)
          (.inl (.inl n)) x) >>= fun v => freeze T (k v)) h >>= fun z => pure (post z.1))
      rw [NoiseTape.fixed_bind,NoiseTape.fixed_draw,play_public,bind_assoc]
      have hcd : close c ((OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial) (.inl n) x)) >>=
          fun v => Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b) (freeze T (k v)) h >>= fun z => pure (post z.1)) =
          (OracleComp.lift (query (spec:=unifSpec) n x) : ProbComp _) >>= fun v =>
            close c (Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b) (freeze T (k v)) h >>= fun z => pure (post z.1)) :=
        close_draw c (OracleComp.lift (query (spec:=unifSpec) n x)) _
      rw [hcd]
      congr 1
      exact funext fun v => ih v h c
    · change fixed T (match c () x with
          | some v => play P pub b (k v) post h c
          | none => draw ($ᵗ Unit) >>= fun v => play P pub b (k v) post h (c.cacheQuery () x v)) =
        close c (Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b)
          (OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial ++ₒ cpaSpec u M C)
          (.inl (.inr ())) x) >>= fun v => freeze T (k v)) h >>= fun z => pure (post z.1))
      rw [play_public,bind_assoc]
      change _ = close c (read x >>= fun v => Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b) (freeze T (k v)) h >>= fun z => pure (post z.1))
      cases e : c () x with
      | some v => rw [close_hit c x v e]; exact ih v h c
      | none =>
        rw [close_miss c x e,NoiseTape.fixed_bind,NoiseTape.fixed_draw]
        congr 1
        exact funext fun v => ih v h _
    · obtain ⟨j,m₀,m₁⟩ := x
      change fixed T (if room : (h.entries j).length < cap then
          draw ($ᵗ (Seed p)) >>= fun seed => encrypt P (pub j) (if b then m₁ else m₀) seed >>= fun ct =>
            play P pub b (k ct) post (h.record j () room) c
        else failure) =
        close c (Games.play (cpaHandler (STBaseIND.plain (base P T)) pub b)
          (OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial ++ₒ cpaSpec u M C)
          (.inr ()) (j,m₀,m₁)) >>= fun v => freeze T (k v)) h >>= fun z => pure (post z.1))
      split
      next room =>
        rw [play_challenge _ _ _ _ _ _ _ room]
        simp only [NoiseTape.fixed_bind,NoiseTape.fixed_draw,NoiseTape.fixed_encrypt,pure_bind,
          STBaseIND.plain,PKE.enc,bind_assoc,close_draw]
        congr 1
        exact funext fun v => ih _ _ c
      next noRoom =>
        rw [SaltPostprocess.play_full _ _ _ _ _ _ _ noRoom]
        simp [NoiseTape.fixed,close,StateT.run'_eq,StateT.run_failure']
    · change fixed T (sample d x >>= fun v => play P pub b (k v) post h c) = _
      rw [NoiseTape.fixed_bind,NoiseTape.fixed_sample,pure_bind]
      exact ih _ h c

theorem fixed_experiment (T : Tables p) (P : Model p Z PK SK C M) (cap : ℕ)
    (B : (Fin u → PK) → OracleComp (Calls p u M C) Bool) :
    fixed T (experiment P cap B) =
      Lemma2.experiment (base P T) cap (fun pk => freeze T (B pk)) := by
  change _ = close (∅ : Cache Unit Unit) (Games.indCPA _ u cap _)
  simp only [experiment,Games.indCPA,NoiseTape.fixed_bind,NoiseTape.fixed_draw,NoiseTape.fixed_keys,STBaseIND.plain,STEventTrace.lift_keys,close_draw]
  congr 1
  funext b
  congr 1
  funext ks
  exact fixed_play T P _ b _ _ _ ∅

/-- Sampling the entire hidden expansion table once gives exactly the live
ordinary IND-CPA game, including its abort mass. -/
theorem mixture_experiment (μ : PMF ℤ) (P : Model p Z PK SK C M) (cap : ℕ)
    (B : (Fin u → PK) → OracleComp (Calls p u M C) Bool) :
    NoiseMixture.mixture (NoiseFull.profileLaw p μ)
        (fun T => Lemma2.experiment (base P T) cap (fun pk => freeze T (B pk))) =
      AdaptiveNoise.game (profileSeed p) (slots p.n) μ (experiment P cap B) := by
  simpa only [NoiseMixture.mixture, fixed_experiment] using
    NoiseFull.profile_game p μ (experiment P cap B)

/-- Normalization is applied after sampling the common setup. -/
theorem mixed_advantage (μ : PMF ℤ) (P : Model p Z PK SK C M) (cap : ℕ)
    (B : (Fin u → PK) → OracleComp (Calls p u M C) Bool) :
    NoiseSignedAverage.mixedAdv (NoiseFull.profileLaw p μ)
        (fun T => Lemma2.experiment (base P T) cap (fun pk => freeze T (B pk))) =
      2 * |((AdaptiveNoise.game (profileSeed p) (slots p.n) μ (experiment P cap B)) (some true)).toReal - 1/2| := by
  rw [NoiseSignedAverage.mixedAdv,mixture_experiment]

end
end Frodo.Security.NoiseINDGame
