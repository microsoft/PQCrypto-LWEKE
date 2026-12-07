import SecurityProofs.Shared.NoiseTapeGame
import SecurityProofs.AppendixC.UQueryExtraction

/-! For every fixed expansion table, the noise-oracle program is exactly
Figure 6 with deterministic seeded encryption and shared G. This statement
also allows the participant to evaluate the same tagged expansions itself. -/
namespace Frodo.Security.NoiseTape
open Games OracleComp OracleSpec AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S K α β : Type}

def fixed (T : Tables p) (q : OracleComp (profileOracle p) α) : ProbComp α :=
  simulateQ ⟨fun | query i a => match i,a with
    | .inl d,s => pure (T d s)
    | .inr n,x => OracleComp.lift (query (spec:=unifSpec) n x)⟩ q

theorem fixed_bind (T : Tables p) (q : OracleComp (profileOracle p) α)
    (k : α → OracleComp (profileOracle p) β) :
    fixed T (q >>= k) = (fixed T q >>= fun v => fixed T (k v)) := simulateQ_bind ..

theorem fixed_draw (T : Tables p) (q : ProbComp α) : fixed T (draw q) = q := by
  induction q using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n t k ih =>
    change fixed T (OracleComp.lift (query (spec:=profileOracle p) (.inr n) t) >>= fun v => draw (k v)) = _
    rw [fixed_bind]
    congr 1
    exact funext ih

theorem fixed_sample (T : Tables p) (d : Domain) (s : Seed p) :
    fixed T (sample d s) = pure (T d s) := rfl

theorem fixed_keygen (T : Tables p) (P : Model p Z PK SK C M) :
    fixed T (keygen P) = (base P T).keygen := by
  simp only [keygen,base,fixed_bind,fixed_draw,fixed_sample,pure_bind]
  rfl

theorem fixed_encrypt (T : Tables p) (P : Model p Z PK SK C M) (pk : PK) (m : M) (s : Seed p) :
    fixed T (encrypt P pk m s) = pure ((base P T).enc pk m s) := by
  simp only [encrypt,fixed_bind,fixed_sample,pure_bind]
  rfl

theorem fixed_keys (T : Tables p) (P : Model p Z PK SK C M) (u : ℕ) :
    fixed T (keys P u) = STEventTrace.keys (base P T).keygen u := by
  induction u with
  | zero => rfl
  | succ u ih => simp only [keys,fixed_bind,fixed_keygen,ih,STEventTrace.keys]; rfl

def freeze (T : Tables p) (A : OracleComp (Calls p u M S C) α) :
    OracleComp (STCoinReplace.Full u M S C (Seed p)) α :=
  simulateQ ⟨fun | query i a => match i,a with
    | .inl j,x => OracleComp.lift (query (spec:=STCoinReplace.Full u M S C (Seed p)) j x)
    | .inr d,s => pure (T d s)⟩ A

variable [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

theorem fixed_play (T : Tables p) (P : Model p Z PK SK C M) (G : M × S → Seed p)
    (ks : Fin u → PK × SK) (A : OracleComp (Calls p u M S C) (Fin u × M)) (h : Hist u cap M) :
    fixed T (play P G ks A h) = UChallenge.fixed G (STSecret.play (base P T) true ks (freeze T A) h) := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind j t f ih =>
    rcases j with ((a | ⟨⟩) | (⟨⟩ | ⟨⟩)) | d
    · cases t
      change fixed T (OracleComp.lift (query (spec:=profileOracle p) (.inr a) ()) >>= _) =
        UChallenge.fixed G (UChallenge.coin a () >>= _)
      rw [fixed_bind,MixedROM.fixed_coin]
      congr 1
      exact funext fun v => ih v h
    · change _ = UChallenge.fixed G (UChallenge.read t >>= _)
      rw [MixedROM.fixed_read]
      exact ih _ h
    · change Fin u at t
      change fixed T (if room : (h.entries t).length < cap then _ else _) =
        UChallenge.fixed G (if room : (h.entries t).length < cap then _ else _)
      split
      next room =>
        simp only [fixed_bind,fixed_draw,fixed_encrypt,pure_bind,UQueryExtraction.fixed_draw,MixedROM.fixed_read]
        apply congrArg (Games.uniform M).bind
        funext m
        apply congrArg (Games.uniform S).bind
        funext s
        exact ih _ (h.record t m room)
      next => rfl
    · obtain ⟨i,m,c,s⟩ := t
      change fixed T (encrypt P (ks i).1 m (G (m,s)) >>= _) =
        UChallenge.fixed G (UChallenge.read (m,s) >>= _)
      rw [fixed_bind,fixed_encrypt,pure_bind,MixedROM.fixed_read]
      exact ih _ h
    · change fixed T (sample d t >>= _) = _
      rw [fixed_bind,fixed_sample,pure_bind]
      exact ih _ h

theorem fixed_experiment (T : Tables p) (P : Model p Z PK SK C M) (G : M × S → Seed p)
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) :
    fixed T (experiment P G u cap A) =
      UChallenge.fixed G (STSecret.game (base P T) true u cap (fun pk => freeze T (A pk))) := by
  simp only [experiment,STSecret.game,STEventTrace.lift_keys,fixed_bind,fixed_keys,
    UQueryExtraction.fixed_draw,fixed_play]

theorem figure6_fixed (T : Tables p) (P : Model p Z PK SK C M) (G : M × S → Seed p)
    (F : M → C × S → K) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) :
    fixed T (experiment P G u cap A) = STU.evaluate (fun m s => G (m,s)) F
      (Games.owPCA (STU.st (base P T)) u cap (fun pk => STSecret.withG (freeze T (A pk)))) :=
  (fixed_experiment T P G u cap A).trans (STSecret.game_secret_fixed _ G F u cap _).symm

end
end Frodo.Security.NoiseTape
