import SecurityProofs.Figure5.Public
import SecurityProofs.AppendixC.UCCAAverage

/-! The one-user, one-challenge-first restriction of the actual Figure 4
experiment on saltedFO. After receiving the honest ciphertext and challenge
word the participant may query raw G₂ and F adaptively. -/
namespace Frodo.Security.Figure5Public
open OracleSpec OracleComp Games Figure5Game Figure5Split USimulation DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK D C M R K SS S Z α : Type}

abbrev ChallengeObserver (PK C S R K SS : Type) := PK → Observe C S R K SS

def forward {I J : Type} {O : OracleSpec I} (Q : OracleSpec J) (p : PublicComp O α) :
    OracleComp (PublicOracles O ++ₒ Q) α :=
  simulateQ (⟨fun | query i t => OracleComp.lift (query (spec:=PublicOracles O ++ₒ Q) (Sum.inl i) t)⟩ :
    QueryImpl (PublicOracles O) (OracleComp (PublicOracles O ++ₒ Q))) p

def participant (A : ChallengeObserver PK C S R K SS) (pub : Fin 1 → PK) :
    OracleComp (Source 1 D R K SS C S) Bool := do
  let (ct,z) ← OracleComp.lift (query (spec:=Source 1 D R K SS C S) (.inr (.inl ())) (0:Fin 1))
  forward (ccaSpec 1 (C×S) SS) (embed (D:=D) (A (pub 0) ct z))

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

theorem public_play {I J : Type} {O : OracleSpec I} {Q : OracleSpec J} {X : Type}
    (service : QueryImpl Q (Handler O X)) (p : PublicComp O α) (s : X) :
    Games.play service (forward Q p) s =
      (p >>= fun v => pure (v,s)) := by
  induction p using OracleComp.inductionOn with
  | pure => simp [Games.play,forward]
  | failure => simp [Games.play,forward,StateT.run_failure']
  | query_bind i t k ih =>
    change (simulateQ (idOracle ++ₛₒ service : QueryImpl _ (Handler O X)) (OracleComp.lift (query (spec:=PublicOracles O ++ₒ Q) (.inl i) t) >>=
      fun y => forward Q (k y))).run s = _
    erw [simulateQ_query_bind,StateT.run_bind]
    change (((liftM (query (spec:=PublicOracles O) i t) : PublicComp O _) >>= fun v => pure (v,s)) >>= _) = _
    simp only [bind_assoc,pure_bind]
    apply congrArg (fun f => (liftM (query (spec:=PublicOracles O) i t) : PublicComp O _) >>= f)
    exact funext ih

def body (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let (ct,v) ← (saltedFO (SS:=SS) P w).encaps pk
  let z ← liftM (uniform SS)
  embed (A ct (if b then z else v))

theorem play_one (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (keys : Figure5Game.Keys 1 PK SK Z D) (A : ChallengeObserver PK C S R K SS) :
    (do let (v,_) ← Games.play (ccaHandler (saltedFO P w) keys b) (participant A (fun j => (keys j).1))
                 (Hist.empty : Hist 1 1 (C×S))
        pure v : PublicComp (H D R K SS) Bool) = body b P w (keys 0).1 (A (keys 0).1) := by
  simp only [Games.play,participant,simulateQ_query_bind,StateT.run_bind,Function.comp_def,bind_assoc]
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [bind_assoc,Function.comp_def]
  let h : Hist 1 1 (C×S) := Hist.empty
  change ((Games.challenge (0 : Fin 1) _ h) >>= _) = _
  rw [Games.challenge,dif_pos (show (h.entries 0).length < 1 by exact Nat.zero_lt_succ 0)]
  simp only [bind_assoc,pure_bind]
  unfold body
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).encaps (keys 0).1 >>= f)
  funext e; obtain ⟨ct,v⟩ := e
  apply congrArg (fun f => (liftM (uniform SS) : PublicComp (H D R K SS) SS) >>= f)
  funext z
  change (Games.play _ (forward (ccaSpec 1 (C×S) SS) (embed (D:=D) (A (keys 0).1 ct (if b then z else v))))
      _ >>= fun v => pure v.1) = _
  rw [public_play]
  simp

private theorem restored (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (A : ChallengeObserver PK C S R K SS) :
    restore b (marked P w 1 1 (participant A)) =
      ((saltedFO (SS:=SS) P w).keygen >>= fun pair => body b P w pair.1 (A pair.1)) := by
  simp only [marked,markedWith,restore_bind,restore_lift,restore_pure,recover_playWith,drawKeys,bind_assoc,pure_bind]
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).keygen >>= f)
  funext pair; obtain ⟨pk,sk⟩ := pair
  rw [show withDecap (SS:=SS) P w (sfoDecAt P w) = saltedFO P w from rfl]
  let ks : Figure5Game.Keys 1 PK SK Z D := Fin.cases (pk,sk) Fin.elim0
  exact play_one b P w ks A

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [SelectableType SS] [SelectableType (R×K)] [DecidableEq SS]

local instance ccaFH (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
local instance ccaNH (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

private theorem bind_congr' (dist : ProbComp X) (f g : X → ProbComp Bool)
    (ok : ∀ x, Pr (f x) = Pr (g x)) : Pr (dist >>= f) = Pr (dist >>= g) := by
  have eq (x) : probOutput (f x) true = probOutput (g x) true :=
    (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp (ok x)
  simp only [Pr,probOutput_bind_eq_tsum,eq]

private theorem body_prob (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : JointROM.Tables (H D R K SS)) (pk : PK) (A : Observe C S R K SS) :
    Pr (JointROM.fixed T (body b P w pk A)) = Pr (JointROM.fixed T (branch b P w pk A)) := by
  unfold body branch
  simp only [JointROM.fixed,simulateQ_bind,Function.comp_def,UChallengeGame.unif_forward]
  apply bind_congr'; rintro ⟨ct,v⟩
  cases b
  · simp only [Bool.false_eq_true,if_false]
    rw [Pr,probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]
    simp [uniform]
  · simp only [if_true,simulateQ_bind,Function.comp_def,UChallengeGame.unif_forward]
    rw [Pr,UCCAAverage.uniform_mass]
    exact (uniform_then _ _).symm

private theorem key_branch (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (A : ChallengeObserver PK C S R K SS) :
    Pr (runROM (restore b (marked P w 1 1 (participant A)))) =
      Pr (P.keygen >>= fun k => runROM (branch b P w k.1 (A k.1))) := by
  rw [restored,← closed_coin]
  apply congrArg ENNReal.toReal
  apply ROMExt.probOutput_congr; intro T
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  simp only [saltedFO,JointROM.fixed,simulateQ_bind,Function.comp_def,UChallengeGame.unif_forward,
    sfoKeyAt,hquery,simulateQ_query_bind,simulateQ_pure,bind_assoc,pure_bind]
  apply bind_congr'; rintro ⟨pk,sk⟩
  change Pr (uniform Z >>= fun _ => JointROM.fixed T (body b P w pk (A pk))) = _
  rw [Pr,probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]
  have hz : probFailure (uniform Z) = 0 := by simp [uniform]
  simp only [hz,tsub_zero,one_mul]
  exact body_prob b P w T pk (A pk)

/-- A normalized Figure 4 bound for a participant that requests one
challenge, then makes public G₂/F queries. Keys come from the actual KEM. -/
theorem indCCA_one_challenge (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (A : ChallengeObserver PK C S R K SS)
    (qF : ℕ) (budget : ∀ pk ct z, Within cost (A pk ct z) qF)
    (legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant A))) legal ≤
      Pr (P.keygen >>= fun k => revealBranch P w k.1 (A k.1)) + (qF:ℝ)/Fintype.card K := by
  rw [Figure5Game.normalized]
  change |Pr _ - Pr _| ≤ _
  rw [key_branch,key_branch]
  exact mixture_gap P.keygen _ _ _ _ (by positivity) fun k => saltedFO_gap P w inj k.1 (A k.1) qF (budget k.1)

end
end Frodo.Security.Figure5Public
