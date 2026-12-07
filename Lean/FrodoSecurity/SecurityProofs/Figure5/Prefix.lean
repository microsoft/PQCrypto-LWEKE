import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.Figure5.PublicCCA

/-! A one-user Figure 4 participant may adaptively query the public G₂ and
F oracles before requesting its challenge. For each fixed collection of
all three tables its prefix commutes with the independently sampled
encapsulation. This preserves correlations from repeated hash queries on
both sides of the challenge when the lazy shared ROM is restored. -/
namespace Frodo.Security.Figure5Prefix
open Games OracleSpec OracleComp Figure5Public Figure5Game Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C S M Z D R K SS X Y : Type}

/-- The state returned by the public prefix is available to the entire
post-challenge observer. -/
abbrev Prefix (PK R K SS X : Type) := PK → Post R K SS X
abbrev Suffix (PK C S R K SS X : Type) := X → ChallengeObserver PK C S R K SS

def original (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X) (pub : Fin 1 → PK) :
    OracleComp (Source 1 D R K SS C S) Bool := do
  let x ← Figure5Public.forward (ccaSpec 1 (C×S) SS) (embed (D:=D) (pre (pub 0)))
  participant (post x) pub

def delayed (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X) :
    ChallengeObserver PK C S R K SS := fun pk ct z => pre pk >>= fun x => post x pk ct z

theorem budget (w : Unit ⊕ Unit → ℕ) (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X)
    (n m : ℕ) (hp : ∀ pk, Within w (pre pk) n)
    (ht : ∀ x pk ct z, Within w (post x pk ct z) m) :
    ∀ pk ct z, Within w (delayed pre post pk ct z) (n+m) :=
  fun pk ct z => Within.bind (hp pk) (fun x => ht x pk ct z)

private theorem play_then {I J : Type} {H : OracleSpec I} {Q : OracleSpec J}
    (handler : QueryImpl Q (Handler H Y)) (p : PublicComp H X)
    (f : X → OracleComp (PublicOracles H ++ₒ Q) Bool) (s : Y) :
    Games.play handler (Figure5Public.forward Q p >>= f) s =
      (p >>= fun x => Games.play handler (f x) s) := by
  unfold Games.play
  rw [simulateQ_bind,StateT.run_bind]
  change (Games.play handler (Figure5Public.forward Q p) s >>= _) = _
  rw [public_play]
  simp only [bind_assoc,pure_bind,Function.comp_def]

private theorem embed_bind (p : Post R K SS X) (k : X → Post R K SS Y) :
    embed (D:=D) (p >>= k) = (embed p >>= fun x => embed (k x)) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [embed,OracleComp.construct']
  | query_bind i a f ih =>
    rw [bind_assoc]
    rcases i with ⟨⟩ | ⟨⟩ <;>
      change (hquery _ a >>= _) = ((hquery _ a >>= _) >>= _) <;>
      rw [bind_assoc] <;> exact congrArg _ (funext ih)

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
private theorem score (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (ks : Keys 1 PK SK Z D) (A : ChallengeObserver PK C S R K SS) :
    (Games.play (ccaHandler (saltedFO P w) ks b) (participant A (fun j => (ks j).1))
        (Hist.empty : Hist 1 1 (C×S)) >>= fun v => pure (v.1 == b)) =
      (Figure5Public.body b P w (ks 0).1 (A (ks 0).1) >>= fun v => pure (v == b)) := by
  rw [← play_one b P w ks A,bind_assoc]
  simp only [pure_bind]

private theorem stages (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : JointROM.Tables (H D R K SS)) (A : Attack 1 PK D R K SS C S) :
    JointROM.fixed T (indCCA (saltedFO P w) 1 1 A) = (uniform Bool >>= fun b =>
      JointROM.fixed T (drawKeys (saltedFO (SS:=SS) P w).keygen 1) >>= fun ks =>
      JointROM.fixed T (Games.play (ccaHandler (saltedFO P w) ks b) (A (fun j => (ks j).1))
        (Hist.empty : Hist 1 1 (C×S)) >>= fun x => pure (x.1 == b))) := by
  simp only [indCCA,indCCAFixed,JointROM.fixed,simulateQ_bind,Function.comp_def,UChallengeGame.unif_forward]

/-- Equality holds for each individual fixed three-table interpretation,
including tables on which the prefix already knows a challenge input. -/
theorem fixed_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X) (T : JointROM.Tables (H D R K SS)) (v : Bool) :
    probOutput (JointROM.fixed T (indCCA (saltedFO P w) 1 1 (original pre post))) v =
      probOutput (JointROM.fixed T (indCCA (saltedFO P w) 1 1 (participant (delayed pre post)))) v := by
  rw [stages,stages]
  apply ProbCompLaws.output_bind_congr; intro b
  apply ProbCompLaws.output_bind_congr; intro ks
  let pk := (ks 0).1
  let adv := fun (a : OracleComp (Source 1 D R K SS C S) Bool) => Games.play (ccaHandler (saltedFO (SS:=SS) P w) ks b) a (Hist.empty : Hist 1 1 (C×S))
  let pub := fun j => (ks j).1
  let close := JointROM.fixed (α:=Bool) T
  let test := fun v : Bool => (pure (v == b) : PublicComp (H D R K SS) Bool)
  change probOutput (close (adv (original pre post pub) >>= fun x => test x.1)) v =
    probOutput (close (adv (participant (delayed pre post) pub) >>= fun x => test x.1)) v
  have l : (adv (original pre post pub) >>= fun x => test x.1) =
      (embed (D:=D) (pre pk) >>= fun x => Figure5Public.body b P w pk (post x pk) >>= test) := by
    unfold adv original
    rw [play_then,bind_assoc]
    exact congrArg (fun f => embed (D:=D) (pre pk) >>= f) (funext (fun x => score b P w ks (post x)))
  rw [l,show (adv (participant (delayed pre post) pub) >>= fun x => test x.1) =
    (Figure5Public.body b P w pk (delayed pre post pk) >>= test) from score b P w ks _]
  simp only [close,Figure5Public.body,delayed,embed_bind,JointROM.fixed,simulateQ_bind,simulateQ_pure,
    Function.comp_def,UChallengeGame.unif_forward,bind_assoc]
  let pref := JointROM.fixed T (embed (pre pk))
  let enc := JointROM.fixed T ((saltedFO (SS:=SS) P w).encaps pk)
  let encz := enc >>= fun e => uniform SS >>= fun z => (pure (e.1, if b then z else e.2) : ProbComp _)
  let rest := fun (x : X) (e : (C×S)×SS) =>
    JointROM.fixed T (embed (post x pk e.1 e.2) >>= test)
  have comm := STChance.output_comm pref encz rest v
  simpa only [pref,encz,enc,rest,JointROM.fixed,simulateQ_bind,Function.comp_def,bind_assoc,pure_bind] using comm

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [SelectableType SS] [SelectableType (R×K)] [DecidableEq SS]
local instance rangeFin (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
local instance rangeNe (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

theorem game_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X) :
    (evalDist (runROM (indCCA (saltedFO P w) 1 1 (original pre post)))).run =
      (evalDist (runROM (indCCA (saltedFO P w) 1 1 (participant (delayed pre post))))).run := by
  apply evalDist_ext_probEvent; intro v
  apply ROMExt.probOutput_congr
  exact fun T => fixed_law P w pre post T v

end
end Frodo.Security.Figure5Prefix
