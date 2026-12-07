import SecurityProofs.Figure5.DecapGuessLaw
import SecurityProofs.Figure5.DecapGuessROMZero

/-! One honest Figure 5 challenge followed by arbitrary same-user
decapsulations and public G₁, G₂, F queries in the Figure 4 experiment. -/
namespace Frodo.Security.Figure5DecapGuessCCA
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapPatch Figure5DecapExclusion
open Figure5DecapGuessROMGame
open Figure5Public (addr closed_coin)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1400000
variable {PK SK C M S D R K Z SS X : Type}
  [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
abbrev Observer (PK D R K SS C S : Type) := PK → After D R K SS C S
private abbrev H (D R K SS : Type) := hashSpec D R K SS

def setup (P : ExplicitPKE PK SK C M R) (S Z : Type) [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] :
    ProbComp ((PK×SK) × Z × M × S) := do
  let keys ← P.keygen
  let fb ← uniform Z
  let m ← uniform M
  let s ← uniform S
  return (keys,fb,m,s)

private theorem first_play (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (ks : Keys 1 PK SK Z D) (A : Observer PK D R K SS C S) :
    (Games.play (ccaHandler (saltedFO P w) ks b) (Figure5DecapOnly.first A (fun i => (ks i).1))
      (Hist.empty : Hist 1 1 (C×S)) >>= fun z => pure z.1) =
      ((saltedFO (SS:=SS) P w).encaps (ks 0).1 >>= fun e =>
        (liftM (uniform SS) : PublicComp (H D R K SS) _) >>= fun fresh =>
        Games.play (ccaHandler (saltedFO P w) ks b) (A (ks 0).1 e.1 (if b then fresh else e.2))
          (logged e.1) >>= fun z => pure z.1) := by
  simp only [Games.play,Figure5DecapOnly.first,simulateQ_query_bind,StateT.run_bind,Function.comp_def,bind_assoc]
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [bind_assoc,Function.comp_def]
  let h : Hist 1 1 (C×S) := Hist.empty
  change ((Games.challenge (0 : Fin 1) _ h) >>= _) = _
  rw [Games.challenge,dif_pos (show (h.entries 0).length < 1 by exact Nat.zero_lt_succ 0)]
  simp only [bind_assoc,pure_bind]
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).encaps (ks 0).1 >>= f)
  funext e; obtain ⟨ct,v⟩ := e
  rfl

private theorem first_restore (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (A : Observer PK D R K SS C S) :
    restore b (marked P w 1 1 (Figure5DecapOnly.first A)) =
      ((saltedFO (SS:=SS) P w).keygen >>= fun keys =>
        let ks := fun _ : Fin 1 => keys
        (saltedFO (SS:=SS) P w).encaps keys.1 >>= fun e =>
        (liftM (uniform SS) : PublicComp (H D R K SS) _) >>= fun fresh =>
        Games.play (ccaHandler (saltedFO P w) ks b) (A keys.1 e.1 (if b then fresh else e.2))
          (logged e.1) >>= fun z => pure z.1) := by
  simp only [marked,markedWith,restore_bind,restore_lift,restore_pure,recover_playWith,drawKeys,bind_assoc,pure_bind]
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).keygen >>= f)
  funext key
  have single : Fin.cases key Fin.elim0 = (fun _ : Fin 1 => key) := by
    funext i
    have eq : i = 0 := Fin.ext (by omega)
    subst i; rfl
  rw [single]
  exact first_play b P w _ A

private theorem bind_output {Y : Type} (q : ProbComp Y) (f g : Y → ProbComp Bool)
    (e : ∀ y, probOutput (f y) true = probOutput (g y) true) :
    probOutput (q >>= f) true = probOutput (q >>= g) true := by
  simp only [probOutput_bind_eq_tsum,e]

private theorem fixed_restored (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (A : Observer PK D R K SS C S) :
    probOutput (fixedTable T (restore b (marked P w 1 1 (Figure5DecapOnly.first A)))) true =
      probOutput (setup P S Z >>= fun v =>
        fixedTable T (Figure5DecapGuessROMGame.round P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1) b)) true := by
  rw [first_restore]
  simp only [setup,saltedFO,sfoKeyAt,sfoEncAt,Figure5DecapGuessROMGame.round,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_g1,fixed_g2,fixed_f,
    fixed_pure,pure_bind,bind_assoc]
  apply bind_output P.keygen; rintro ⟨pk,sk⟩
  apply bind_output (uniform Z); intro fb
  apply bind_output (uniform M); intro m
  apply bind_output (uniform S); intro s
  let d := T.G₁ (w.pk pk)
  let ct := challengeCT P w T pk d m s
  let a := addr w m s d
  let val := T.F (finish w ct (.inl (T.G₂ a).2))
  have full : ¬ ((logged ct).entries 0).length < 1 := by
    change ¬ 1 < 1
    exact Nat.lt_irrefl 1
  have suffix (z : SS) :
      (fixedTable T (Games.play (ccaHandler (saltedFO P w) (fun _ : Fin 1 => (pk,sk,pk,fb,d)) b)
        (A pk ct z) (logged ct)) >>= fun v => pure v.1) = eval P w T pk sk d fb (logged ct) (A pk ct z) := by
    rw [eval_play P w T pk sk d fb _ b _ full]
    simp
  change probOutput (uniform SS >>= fun fresh => (fixedTable T (Games.play
    (ccaHandler (saltedFO P w) (fun _ : Fin 1 => (pk,sk,pk,fb,d)) b)
    (A pk ct (if b then fresh else val)) (logged ct)) >>= fun v => pure v.1)) true = _
  simp only [suffix]
  cases b
  · simp only [Bool.false_eq_true,if_false,fixed_bind,fixed_f,pure_bind,Figure5DecapGuessROMGame.fixed_post]
    rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]
    simp [uniform,Figure5DecapGuessROMGame.fixed_post]
    rfl
  · simp only [if_true,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,Figure5DecapGuessROMGame.fixed_post]
    rfl

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

local instance fh (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
local instance nh (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

open private Figure5DecapGuessROM.atTable Figure5DecapGuessROM.asTables from SecurityProofs.Figure5.DecapGuessROM in
private theorem restored (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (A : Observer PK D R K SS C S) :
    Pr (runROM (restore b (marked P w 1 1 (Figure5DecapOnly.first A)))) =
      Pr (setup P S Z >>= fun v => runROM (Figure5DecapGuessROMGame.round P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1) b)) := by
  rw [← closed_coin]
  apply congrArg ENNReal.toReal
  apply ROMExt.probOutput_congr; intro T
  rw [Figure5DecapGuessROM.atTable,Figure5DecapGuessROM.atTable,fixed_bind,Figure5DecapGuessROMGame.fixed_draw]
  exact fixed_restored b P w _ A

/-- Absolute acceptance gap of the two branches, including partial observers. -/
theorem raw_one_challenge (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (inj : Function.Injective w.key)
    (A : Observer PK D R K SS C S) (qF : ℕ) (bound : ∀ pk ct z, USimulation.Within fCost (A pk ct z) qF) :
    |Pr (runROM (restore false (marked P w 1 1 (Figure5DecapOnly.first A)))) -
      Pr (runROM (restore true (marked P w 1 1 (Figure5DecapOnly.first A))))| ≤
      Pr (setup P S Z >>= fun v => runROM (exposed P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1))) +
        (qF:ℝ)/Fintype.card K := by
  rw [restored,restored]
  exact Figure5Split.mixture_gap (setup P S Z) _ _ _ _ (by positivity) fun v =>
    round_gap P w bd bf inj v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1) qF (bound v.1.1)

/-- Normalized IND-CCA advantage for one honest challenge, with the
Figure 5 key generator, per-user blacklist, and all three shared random
oracles. Only explicit public F requests count towards qF. -/
theorem indCCA_one_challenge (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (inj : Function.Injective w.key)
    (A : Observer PK D R K SS C S) (qF : ℕ) (bound : ∀ pk ct z, USimulation.Within fCost (A pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first A))) ok ≤
      Pr (setup P S Z >>= fun v => runROM (exposed P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1))) +
        (qF:ℝ)/Fintype.card K := by
  rw [Figure5Game.normalized]
  exact raw_one_challenge P w bd bf inj A qF bound

/-- With no explicit public G₂ reads, every adaptive same-user
decapsulation is free in the bound. -/
theorem indCCA_no_public_g2 (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (inj : Function.Injective w.key)
    (A : Observer PK D R K SS C S) (qF : ℕ) (bound : ∀ pk ct z, USimulation.Within fCost (A pk ct z) qF)
    (nog : ∀ pk ct z, USimulation.Within gCost (A pk ct z) 0)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first A))) ok ≤
      (qF:ℝ)/Fintype.card K := by
  have zero := fun (v : (PK×SK) × Z × M × S) =>
    exposed_zero P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1) (nog v.1.1)
  simpa only [Pr,probOutput_bind_eq_tsum,zero,mul_zero,tsum_zero,ENNReal.toReal_zero,zero_add] using
    indCCA_one_challenge P w bd bf inj A qF bound ok

end
end Frodo.Security.Figure5DecapGuessCCA
