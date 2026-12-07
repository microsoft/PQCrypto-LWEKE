import SecurityProofs.Figure5.Mask

/-! A prechallenge transcript is independent of the honest message and salt
at fixed tables. An inlined prechallenge decryption can therefore expose the
derivation row only by guessing a fresh message/salt pair. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame
open Figure5DecapGuessCCA (setup)
open Figure5Public (addr)
open Figure5DecapPatch DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

private theorem atom (enc : (M×S) ↪ List Bool) (i) (x : (Full D R K SS C S).domain i) :
    mean (fun v => if gmark (enc v) i x then (1:ℝ) else 0) ≤ (gCost i:ℝ)/Fintype.card (M×S) := by
  rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> try simp [gmark,gCost]
  by_cases valid : ∃ v, enc v = x
  · obtain ⟨v,rfl⟩ := valid
    simp [mean,enc.injective.eq_iff]
  · have none (v : M×S) : x ≠ enc v := fun e => valid ⟨v,e.symm⟩
    simp [none]; positivity

private theorem prefix_hits (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (ct : C×S) (a : List Bool)
    (p : PublicComp (Oracles D R K SS) X) (f : X → OracleComp (Full D R K SS C S) Bool)
    (quiet : ∀ x, Within gCost (f x) 0) :
    probOutput (reveal P w T pk sk d fb (logged ct) a
      (Figure5Public.forward (ccaSpec 1 (C×S) SS) p >>= f)) true =
    probOutput (reveal P w T pk sk d fb (Hist.empty : Hist 1 1 (C×S)) a
      (Figure5Public.forward (ccaSpec 1 (C×S) SS) p)) true := by
  induction p using OracleComp.inductionOn with
  | pure x =>
    change probOutput (reveal P w T pk sk d fb (logged ct) a (f x)) true = probOutput (pure false : ProbComp Bool) true
    simpa using reveal_zero P w T pk sk d fb (logged ct) a (f x) (quiet x)
  | failure => rfl
  | query_bind i x k ih =>
    simp only [Figure5Public.forward,simulateQ_query_bind,bind_assoc]
    change probOutput (if gmark (D:=D) (R:=R) (K:=K) (SS:=SS) (C:=C) (S:=S) a (.inl i) x then pure true else
      (reply P w T pk sk d fb (logged ct)).impl (query (spec:=Full D R K SS C S) (.inl i) x) >>= _) true =
      probOutput (if gmark (D:=D) (R:=R) (K:=K) (SS:=SS) (C:=C) (S:=S) a (.inl i) x then pure true else
      (reply P w T pk sk d fb (Hist.empty : Hist 1 1 (C×S))).impl (query (spec:=Full D R K SS C S) (.inl i) x) >>= _) true
    split
    · rfl
    · have eq : (reply P w T pk sk d fb (logged ct)).impl (query (spec:=Full D R K SS C S) (.inl i) x) =
          (reply P w T pk sk d fb (Hist.empty : Hist 1 1 (C×S))).impl (query (spec:=Full D R K SS C S) (.inl i) x) := by
        rcases i with n|(⟨⟩|⟨⟩|⟨⟩) <;> rfl
      rw [eq]
      simp only [probOutput_bind_eq_tsum]
      exact tsum_congr fun y => congrArg (_ * ·) (ih y)

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

open private fixed_hit from SecurityProofs.Figure5.DecapGuessROMGame

theorem exposed_prefix_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (pk : PK) (sk : SK) (fb : Z)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) (q : ℕ)
    (budget : Within gPre (pre pk) q) (quiet : ∀ x ct z, Within gCost (post x pk ct z) 0) :
    Pr (uniform M >>= fun m => uniform S >>= fun s => runROM (exposed P w pk sk fb m s
      (delayed P w pk sk fb pre post))) ≤ (q:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  let obs := delayed P w pk sk fb pre post
  let p : PublicComp (Oracles D R K SS) Bool := do
    let m ← liftM (uniform M)
    let s ← liftM (uniform S)
    exposed P w pk sk fb m s obs
  have law : (uniform M >>= fun m => uniform S >>= fun s => runROM (exposed P w pk sk fb m s obs)) =
      runROM p := by simp only [p,Figure5Public.closed_coin]
  rw [law]
  rw [show Pr (runROM p) = _ from Figure5DecapGuessROM.average p (Figure5DecapGuessROM.support p) (fun _ hx => hx) true]
  apply (mean_le _ (fun _ => _) (fun d => ?_)).trans_eq (mean_const _)
  apply (mean_le _ (fun _ => _) (fun r => ?_)).trans_eq (mean_const _)
  apply (mean_le _ (fun _ => _) (fun k => ?_)).trans_eq (mean_const _)
  apply (mean_le _ (fun _ => _) (fun f => ?_)).trans_eq (mean_const _)
  let T := Figure5DecapGuessROM.assemble (Figure5DecapGuessROM.support p) d r k f
  let digest := T.G₁ (w.pk pk)
  let enc : (M×S) ↪ List Bool := ⟨fun v => addr w v.1 v.2 digest,bd digest⟩
  let prefixProg := Figure5Public.forward (ccaSpec 1 (C×S) SS) (expand P w pk sk fb (pre pk))
  let ref := reply P w T pk sk digest fb (Hist.empty : Hist 1 1 (C×S))
  have g := guess ref (fun v => gmark (enc v)) gCost (atom enc) prefixProg q
    (expanded_budget P w pk sk fb (pre pk) false q budget)
  rw [mean_prod,Fintype.card_prod,Nat.cast_mul] at g
  change Pr (fixedTable T p) ≤ _
  simp only [p,exposed,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_g1,fixed_g2,pure_bind,fixed_hit]
  simp only [Pr,UCCAAverage.uniform_mass] at g ⊢
  apply (mean_le _ _ (fun m => ?_)).trans g
  apply mean_le; intro s
  let ct := (P.encrypt pk m (T.G₂ (addr w m s digest)).1,s)
  have step (z : SS) := prefix_hits P w T pk sk digest fb ct (enc (m,s)) (expand P w pk sk fb (pre pk))
    (fun x => post x pk ct z) (fun x => quiet x ct z)
  rw [fixed_g1, pure_bind, fixed_g2, pure_bind]
  simp only [Figure5DecapGuessROMGame.fixed_draw, fixed_hit, UCCAAverage.uniform_mass]
  change mean (fun z : SS => Pr (reveal P w T pk sk digest fb (logged ct) (enc (m,s)) (obs ct z))) ≤ _
  simp only [obs,delayed,Pr,step,mean_const]
  rfl

end
end Frodo.Security.Figure5Mask
