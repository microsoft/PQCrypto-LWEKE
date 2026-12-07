import SecurityProofs.AppendixC.UOneChallenge

/-! A one-user, one-challenge Figure 6 solver whose continuation can use
private coins and the actual target plaintext-checking oracle. -/
namespace Frodo.Security.UAfterChallengeSolver
open Games OracleSpec OracleComp USimulation
open scoped Classical
noncomputable section

variable {ι PK SK C M α β : Type} {H : OracleSpec ι}

abbrev Body (M C α : Type) := PublicComp ((M × C) →ₒ Bool) α
abbrev Target (H : OracleSpec ι) (M C : Type) := PublicOracles H ++ₒ pcaSpec 1 M C

def eval [DecidableEq M] (dec : C → Option M) (p : Body M C α) : ProbComp α :=
  UChallenge.fixed (fun a : M × C => decide (dec a.2 = some a.1)) p

/-- A PKE using private randomness for key generation and encryption. -/
def privateScheme (H : OracleSpec ι) (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) : PKE H PK SK C M where
  keygen := liftM gen
  encrypt pk m := liftM (enc pk m)
  decrypt sk c := pure (dec sk c)

private def forward (H : OracleSpec ι) : QueryImpl (unifSpec ++ₒ ((M × C) →ₒ Bool)) (OracleComp (Target H M C)) where
  impl | query i a => match i,a with
    | .inl n,t => liftM (query (spec:=Target H M C) (.inl (.inl n)) t)
    | .inr (),(m,c) => liftM (query (spec:=Target H M C) (.inr (.inr ())) ((0:Fin 1),m,c))

/-- Forward each candidate test to the target challenger for user zero. -/
def solver (H : OracleSpec ι) (dummy : M) (B : PK → C → Body M C (Option M))
    (pub : Fin 1 → PK) : OracleComp (Target H M C) (Fin 1 × M) := do
  let c ← liftM (query (spec:=Target H M C) (.inr (.inl ())) (0:Fin 1))
  let v ← simulateQ (forward H) (B (pub 0) c)
  return (0,v.getD dummy)

def checkCost : ℕ ⊕ Unit → ℕ
  | .inl _ => 0
  | .inr () => 1

private theorem forward_budget (H : OracleSpec ι) (p : Body M C α) (n : ℕ)
    (hp : Within checkCost p n) : Within USimulation.pcoCost (simulateQ (forward H) p) n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind j x k ih =>
    obtain ⟨hc,hk⟩ := hp
    cases j with
    | inl j =>
      simp only [simulateQ_query_bind,forward]
      exact ⟨hc,fun y => ih y _ (hk y)⟩
    | inr j =>
      cases j
      rcases x with ⟨m,c⟩
      simp only [simulateQ_query_bind,forward]
      exact ⟨hc,fun y => ih y _ (hk y)⟩

/-- The only additional query of the solver is a challenge; it does not
consume the continuation's plaintext-check budget. -/
theorem budget (H : OracleSpec ι) (dummy : M) (B : PK → C → Body M C (Option M))
    (pub : Fin 1 → PK) (q : ℕ) (hq : ∀ c, Within checkCost (B (pub 0) c) q) :
    Within USimulation.pcoCost (solver H dummy B pub) q := by
  refine ⟨Nat.zero_le _,fun c => ?_⟩
  exact Within.bind (n:=q) (m:=0) (forward_budget H _ q (hq c)) (fun _ => trivial)

private theorem play_bind {J S : Type} {O : OracleSpec J}
    (hd : QueryImpl O (Games.Handler H S)) (p : OracleComp (PublicOracles H ++ₒ O) α)
    (f : α → OracleComp (PublicOracles H ++ₒ O) β) (s : S) :
    play hd (p >>= f) s = (play hd p s >>= fun v => play hd (f v.1) v.2) := by
  simp [Games.play,Function.comp_def]

variable [DecidableEq M] [Fintype M] [Nonempty M]

private theorem play_forward (H : OracleSpec ι)
    (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C) (dec : SK → C → Option M)
    (ks : Fin 1 → PK × SK) (h : Hist 1 1 M) (p : Body M C α) :
    play (pcaHandler (privateScheme H gen enc dec) ks) (simulateQ (forward H) p) h =
      (do let z ← (liftM (eval (dec (ks 0).2) p) : PublicComp H α); pure (z,h)) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [eval,UChallenge.fixed,Games.play,StateT.run_failure']
  | query_bind i x k ih =>
    cases i with
    | inl n =>
      simp only [simulateQ_query_bind,eval,UChallenge.fixed,forward,play_bind]
      change ((do let y ← liftM (query (spec:=PublicOracles H) (.inl n) x); pure (y,h)) >>= _) = _
      simp only [bind_assoc,pure_bind,monadLift_bind]
      change ((liftM (query (spec:=PublicOracles H) (.inl n) x)) >>= _) =
        ((liftM (query (spec:=PublicOracles H) (.inl n) x)) >>= _)
      congr 1; funext y; exact ih y
    | inr i =>
      cases i
      rcases x with ⟨m,c⟩
      simp only [simulateQ_query_bind,eval,UChallenge.fixed,forward,play_bind]
      change (pure (decide (dec (ks 0).2 c = some m),h) >>= _) =
        ((liftM (pure (decide (dec (ks 0).2 c = some m)) >>= _)) >>= _)
      rw [pure_bind, pure_bind]
      exact ih (decide (dec (ks 0).2 c = some m))

private theorem play_challenge (H : OracleSpec ι)
    (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C) (dec : SK → C → Option M)
    (ks : Fin 1 → PK × SK) :
    play (pcaHandler (privateScheme H gen enc dec) ks)
      (liftM (query (spec:=Target H M C) (.inr (.inl ())) (0:Fin 1))) (Hist.empty : Hist 1 1 M) =
      (do let m ← liftM (Games.uniform M); let c ← liftM (enc (ks 0).1 m)
          pure (c,Hist.empty.record 0 m (by change 0 < 1; decide))) := by
  rw [play,simulateQ_query]
  change (Games.challenge (0:Fin 1) _ (Hist.empty : Hist 1 1 M)) = _
  simp [Games.challenge,privateScheme,Hist.empty,bind_assoc]

/-- The actual Figure 6 game executes the conditional checker on the same
key, ciphertext, and private plaintext used for the membership test. -/
theorem solver_game (H : OracleSpec ι) [DecidableEq ι] [H.DecidableEq] [∀ j, SelectableType (H.range j)]
    (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C) (dec : SK → C → Option M)
    (dummy : M) (B : PK → C → Body M C (Option M)) :
    runROM (owPCA (privateScheme H gen enc dec) 1 1 (solver H dummy B)) =
      (do let (pk,sk) ← gen
          let m ← Games.uniform M
          let c ← enc pk m
          let v ← eval (dec sk) (B pk c)
          return decide (v.getD dummy = m)) := by
  let d : ProbComp Bool := do
    let (pk,sk) ← gen
    let m ← Games.uniform M
    let c ← enc pk m
    let v ← eval (dec sk) (B pk c)
    return decide (v.getD dummy = m)
  have eqn : owPCA (privateScheme H gen enc dec) 1 1 (solver H dummy B) =
      (liftM d : PublicComp H Bool) := by
    simp only [owPCA, owPCATrace, drawKeys, solver, play_bind, bind_assoc, pure_bind]
    have hch (ks : Fin 1 → PK × SK) := play_challenge H gen enc dec ks
    have hfw (ks : Fin 1 → PK × SK) (h : Hist 1 1 M) (p : Body M C (Option M)) :=
      play_forward H gen enc dec ks h p
    simp only [hch, hfw, bind_assoc, pure_bind]
    simp [Games.play, privateScheme, Hist.empty, Function.comp_def, d,
      monadLift_bind, bind_assoc, pure_bind, liftM_pure, Fin.cases_zero]
  rw [eqn,STChallenge.rom_eq,STChallenge.close_coin]
  simp only [bind_assoc,pure_bind,bind_pure,d]

end
end Frodo.Security.UAfterChallengeSolver
