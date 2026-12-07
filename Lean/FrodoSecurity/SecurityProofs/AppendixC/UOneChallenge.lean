import SecurityProofs.AppendixC.USimulation
import SecurityProofs.AppendixC.UChallenge
import SecurityProofs.AppendixC.STChallenge

/-! Single challenge followed by adaptive F queries: a classical U
challenge-key distinguisher gives a one-way adversary with plaintext
checking. There is no decapsulation interface in this restricted game. -/
namespace Frodo.Security.UOneChallenge
open Games DeferredSampling OracleSpec OracleComp
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M C K α : Type} [DecidableEq M] [DecidableEq C]

abbrev F (M C K : Type) := (M × C) →ₒ K
abbrev Attack (PK M C K : Type) := PK → C → K → OracleComp (F M C K) Bool

/-- Run an F-query adversary and extract the first checked message for the
challenge ciphertext. A query made just before the adversary aborts still
counts. The candidate and ciphertext are the actual public query input. -/
private def recoverTree (mctx : Type → Type 1) [Monad mctx]
    (pco : M → mctx Bool) (read : M × C → mctx K) (ct : C) :
    FreeMonad (OracleQuery (F M C K)) α → mctx (Option M)
  | .pure _ => pure none
  | .roll (.query () a) k =>
    if a.2 = ct then do
      let ok ← pco a.1
      if ok then return some a.1
      else recoverTree mctx pco read ct (k (← read a))
    else do recoverTree mctx pco read ct (k (← read a))

private def checkedRun (dec : C → Option M) (ct : C) (p : OracleComp (F M C K) α) :
    OracleComp (F M C K) (Option M) :=
  recoverTree _ (fun m => pure (decide (dec ct = some m)))
    (fun a => OracleComp.lift (query () a)) ct p.run

/-- On a correctly decrypting challenge, the implemented extractor finds
the sampled message exactly when the distinguisher queries its final-hash
address. This covers arbitrary control flow and adversary aborts. -/
private theorem recover_eq (dec : C → Option M) (ct : C) (m : M) (correct : dec ct = some m)
    (p : OracleComp (F M C K) α) :
    ((fun x => decide (x = some m)) <$> checkedRun dec ct p) = asked (m,ct) p := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind i a k ih =>
    cases i
    obtain ⟨msg,c⟩ := a
    change ((fun x => decide (x = some m)) <$> (if c = ct then
      pure (decide (dec ct = some msg)) >>= fun ok =>
        if ok then pure (some msg) else (liftM (query (spec := F M C K) () (msg,c))) >>=
          fun y => checkedRun dec ct (k y)
      else (liftM (query (spec := F M C K) () (msg,c))) >>= fun y => checkedRun dec ct (k y))) =
      (if (msg,c) = (m,ct) then pure true else
        (liftM (query (spec := F M C K) () (msg,c))) >>= fun y => asked (m,ct) (k y))
    by_cases hc : c = ct <;> by_cases hm : msg = m <;> simp_all [map_bind]
    simp [Ne.symm hm,map_bind,ih]

private theorem lazy_map [DecidableEq K] [SelectableType K] (p : OracleComp (F M C K) α) (f : α → β) :
    lazyGame ∅ (f <$> p) = f <$> lazyGame ∅ p := by simp [lazyGame, Function.comp_def]

variable [Fintype K] [Nonempty K] [DecidableEq K] [SelectableType K]

def real (pk : PK) (m : M) (c : C) (A : Attack PK M C K) : ProbComp Bool :=
  lazyGame ∅ ((liftM (query (spec := F M C K) () (m,c))) >>= A pk c)

def ideal (pk : PK) (c : C) (A : Attack PK M C K) : ProbComp Bool :=
  ($ᵗ K) >>= fun z => lazyGame ∅ (A pk c z)

def recover (pk : PK) (dec : C → Option M) (c : C) (A : Attack PK M C K) : ProbComp (Option M) :=
  ($ᵗ K) >>= fun z => lazyGame ∅ (checkedRun dec c (A pk c z))

private abbrev win (p : ProbComp Bool) := (probOutput p true).toReal

theorem fixed_bound (pk : PK) (dec : C → Option M) (m : M) (c : C) (A : Attack PK M C K) :
    |win (real pk m c A) - win (ideal pk c A)| ≤
      win ((fun x => decide (x = some m)) <$> recover pk dec c A) + (if dec c = some m then 0 else 1) := by
  by_cases h : dec c = some m
  · rw [if_pos h, add_zero]
    have eq : ((fun x => decide (x = some m)) <$> recover pk dec c A) =
      (($ᵗ K) >>= fun z => lazyGame ∅ (asked (m,c) (A pk c z))) := by
      unfold recover
      rw [map_bind]
      congr 1
      funext z
      rw [← lazy_map, recover_eq dec c m h]
    rw [eq]
    exact lazy_real_ideal_gap (m,c) (A pk c) (Classical.choice ‹Nonempty K›)
  · rw [if_neg h]
    have unit (p : ProbComp Bool) : win p ≤ 1 := by
      simpa [win] using ENNReal.toReal_mono (by simp : (1 : ℝ≥0∞) ≠ ⊤) (probOutput_le_one (oa:=p) (x:=true))
    have pos (p : ProbComp Bool) : 0 ≤ win p := ENNReal.toReal_nonneg
    rw [abs_le]
    constructor <;> linarith [pos (real pk m c A), pos (ideal pk c A),
      unit (real pk m c A), unit (ideal pk c A),
      pos ((fun x => decide (x = some m)) <$> recover pk dec c A)]

section SearchGame
open SimOracle
variable [Fintype M] [Nonempty M]

/-- A PKE whose fresh algorithm coins are private. Fixing Figure 7's G table
gives such a scheme, with the salt as a fresh encryption coin. -/
def privatePKE (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) : PKE (F M C K) PK SK C M where
  keygen := liftM gen
  encrypt pk m := liftM (enc pk m)
  decrypt sk ct := pure (dec sk ct)

abbrev Target (M C K : Type) := PublicOracles (F M C K) ++ₒ pcaSpec 1 M C

private def pco (ct : C) (m : M) : OracleComp (Target M C K) Bool :=
  liftM (query (spec:=Target M C K) (.inr (.inr ())) ((0:Fin 1),m,ct))

private def rr (z : M × C) : OracleComp (Target M C K) K :=
  liftM (query (spec:=Target M C K) (.inl (.inr ())) z)

private def runA (ct : C) (p : OracleComp (F M C K) α) : OracleComp (Target M C K) (Option M) :=
  recoverTree _ (pco ct) rr ct p.run

private def challenge0 : OracleComp (Target M C K) C :=
  liftM (query (spec:=Target M C K) (.inr (.inl ())) (0:Fin 1))

private def kcoin (d : ProbComp α) : OracleComp (Target M C K) α := liftM (liftM d : PublicComp (F M C K) α)

/-- One genuine OW challenge and exactly the plaintext checks needed to
test the hash queries on its ciphertext. Return the public dummy on a miss. -/
def solver (dummy : M) (A : Attack PK M C K) (pub : Fin 1 → PK) :
    OracleComp (Target M C K) (Fin 1 × M) := do
  let c ← challenge0
  let z ← kcoin ($ᵗ K)
  let v ← runA c (A (pub 0) c z)
  return (0,v.getD dummy)

private def embed (p : OracleComp (F M C K) α) : PublicComp (F M C K) α :=
  simulateQ ⟨fun | query () z => UChallenge.read z⟩ p

private theorem play_runA (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (keys : Fin 1 → PK × SK) (h : Hist 1 1 M) (ct : C)
    (p : OracleComp (F M C K) α) :
    play (pcaHandler (privatePKE gen enc dec) keys) (runA ct p) h =
    (do let v ← embed (checkedRun (dec (keys 0).2) ct p); return (v,h)) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [runA,checkedRun,recoverTree,play,embed]
  | query_bind i a k ih =>
    cases i
    change play _ (if a.2 = ct then pco ct a.1 >>= fun yes =>
        if yes then pure (some a.1) else rr a >>= fun y => runA ct (k y)
      else rr a >>= fun y => runA ct (k y)) h = _
    change _ = (embed (if a.2 = ct then
        pure (decide (dec (keys 0).2 ct = some a.1)) >>= fun yes =>
          if yes then pure (some a.1) else liftM (query (spec:=F M C K) () a) >>= fun y => checkedRun (dec (keys 0).2) ct (k y)
      else liftM (query (spec:=F M C K) () a) >>= fun y => checkedRun (dec (keys 0).2) ct (k y)) >>= _)
    have readEq : play (pcaHandler (privatePKE gen enc dec) keys)
        (rr a >>= fun y => runA ct (k y)) h =
        (embed (liftM (query (spec:=F M C K) () a) >>= fun y => checkedRun (dec (keys 0).2) ct (k y)) >>=
          fun v => pure (v,h)) := by
      simp only [play, rr, simulateQ_query_bind, StateT.run_bind, bind_assoc, Function.comp_apply]
      change ((UChallenge.read a >>= fun x => pure (x,h)) >>= _) =
        (embed (liftM (query (spec:=F M C K) () a) >>= fun y => checkedRun (dec (keys 0).2) ct (k y)) >>= fun v => pure (v,h))
      have hemb : embed (liftM (query (spec:=F M C K) () a) >>= fun y => checkedRun (dec (keys 0).2) ct (k y)) =
          (UChallenge.read a >>= fun x => embed (checkedRun (dec (keys 0).2) ct (k x))) := by
        simp only [embed, simulateQ_query_bind, Function.comp_def]
      rw [bind_assoc, hemb, bind_assoc]
      congr 1
      funext x
      rw [pure_bind]
      exact ih x
    by_cases eqn : a.2 = ct
    · simp only [if_pos eqn,pure_bind]
      rw [play,pco,simulateQ_query_bind, StateT.run_bind]
      change ((do let v ← (privatePKE gen enc dec (K:=K)).dec (keys 0).2 ct; pure (decide (v = some a.1),h)) >>= _) = _
      simp only [privatePKE, PKE.dec, pure_bind,Function.comp_apply]
      by_cases ok : dec (keys 0).2 ct = some a.1
      · simp [ok,embed]
      · simp only [ok, decide_false, Bool.false_eq_true, ↓reduceIte]
        exact readEq
    · simpa only [if_neg eqn] using readEq


private theorem play_bind {S : Type} (handler : QueryImpl (pcaSpec 1 M C) (Handler (F M C K) S))
    (p : OracleComp (Target M C K) α) (f : α → OracleComp (Target M C K) β) (s : S) :
    play handler (p >>= f) s = (do let (a,t) ← play handler p s; play handler (f a) t) := by
  simp [play,Function.comp_def]

private theorem play_coin {S : Type} (handler : QueryImpl (pcaSpec 1 M C) (Handler (F M C K) S))
    (d : ProbComp α) (s : S) :
    play handler (kcoin d) s = ((liftM d : PublicComp (F M C K) α) >>= fun z => pure (z,s)) := by
  induction d using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind j t k ih =>
    change play handler ((liftM (query (spec:=Target M C K) (.inl (.inl j)) t)) >>= fun x => kcoin (k x)) s = _
    rw [play_bind]
    change (((liftM (query (spec:=PublicOracles (F M C K)) (.inl j) t)) >>= fun y => pure (y,s)) >>= _) = _
    simp only [bind_assoc,pure_bind,ih,monadLift_bind]
    rfl

private theorem chal_run (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (keys : Fin 1 → PK × SK) :
    play (pcaHandler (privatePKE gen enc dec) keys) (challenge0 (K:=K) (M:=M))
      (Hist.empty : Hist 1 1 M) =
    (do let m ← liftM (Games.uniform M)
        let c ← liftM (enc (keys 0).1 m)
        return (c,Hist.empty.record 0 m (by change 0 < 1; omega))) := by
  rw [play,challenge0,simulateQ_query]
  change (Games.challenge (0 : Fin 1) _ (Hist.empty : Hist 1 1 M)) = _
  simp [challenge,privatePKE,Hist.empty,bind_assoc]

private def opened (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (dummy : M) (A : Attack PK M C K) : PublicComp (F M C K) Bool := do
  let (pk,sk) ← liftM gen
  let m ← liftM (Games.uniform M)
  let c ← liftM (enc pk m)
  let z ← liftM ($ᵗ K)
  let v ← embed (checkedRun (dec sk) c (A pk c z))
  return decide (v.getD dummy = m)

private theorem open_solver (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (dummy : M) (A : Attack PK M C K) :
    owPCA (privatePKE gen enc dec) 1 1 (solver dummy A) = opened gen enc dec dummy A := by
  simp only [owPCA,owPCATrace,drawKeys,opened,solver,play_bind,chal_run,play_runA,
    play_coin,bind_assoc,pure_bind]
  simp [play,privatePKE,Hist.empty,Function.comp_def]

private theorem close_embed (c : (F M C K).QueryCache) (p : OracleComp (F M C K) α) :
    STChallenge.closeAt (embed p) c = (simulateQ randomOracle p).run c := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure => simp [STChallenge.closeAt,embed]
  | failure => simp [STChallenge.closeAt,embed,StateT.run_failure']
  | query_bind i a k ih =>
    cases i
    simp only [embed, simulateQ_query_bind]
    change STChallenge.closeAt (UChallenge.read a >>= fun y => embed (k y)) c = _
    rw [STChallenge.close_bind]
    simp only [simulateQ_query_bind,StateT.run_bind,STChallenge.closeAt,UChallenge.read,
      simulateQ_query,Function.comp_def]
    congr 1
    funext v
    exact ih v.1 v.2

/-- Figure 6 against the actual checking reduction. This gives its precise
winning distribution, with the same private challenge and public hash as
in the conditional U experiment. -/
theorem solver_game (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (dummy : M) (A : Attack PK M C K) :
    runROM (owPCA (privatePKE gen enc dec) 1 1 (solver dummy A)) =
    (do let (pk,sk) ← gen
        let m ← Games.uniform M
        let c ← enc pk m
        let v ← recover pk (dec sk) c A
        return decide (v.getD dummy = m)) := by
  rw [open_solver,opened,STChallenge.rom_eq]
  simp only [STChallenge.close_bind, STChallenge.close_coin, STChallenge.close_pure,
    close_embed,recover,lazyGame,StateT.run'_eq,map_eq_bind_pure_comp,bind_assoc,pure_bind,
    Function.comp_def]


private theorem dummy_mono (p : ProbComp (Option M)) (m dummy : M) :
    win ((fun x => decide (x = some m)) <$> p) ≤ win ((fun x => decide (x.getD dummy = m)) <$> p) := by
  apply ENNReal.toReal_mono probOutput_ne_top
  rw [probOutput_map_eq_tsum_ite,probOutput_map_eq_tsum_ite]
  apply ENNReal.tsum_le_tsum
  intro x
  by_cases hm : x = some m
  · subst x; simp
  · simp [hm]

/-- Sample the same joint key, plaintext, and ciphertext for both games. -/
def challengeTape (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C) :
    ProbComp ((PK × SK) × M × C) := do
  let ks ← gen
  let m ← Games.uniform M
  let c ← enc ks.1 m
  return (ks,m,c)

private theorem mixed {T : Type} [Fintype T] (d : ProbComp T)
    (f g a b : T → ProbComp Bool) (h : ∀ t, |win (f t) - win (g t)| ≤ win (a t) + win (b t)) :
    |win (d >>= f) - win (d >>= g)| ≤ win (d >>= a) + win (d >>= b) := by
  simp only [win,probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum
    (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top),ENNReal.toReal_mul]
  rw [← Finset.sum_sub_distrib, ← Finset.sum_add_distrib]
  apply (Finset.abs_sum_le_sum_abs _ _).trans
  apply Finset.sum_le_sum
  intro t _
  rw [← mul_sub,abs_mul,abs_of_nonneg ENNReal.toReal_nonneg,←mul_add]
  exact mul_le_mul_of_nonneg_left (h t) ENNReal.toReal_nonneg

/-- For a single challenge followed by adaptive F reads, the raw distinguishing
gap is at most the genuine Figure 6 winning probability of the constructed
black-box checker plus the honest decryption-failure probability. -/
theorem to_owPCA [Fintype PK] [Fintype SK] [Fintype C]
    (gen : ProbComp (PK × SK)) (enc : PK → M → ProbComp C)
    (dec : SK → C → Option M) (dummy : M) (A : Attack PK M C K) :
    let d := challengeTape gen enc
    |(probOutput (d >>= fun t => real t.1.1 t.2.1 t.2.2 A) true).toReal -
      (probOutput (d >>= fun t => ideal t.1.1 t.2.2 A) true).toReal| ≤
    Games.searchAdvantage (runROM (owPCA (privatePKE gen enc dec) 1 1 (solver dummy A))) +
      (probOutput (d >>= fun t => pure (decide (dec t.1.2 t.2.2 ≠ some t.2.1))) true).toReal := by
  intro d
  let a := fun (t : (PK × SK) × M × C) =>
    ((fun x : Option M => decide (x.getD dummy = t.2.1)) <$> recover t.1.1 (dec t.1.2) t.2.2 A)
  have score : runROM (owPCA (privatePKE gen enc dec) 1 1 (solver dummy A)) = (d >>= a) := by
    rw [solver_game]
    simp only [a,d,challengeTape,map_eq_bind_pure_comp,bind_assoc,pure_bind,Function.comp_def]
  rw [score]
  apply mixed
  intro t
  refine (fixed_bound t.1.1 (dec t.1.2) t.2.1 t.2.2 A).trans (add_le_add (dummy_mono _ _ dummy) ?_)
  by_cases h : dec t.1.2 t.2.2 = some t.2.1 <;> simp [h,win]

end SearchGame


end
end Frodo.Security.UOneChallenge
