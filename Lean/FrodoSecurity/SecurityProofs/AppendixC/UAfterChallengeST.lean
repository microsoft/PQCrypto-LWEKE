import SecurityProofs.AppendixC.UCCAFirstProgram
import SecurityProofs.AppendixC.UAfterChallengeBody
import SecurityProofs.AppendixC.STSecretSemantics

/-! A Figure 6 solver for the salted transform. It forwards actual G queries,
routes F queries by plaintext checks, and simulates allowed decapsulations from
the same private table. Its output distribution can be computed at fixed G. -/
namespace Frodo.Security.UAfterChallengeST
open Games OracleSpec OracleComp USimulation STCoinReplace UAfterChallenge UChallenge
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
variable {PK SK M S C R K α : Type}
abbrev Short (M S C R : Type) := STCoinReplace.Full 1 M S C R
abbrev CT (C S : Type) := C × S

def privateDraw (d : ProbComp α) : OracleComp (Short M S C R) α :=
  simulateQ ⟨fun | query n t => OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t)⟩ d

/-- An F query costs one plaintext check. Successful checks on the challenge
stop the simulation. All remaining F inputs, G queries and decapsulations
follow the control flow of the source program. -/
def extractG [DecidableEq C] [DecidableEq S] (T : Table M (CT C S) K) (ct : CT C S)
    (p : OracleComp (UCCAFirst.PostG M S C R K) α) : OracleComp (Short M S C R) (Option M) :=
  p.construct' (fun _ => pure none) (fun i x _ next => match i,x,next with
    | .inl (.inl n),t,k => OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= k
    | .inl (.inr (.inl ())),a,k => OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) a) >>= k
    | .inl (.inr (.inr ())), (m,c), k => do
      let yes : Bool ← OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,c))
      if yes && decide (c = ct) then return some m
      else k (T (c,if yes then none else some m))
    | .inr (),c,k => k (if c = ct then none else some (T (c,none)))) (pure none)

variable [DecidableEq C] [DecidableEq S] [DecidableEq M]
variable [Fintype C] [Fintype S] [Fintype M] [Fintype K] [Nonempty K]

def solver (dummy : M) (A : UCCAFirst.Attack PK M S C R K) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let ct ← OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1))
  let z ← privateDraw (Games.uniform K)
  let T ← privateDraw (Games.uniform (Table M (CT C S) K))
  let v ← extractG T ct (A (pub 0) ct z)
  return (0,v.getD dummy)

def gCost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ Unit) → ℕ
  | .inl (.inr (.inl ())) => 1
  | _ => 0

def fCost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ Unit) → ℕ
  | .inl (.inr (.inr ())) => 1
  | _ => 0

/-- Fixing the G table leaves the F-query bound unchanged on every path. -/
theorem plug_budget (g : M × S → R) (p : OracleComp (UCCAFirst.PostG M S C R K) α)
    (q : ℕ) (hp : Within fCost p q) :
    Within UAfterChallenge.hashCost (simulateQ (UCCAFirst.plugG g) p) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := hp
    rcases i with (n | (⟨⟩ | ⟨⟩)) | ⟨⟩
    · exact ⟨hc,fun y => ih y _ (hk y)⟩
    · simpa only [simulateQ_query_bind, UCCAFirst.plugG, Function.comp_def, pure_bind] using ih (g x) q (hk (g x))
    · exact ⟨hc,fun y => ih y _ (hk y)⟩
    · exact ⟨hc,fun y => ih y _ (hk y)⟩

def sourceCost (g f : ℕ) : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ Unit) → ℕ
  | .inl (.inr (.inl ())) => g
  | .inl (.inr (.inr ())) => f
  | _ => 0

def targetCost (g f : ℕ) : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr ()) => g
  | .inr (.inr ()) => f
  | _ => 0

private theorem extract_budget (T : Table M (CT C S) K) (ct : CT C S)
    (p : OracleComp (UCCAFirst.PostG M S C R K) α) (g f q : ℕ) (hp : Within (sourceCost g f) p q) :
    Within (targetCost g f) (extractG T ct p) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := hp
    rcases i with (n | (⟨⟩ | ⟨⟩)) | ⟨⟩
    · exact ⟨hc,fun y => ih y _ (hk y)⟩
    · exact ⟨hc,fun y => ih y _ (hk y)⟩
    · rcases x with ⟨m,c⟩
      refine ⟨hc,fun b => ?_⟩
      change Within _ (if b && decide (c = ct) then _ else _) _
      split
      · trivial
      · exact ih _ _ (hk _)
    · exact ih _ _ (hk _)

omit [DecidableEq C] [DecidableEq S] [DecidableEq M] [Fintype C] [Fintype S] [Fintype M] in
theorem freeDraw (p : ProbComp α) (g f : ℕ) :
    Within (targetCost g f) (privateDraw p : OracleComp (Short M S C R) α) 0 := by
  induction p using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨Nat.zero_le _,ih⟩

theorem solver_budget (dummy : M) (A : UCCAFirst.Attack PK M S C R K) (pub : Fin 1 → PK)
    (g f q : ℕ) (hp : ∀ c z, Within (sourceCost g f) (A (pub 0) c z) q) :
    Within (targetCost g f) (solver dummy A pub) q := by
  refine ⟨Nat.zero_le _,fun c => ?_⟩
  change Within _ (privateDraw (Games.uniform K) >>= _) q
  apply (Nat.zero_add q ▸ Within.bind (m:=q) (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform K) g f) ?_)
  intro z
  apply (Nat.zero_add q ▸ Within.bind (m:=q) (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Table M (CT C S) K)) g f) ?_)
  intro T
  exact Within.bind (m:=0) (extract_budget T c _ g f q (hp c z)) (fun _ => trivial)

theorem solver_g_budget (dummy : M) (A : UCCAFirst.Attack PK M S C R K) (pub : Fin 1 → PK)
    (q : ℕ) (hp : ∀ c z, Within gCost (A (pub 0) c z) q) :
    Within STEventTrace.hashCost (solver dummy A pub) q := by
  have src : gCost = sourceCost 1 0 := by funext i; rcases i with (n | (⟨⟩ | ⟨⟩)) | ⟨⟩ <;> rfl
  have dst : STEventTrace.hashCost = targetCost 1 0 := by funext i; rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩) <;> rfl
  rw [src] at hp; rw [dst]; exact solver_budget dummy A pub 1 0 q hp

theorem solver_p_budget (dummy : M) (A : UCCAFirst.Attack PK M S C R K) (pub : Fin 1 → PK)
    (q : ℕ) (hp : ∀ c z, Within fCost (A (pub 0) c z) q) :
    Within USimulation.pcoCost (solver dummy A pub) q := by
  have src : fCost = sourceCost 0 1 := by funext i; rcases i with (n | (⟨⟩ | ⟨⟩)) | ⟨⟩ <;> rfl
  have dst : USimulation.pcoCost (ι:=Unit) = targetCost 0 1 := by funext i; rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩) <;> rfl
  rw [src] at hp; rw [dst]; exact solver_budget dummy A pub 0 1 q hp

variable [Nonempty M] [Nonempty S]

abbrev decAt (P : STU.Base PK SK C M R) (g : M × S → R) (ks : Fin 1 → PK × SK) :=
  STU.checked P (fun m s => g (m,s)) (ks 0).1 (ks 0).2

theorem fb_sample {D E X Y : Type} (f : D → E) (d : ProbComp X)
    (k : X → PublicComp (D →ₒ E) Y) :
    fixed f ((liftM d : PublicComp (D →ₒ E) X) >>= k) = d >>= fun x => fixed f (k x) := by
  unfold fixed
  rw [simulateQ_bind,UChallengeGame.unif_forward]
  rfl

theorem fb_coin {D E Y : Type} (f : D → E) (n : ℕ) (t : Unit)
    (k : Fin (n+1) → PublicComp (D →ₒ E) Y) :
    fixed f (UChallenge.coin n t >>= k) = (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun x => fixed f (k x)) := by
  unfold fixed UChallenge.coin
  rw [simulateQ_query_bind]
  rfl

theorem fb_read {D E Y : Type} (f : D → E) (a : D) (k : E → PublicComp (D →ₒ E) Y) :
    fixed f (UChallenge.read a >>= k) = fixed f (k (f a)) := by
  unfold fixed UChallenge.read
  rw [simulateQ_query_bind]
  rfl

theorem fixed_draw (P : STU.Base PK SK C M R) (g : M × S → R)
    (ks : Fin 1 → PK × SK) (h : Hist 1 1 M) (d : ProbComp α)
    (k : α → OracleComp (Short M S C R) (Fin 1 × M)) :
    fixed g (STSecret.play P true ks (privateDraw d >>= k) h) =
      (d >>= fun z => fixed g (STSecret.play P true ks (k z) h)) := by
  induction d using OracleComp.inductionOn with
  | pure z =>
    rw [show privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (pure z) = pure z from simulateQ_pure _ z,
      pure_bind, pure_bind]
  | failure =>
    rw [show privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (failure : ProbComp α) = failure from simulateQ_failure _,
      failure_bind, failure_bind]
    simp [STSecret.play, OracleComp.construct', fixed]
  | query_bind n t p ih =>
    change fixed g (STSecret.play _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= _) >>= _) _) = _
    simp only [bind_assoc]
    change fixed g (UChallenge.coin n t >>= fun y => STSecret.play P true ks (privateDraw (p y) >>= k) h) = _
    rw [fb_coin]
    exact congrArg (fun f => (OracleComp.lift (query (spec:=unifSpec) n t) >>= f)) (funext ih)


theorem checking (P : STU.Base PK SK C M R) (g : M × S → R)
    (ks : Fin 1 → PK × SK) (m : M) (c : CT C S) :
    (decide (c.1 = P.enc (ks 0).1 m (g (m,c.2))) && (false || decide (P.dec (ks 0).2 c.1 = some m))) =
      decide (decAt P g ks c = some m) := by
  obtain ⟨c,s⟩ := c
  by_cases he : c = P.enc (ks 0).1 m (g (m,s)) <;> by_cases hd : P.dec (ks 0).2 c = some m <;> simp [decAt,AdaptivePCO.checked_iff,he,hd]

private theorem fixed_extract (P : STU.Base PK SK C M R) (g : M × S → R)
    (ks : Fin 1 → PK × SK) (h : Hist 1 1 M) (T : Table M (CT C S) K)
    (ct : CT C S) (p : OracleComp (UCCAFirst.PostG M S C R K) α) (dummy : M) :
    fixed g (STSecret.play P true ks (extractG T ct p >>= fun v => pure (0,v.getD dummy)) h) =
    (do let v ← UAfterChallengeSolver.eval (decAt P g ks)
            (extract T ct (simulateQ (UCCAFirst.plugG g) p))
        return decide (v.getD dummy ∈ h.entries 0)) := by
  induction p using OracleComp.inductionOn with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | ⟨⟩
    · cases x
      change fixed g (STSecret.play _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) ()) >>= _) >>= _) _) = _
      rw [bind_assoc]
      change fixed g (UChallenge.coin n () >>= fun y => STSecret.play P true ks
        (extractG T ct (k y) >>= fun v => pure (0,v.getD dummy)) h) =
        (fixed (fun a : M × CT C S => decide (decAt P g ks a.2 = some a.1))
          (UChallenge.coin n () >>= fun y => extract T ct (simulateQ (UCCAFirst.plugG g) (k y))) >>= _)
      rw [fb_coin,fb_coin,bind_assoc]
      exact congrArg (fun f => (OracleComp.lift (query (spec:=unifSpec) n ()) >>= f)) (funext ih)
    · rw [simulateQ_query_bind]
      change fixed g (STSecret.play _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) x) >>= _) >>= _) _) = _
      rw [bind_assoc]
      change fixed g (read x >>= _) = _
      rw [fb_read]
      simp only [UCCAFirst.plugG,pure_bind,Function.comp_def]
      exact ih _
    · rcases x with ⟨m,c,s⟩
      change fixed g (STSecret.play _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,c,s)) >>= _) >>= _) _) = _
      rw [bind_assoc]
      change fixed g (read (m,s) >>= _) = _
      change _ = (UAfterChallengeSolver.eval _ (read (m,(c,s)) >>= _) >>= _)
      unfold UAfterChallengeSolver.eval
      rw [fb_read,fb_read]
      let test := decide (c = P.enc (ks 0).1 m (g (m,s))) && (false || decide (P.dec (ks 0).2 c = some m))
      let ans := decide (decAt P g ks (c,s) = some m)
      change fixed g (STSecret.play P true ks ((if test && decide ((c,s) = ct) then pure (some m) else
          extractG T ct (k (T ((c,s),if test then none else some m)))) >>= fun v => pure (0,v.getD dummy)) h) =
        (UAfterChallengeSolver.eval (decAt P g ks) (if ans && decide ((c,s) = ct) then pure (some m) else
          extract T ct (simulateQ (UCCAFirst.plugG g) (k (T ((c,s),if ans then none else some m))))) >>= _)
      have ht : test = ans := checking P g ks m (c,s)
      rw [ht]
      split
      · rfl
      · exact ih _
    · exact ih _

/-- Fixed-G branch of the actual Figure 6 game on the Figure 7 PKE. The
response table used to interpret public G is shared by all three interfaces. -/
theorem fixed_solver (P : STU.Base PK SK C M R) (g : M × S → R) (dummy : M)
    (A : UCCAFirst.Attack PK M S C R K) :
    fixed g (STSecret.game P true 1 1 (solver dummy A)) =
    (do let ks ← P.keygen
        let m ← Games.uniform M
        let s ← Games.uniform S
        let c := (P.enc ks.1 m (g (m,s)),s)
        let v ← UAfterChallengeSolver.eval (STU.checked P (fun m s => g (m,s)) ks.1 ks.2)
          (body (fun pk ct z => simulateQ (UCCAFirst.plugG g) (A pk ct z)) ks.1 c)
        return decide (v.getD dummy = m)) := by
  simp only [STSecret.game,drawKeys,bind_assoc,pure_bind,fixed,simulateQ_bind,
    UChallengeGame.unif_forward,Function.comp_def]
  congr 1
  funext ks
  change fixed g (STSecret.play P true _ (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1)) >>= _) Hist.empty) = _
  let keys : Fin 1 → PK × SK := Fin.cases ks Fin.elim0
  let room : ((Hist.empty : Hist 1 1 M).entries (0:Fin 1)).length < 1 := by change 0 < 1; decide
  change fixed g ((liftM (Games.uniform M) : PublicComp (H M S R) M) >>= fun m =>
    (liftM (Games.uniform S) : PublicComp (H M S R) S) >>= fun s =>
    UChallenge.read (m,s) >>= fun r =>
    let ct := (P.enc ks.1 m r,s)
    STSecret.play P true keys (do let z ← privateDraw (Games.uniform K)
                                  let T ← privateDraw (Games.uniform (Table M (CT C S) K))
                                  let v ← extractG T ct (A ks.1 ct z)
                                  return (0,v.getD dummy)) (Hist.empty.record 0 m room)) = _
  rw [fb_sample]
  simp_rw [fb_sample,fb_read]
  congr 1; funext m
  congr 1; funext s
  simp only [body,UAfterChallengeSolver.eval,fb_sample,bind_assoc]
  rw [fixed_draw]
  congr 1; funext z
  rw [fixed_draw]
  congr 1; funext T
  have hfe := fixed_extract P g keys
    ((Hist.empty : Hist 1 1 M).record 0 m room) T
    (P.enc ks.1 m (g (m,s)),s) (A ks.1 (P.enc ks.1 m (g (m,s)),s) z) dummy
  have hk0 : keys 0 = ks := rfl
  simp only [decAt, hk0] at hfe
  exact hfe.trans (by simp [UAfterChallengeSolver.eval, Hist.record_self, Hist.empty])

end
end Frodo.Security.UAfterChallengeST
