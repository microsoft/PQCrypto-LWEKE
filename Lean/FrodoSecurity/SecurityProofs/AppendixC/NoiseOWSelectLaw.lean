import SecurityProofs.Shared.NoiseTapeSelect
import SecurityProofs.Shared.NoiseTapeROM
import SecurityProofs.AppendixC.USelectLazy

/-! Freeze the additional public noise expansions in a Figure 4 participant.
After the transformation, it shares precisely the same fixed table as the
Figure 6 challenger, the simulated user keys and every re-encryption. -/
namespace Frodo.Security.NoiseOWSelectLaw
open Games OracleComp OracleSpec NoiseTape UChallengeGame
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {M S C K PK SK Z α β : Type}

def freezeSource (T : NoiseTape.Tables p)
    (A : OracleComp (Source u M S C (Seed p) K ++ₒ NoiseTape.Expand p) α) :
    OracleComp (Source u M S C (Seed p) K) α :=
  simulateQ ⟨fun | query i t => match i,t with
    | .inl j,a => OracleComp.lift (query (spec:=Source u M S C (Seed p) K) j a)
    | .inr d,seed => pure (T d seed)⟩ A

theorem source_bind (T : NoiseTape.Tables p)
    (A : OracleComp (Source u M S C (Seed p) K ++ₒ NoiseTape.Expand p) α)
    (k : α → OracleComp (Source u M S C (Seed p) K ++ₒ NoiseTape.Expand p) β) :
    freezeSource T (A >>= k) = (freezeSource T A >>= fun y => freezeSource T (k y)) := simulateQ_bind ..

theorem freeze_bind (T : NoiseTape.Tables p)
    (A : OracleComp (NoiseTape.Calls p u M S C) α) (k : α → OracleComp (NoiseTape.Calls p u M S C) β) :
    NoiseTape.freeze T (A >>= k) = (NoiseTape.freeze T A >>= fun y => NoiseTape.freeze T (k y)) :=
  simulateQ_bind ..

theorem private_bind (d : ProbComp α) (k : α → ProbComp β) :
    UAfterChallengeST.privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (d >>= k) =
      (UAfterChallengeST.privateDraw d >>= fun x => UAfterChallengeST.privateDraw (k x)) := simulateQ_bind ..

open NoiseTapeSelect UAfterChallengeST UKeySeparation

theorem freeze_short (T : NoiseTape.Tables p) (a : OracleComp (Short M S C (Seed p)) α) :
    freeze T (short a) = a := by
  induction a using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    change freeze T (OracleComp.lift (query (spec:=Out p M S C) (.inl i) x) >>= fun v => short (k v)) = _
    exact (freeze_bind T (OracleComp.lift (query (spec:=Out p M S C) (.inl i) x)) _).trans
      (congrArg (OracleComp.lift (query (spec:=Short M S C (Seed p)) i x)).bind (funext ih))

theorem freeze_live (T : NoiseTape.Tables p) (a : OracleComp (AdaptiveNoise.profileOracle p) α) :
    freeze T (live (M:=M) (S:=S) (C:=C) a) = privateDraw (NoiseTape.fixed T a) := by
  induction a using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with d | n
    · change freeze T (OracleComp.lift (query (spec:=Out p M S C) (.inr d) x) >>= fun v => live (k v)) =
        privateDraw (NoiseTape.fixed T (NoiseTape.sample d x >>= k))
      rw [freeze_bind, NoiseTape.fixed_bind, fixed_sample, pure_bind]
      change (pure (T d x) >>= fun v => freeze T (live (k v))) = _
      exact (pure_bind _ _).trans (ih _)
    · change freeze T (OracleComp.lift (query (spec:=Out p M S C) (.inl (.inl (.inl n))) x) >>= fun v => live (k v)) =
        privateDraw (NoiseTape.fixed T (OracleComp.lift (query (spec:=AdaptiveNoise.profileOracle p) (.inr n) x) >>= k))
      rw [freeze_bind, NoiseTape.fixed_bind, private_bind]
      exact congrArg (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inl (.inl n)) x)).bind (funext ih)

theorem source_step (T : NoiseTape.Tables p) (j) (a : (Source u M S C (Seed p) K).domain j)
    (k : (Source u M S C (Seed p) K).range j → OracleComp (Src p u M S C K) α) :
    freezeSource T (liftM (query (spec:=Src p u M S C K) (.inl j) a) >>= k) =
      (OracleComp.lift (query (spec:=Source u M S C (Seed p) K) j a) >>= fun y => freezeSource T (k y)) := by
  rw [source_bind]; rfl

theorem source_sample (T : NoiseTape.Tables p) (d : AdaptiveNoise.Domain) (a : NoiseTape.Seed p)
    (k : (AdaptiveNoise.slots p.n d → ℤ) → OracleComp (Src p u M S C K) α) :
    freezeSource T (liftM (query (spec:=Src p u M S C K) (.inr d) a) >>= k) = freezeSource T (k (T d a)) := by
  rw [source_bind]; change (pure (T d a) >>= _) = _; rw [pure_bind]

/-- Costs of the original public interface carry over at every fixed table.
A direct seed expansion has already been answered by that table. -/
theorem source_budget (T : NoiseTape.Tables p) (A : OracleComp (Src p u M S C K) α)
    (w : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ) (n : ℕ)
    (bd : USimulation.Within (Sum.elim w (fun _ => 0)) A n) :
    USimulation.Within w (freezeSource T A) n := by
  induction A using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hw,hk⟩ := bd
    rcases i with i | d
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T i x k]
      exact ⟨hw,fun y => ih y _ (hk y)⟩
    · rw [source_sample T d x k]
      exact ih _ n (hk _)

variable [Fintype M] [Nonempty M]

theorem fixed_locals (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M) (u : ℕ) :
    NoiseTape.fixed T (localKeys P u) = STEventTrace.keys (keyDraw (base P T)) u := by
  induction u with
  | zero => rfl
  | succ n ih =>
    simp only [localKeys,NoiseTape.fixed_bind,ih,STEventTrace.keys,keyRow,keyDraw,fixed_keygen,fixed_draw]
    rfl

variable [DecidableEq M] [DecidableEq C] [DecidableEq S] [Fintype S] [Nonempty S]

theorem freeze_message (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M)
    (key : PK × (SK × PK) × M) (ct : C × S) :
    freeze T (localMessage P key ct) = UEmbedSolver.localMessage (base P T) key ct := by
  unfold localMessage UEmbedSolver.localMessage
  change (freeze T (match P.dec key.2.1.1 ct.1 with | none => _ | some _ => _)) =
    (match P.dec key.2.1.1 ct.1 with | none => _ | some _ => _)
  cases hd : P.dec key.2.1.1 ct.1 with
  | none => rfl
  | some m =>
    simp only [freeze_bind,freeze_short,freeze_live,fixed_encrypt]
    rfl

theorem freeze_gen (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M)
    (j : Fin u) (ks : Keys u PK SK M) (i : Fin u) :
    freeze T (genCt (S:=S) P j ks i) = UEmbedSolver.genCt (base P T) j ks i := by
  by_cases h : i = j
  · simp only [genCt,UEmbedSolver.genCt,h,if_true,freeze_short]
  · simp only [genCt,UEmbedSolver.genCt,h,if_false,freeze_bind,freeze_short,freeze_live,fixed_encrypt]
    rfl

variable [SelectableType K]

theorem freeze_record (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M)
    (j : Fin u) (ks : Keys u PK SK M) (r : UEmbedSolver.Rows M C S K)
    (A : OracleComp (Src p u M S C K) α) (h : Hist u cap (C×S)) (xs : List (Address M C S)) :
    freeze T (record P j ks r A h xs) =
      USelectSolver.record (base P T) j ks r (freezeSource T A) h xs := by
  induction A using OracleComp.inductionOn generalizing h xs with
  | pure | failure => rfl
  | query_bind i a k ih =>
    rcases i with ((n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩))|d
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T (.inl (.inl n)) a k]
      change freeze T (short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inl (.inl n)) a)) >>= _) = _
      rw [freeze_bind,freeze_short]; congr 1; exact funext fun y => ih y h xs
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T (.inl (.inr (.inl ()))) a k]
      change freeze T (short (UEmbedSolver.getG a) >>= _) = _
      rw [freeze_bind,freeze_short]; congr 1; exact funext fun y => ih y h xs
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T (.inl (.inr (.inr ()))) a k]
      change freeze T (short (OracleComp.lift (query (spec:=Short M S C (Seed p)) (.inr (.inr ())) ((0:Fin 1),a))) >>= _) = _
      rw [freeze_bind,freeze_short]; congr 1; funext yes
      change Bool at yes
      cases yes <;> exact ih _ h _
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T (.inr (.inl ())) a k]
      change Fin u at a
      change freeze T (if room : (h.entries a).length < cap then _ else _) = (if room : (h.entries a).length < cap then _ else _)
      split
      next room =>
        rw [freeze_bind,freeze_gen]; congr 1; funext ct
        rw [freeze_bind,freeze_short]; congr 1; funext z
        exact ih (ct,z) (h.record a ct room) xs
      next => rfl
    · rw [source_step (M:=M) (S:=S) (C:=C) (K:=K) (u:=u) T (.inr (.inr ())) a k]
      rcases a with ⟨i,ct⟩
      change freeze T (if ct ∈ h.entries i then _ else if i=j then _ else _) =
        (if ct ∈ h.entries i then _ else if i=j then _ else _)
      split
      · exact ih none h xs
      · split
        · exact ih (some _) h xs
        · rw [freeze_bind,freeze_message]; congr 1; funext m
          rw [freeze_bind,freeze_short]; congr 1; exact funext fun y => ih (some y) h xs
    · rw [source_sample T d a k]
      change freeze T (live (NoiseTape.sample d a) >>= _) = _
      rw [freeze_bind,freeze_live,fixed_sample]
      change (pure (T d a) >>= _) = _
      exact (pure_bind _ _).trans (ih (T d a) h xs)

variable [Fintype C] [Fintype K] [Nonempty K]

theorem freeze_solverAt (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M)
    (j : Fin u) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (pub : Fin 1 → PK) :
    freeze T (solverAt P j cap dummy A pub) =
      USelectSolver.solverAt (base P T) j cap dummy (fun pk => freezeSource T (A pk)) pub := by
  simp only [solverAt,USelectSolver.solverAt,freeze_bind,freeze_live,fixed_locals,freeze_short,freeze_record]
  rfl

theorem freeze_solver [NeZero u] (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (pub : Fin 1 → PK) :
    freeze T (solver P cap dummy A pub) =
      USelectSolver.solver (base P T) cap dummy (fun pk => freezeSource T (A pk)) pub := by
  simp only [NoiseTapeSelect.solver,USelectSolver.solver,freeze_bind,freeze_short,freeze_solverAt]

variable [Fintype (Seed p)] [Nonempty (Seed p)] [SelectableType (Seed p)] [DecidableEq (Seed p)]
  [Fintype PK] [Fintype SK] [∀ i, SelectableType ((STU.Oracles M S C (Seed p) K).range i)]

/-- Freeze the noise expansions both for the original CCA participant and
for all users simulated by its OW solver. G and F retain their lazy ROM law. -/
theorem figure6 [NeZero u] (T : NoiseTape.Tables p) (P : NoiseTape.Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) :
    searchAdvantage (NoiseTape.fixed T (rom P 1 cap (solver P cap dummy A))) =
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) (base P T)) 1 cap
        (fun pub => STSecret.withG (USelectLazy.solver (base P T) cap dummy (fun pk => freezeSource T (A pk)) pub)))) := by
  rw [rom_figure6 (K:=K),USelectLazy.search_eq]
  simp_rw [freeze_solver]

end
end Frodo.Security.NoiseOWSelectLaw
