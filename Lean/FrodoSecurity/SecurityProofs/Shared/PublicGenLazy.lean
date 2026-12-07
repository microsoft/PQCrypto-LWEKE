import SecurityProofs.Classical.Figure5.FreshGenSource
import SecurityProofs.Classical.Figure5.AESCondition

/-! Deferred public matrix generation for classical participants that access Gen
through calls at individual seeds. A private random draw, a repeated seed, or
a read at the preprogrammed challenge seed costs no new matrix. -/
namespace Frodo.Security.PublicGenLazy
open Frodo OracleComp OracleSpec
open Figure5FreshGenSource (law)
open SHAKEMatrix (Seed flat)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
abbrev Matrix (p : Profile) := Algebraic.Mat p.d p.n p.n
abbrev Spec (p : Profile) : OracleSpec (ℕ ⊕ Unit) := unifSpec ++ₒ (Seed →ₒ Matrix p)
abbrev Cache (p : Profile) := Seed → Option (Matrix p)
abbrev Table (p : Profile) := Seed → Matrix p

def matrixLaw (p : Profile) (s : Seed) : PMF (Matrix p) :=
  if p.generator = .shake then flat (Matrix p) else Figure5AESCondition.rowLaw p s

private theorem resample (p : Profile) (s : Seed) (k : Table p → Matrix p → PMF Z) :
    (law p).bind (fun t => k t (t s)) = (matrixLaw p s).bind fun m =>
      (law p).bind fun t => k (Function.update t s m) m := by
  cases method : p.generator with
  | shake =>
    simpa only [law,matrixLaw,if_pos method] using Figure5FreshMatrixOracle.program s k
  | aes =>
    have hs : p.generator ≠ .shake := by rw [method]; decide
    simpa only [law,matrixLaw,if_neg hs,Figure5AESCondition.rowLaw,
      Figure5FreshMatrixAES.idealPermutation,PMF.bind_map,Function.comp_def] using
      Figure5FreshAESOracle.program p s k

private def record {Z : Type} (v : Z × ℕ) := (v.1,v.2+1)

/-- The handler owns all cache activity. A private coin is independent
of the matrix source, and a filled cell is returned without sampling. -/
private def step (p : Profile) (miss : Seed → PMF (Matrix p)) {α Z : Type}
    (call : OracleQuery (Spec p) α) (next : α → Cache p → PMF (Z × ℕ)) (c : Cache p) :
    PMF (Z × ℕ) :=
  match call with
  | .query (.inl n) _ => (flat (Fin (n+1))).bind fun v => next v c
  | .query (.inr _) s =>
    match c s with
    | some m => next m c
    | none => (miss s).bind fun m => (next m (Function.update c s (some m))).map record

private def run (p : Profile) (miss : Seed → PMF (Matrix p)) :
    FreeMonad (OracleQuery (Spec p)) Z → Cache p → PMF (Z × ℕ)
  | .pure z, _ => PMF.pure (z,0)
  | .roll call next, c => step p miss call (fun v => run p miss (next v)) c

/-- Read through the cache into a fixed complete table. The counter records
the number of misses on each execution path, including an aborting path. -/
def eager (p : Profile) (G : Table p) (T : FreeMonad (OracleQuery (Spec p)) Z) (c : Cache p) :=
  run p (fun s => PMF.pure (G s)) T c

/-- Sample a matrix using the profile's law exactly when a cache miss occurs. -/
def cached (p : Profile) (T : FreeMonad (OracleQuery (Spec p)) Z) (c : Cache p) :=
  run p (matrixLaw p) T c

private theorem eager_pure (p : Profile) (G : Table p) (z : Z) (c : Cache p) :
    eager p G (.pure z) c = PMF.pure (z,0) := rfl

private theorem eager_coin (p : Profile) (G : Table p) (n : ℕ) (next : Fin (n+1) → FreeMonad (OracleQuery (Spec p)) Z)
    (c : Cache p) (u : Unit) : eager p G (.roll (query (spec:=Spec p) (Sum.inl n) u) next) c =
      (flat (Fin (n+1))).bind fun v => eager p G (next v) c := rfl

private theorem eager_read (p : Profile) (G : Table p) (i : Unit) (x : Seed) (next : Matrix p → FreeMonad (OracleQuery (Spec p)) Z)
    (c : Cache p) : eager p G (.roll (query (spec:=Spec p) (Sum.inr i) x) next) c =
      match c x with
      | some m => eager p G (next m) c
      | none => (eager p G (next (G x)) (Function.update c x (some (G x)))).map record := by
  cases h : c x <;> simp [eager,run,step,h]

private theorem cached_pure (p : Profile) (z : Z) (c : Cache p) :
    cached p (.pure z) c = PMF.pure (z,0) := rfl

private theorem cached_read (p : Profile) (i : Unit) (x : Seed) (next : Matrix p → FreeMonad (OracleQuery (Spec p)) Z)
    (c : Cache p) : cached p (.roll (query (spec:=Spec p) (Sum.inr i) x) next) c =
      match c x with
      | some m => cached p (next m) c
      | none => (matrixLaw p x).bind fun m => (cached p (next m) (Function.update c x (some m))).map record := by
  cases h : c x <;> simp [cached,run,step,h]

private theorem shadow (p : Profile) (T : FreeMonad (OracleQuery (Spec p)) Z) (s : Seed)
    (m : Matrix p) (g : Table p) (c : Cache p) (filled : (c s).isSome) :
    eager p (Function.update g s m) T c = eager p g T c := by
  induction T generalizing c with
  | pure => rfl
  | roll call next ih =>
    rcases call with ⟨i,x⟩
    rcases i with n | ⟨⟩
    · apply congrArg ((flat (Fin (n+1))).bind); funext v; exact ih v _ filled
    · erw [eager_read, eager_read]
      cases hit : c x with
      | some a => exact ih a c filled
      | none =>
        have different : x ≠ s := by intro same; subst x; simp [hit] at filled
        simp only [Function.update_of_ne different]
        apply congrArg (PMF.map record)
        exact ih _ _ (by simpa only [Function.update_of_ne different.symm] using filled)

/-- Full joint law of result and matrix-generation counter. May start with
any cache, in particular one containing a challenge seed and matrix. -/
theorem exact (p : Profile) (T : FreeMonad (OracleQuery (Spec p)) Z) (c : Cache p) :
    (law p).bind (fun g => eager p g T c) = cached p T c := by
  induction T generalizing c with
  | pure z => simp only [eager_pure,cached_pure,PMF.bind_const]
  | roll call next ih =>
    rcases call with ⟨i,x⟩
    rcases i with n | ⟨⟩
    · change (law p).bind (fun g => (flat (Fin (n+1))).bind fun v => eager p g (next v) c) =
        (flat (Fin (n+1))).bind (fun v => cached p (next v) c)
      rw [PMF.bind_comm]
      apply congrArg ((flat (Fin (n+1))).bind); funext v; exact ih v c
    · erw [cached_read]
      have expand : (fun g => eager p g (.roll (query (spec:=Spec p) (Sum.inr ()) x) next) c) =
          (fun g => match c x with
            | some m => eager p g (next m) c
            | none => (eager p g (next (g x)) (Function.update c x (some (g x)))).map record) :=
        funext fun g => eager_read p g () x next c
      erw [expand]
      cases hit : c x with
      | some m => exact ih m c
      | none =>
        rw [resample p x (fun g m => (eager p g (next m) (Function.update c x (some m))).map record)]
        apply congrArg ((matrixLaw p x).bind); funext m
        simp_rw [shadow p _ x m _ (Function.update c x (some m)) (by simp)]
        rw [←PMF.map_bind,ih]

/-- Values already recorded in the public cache take precedence when
constructing the fixed matrix oracle. -/
def overlay (p : Profile) (c : Cache p) (G : Table p) : Table p := fun s => (c s).getD (G s)

/-- Ordinary matrix reads from a fixed table and uniform private coin calls. -/
def answer (p : Profile) (G : Table p) {α : Type} : OracleQuery (Spec p) α → PMF α
  | .query (.inl n) _ => flat (Fin (n+1))
  | .query (.inr _) s => PMF.pure (G s)

private theorem project (p : Profile) (G H : Table p) (T : FreeMonad (OracleQuery (Spec p)) Z)
    (c : Cache p) (ok : overlay p c G = H) :
    (eager p G T c).map Prod.fst = T.mapM (answer p H) := by
  induction T generalizing c with
  | pure z => exact PMF.pure_map .. 
  | roll call next ih =>
    rcases call with ⟨i,x⟩
    rcases i with n | u
    · rw [eager_coin,PMF.map_bind,FreeMonad.mapM_roll]
      exact congrArg ((flat (Fin (n+1))).bind) (funext fun v => ih v c ok)
    · rw [eager_read,FreeMonad.mapM_roll]
      change _ = (PMF.pure (H x)).bind fun v => (next v).mapM (answer p H)
      rw [PMF.pure_bind]
      have atx := congrFun ok x
      cases hit : c x with
      | some v =>
        have val : v = H x := by simpa only [overlay,hit,Option.getD_some] using atx
        exact val ▸ ih v c ok
      | none =>
        have val : G x = H x := by simpa only [overlay,hit,Option.getD_none] using atx
        rw [PMF.map_comp]
        change (eager p G (next (G x)) (Function.update c x (some (G x)))).map Prod.fst = _
        rw [←val]
        apply ih
        funext y
        by_cases e : y = x
        · subst y; simp [overlay,val]
        · simpa only [overlay,Function.update_of_ne e] using congrFun ok y

/-- VCVio's fixed-query distribution semantics for the original computation,
including its failure outcome. -/
def fixed (p : Profile) (G : Table p) (A : OracleComp (Spec p) Z) : PMF (Option Z) :=
  (A.evalDistWhen (fun q => OptionT.lift (answer p G q))).run

private theorem fixed_eval (p : Profile) (G : Table p) (A : OracleComp (Spec p) Z) :
    fixed p G A = A.run.mapM (answer p G) := by
  induction A using OracleComp.inductionOn with
  | pure x => simp only [fixed,evalDistWhen,simulateQ_pure]; rfl
  | failure => simp only [fixed,evalDistWhen,simulateQ_failure]; rfl
  | query_bind i x k ih =>
    unfold fixed evalDistWhen at *
    rw [simulateQ_query_bind]
    rw [query_bind_eq_roll]
    simp only [OptionT.bind,OptionT.lift,OptionT.mk,OptionT.run,bind,pure,PMF.bind_bind,
      PMF.pure_bind,Function.comp_def,FreeMonad.mapM_roll]
    exact congrArg _ (funext ih)

/-- Forgetting the counter yields precisely the ordinary VCVio simulation
with a sampled full table, overridden at all initially filled cells. -/
theorem cached_output (p : Profile) (A : OracleComp (Spec p) Z) (c : Cache p) :
    (cached p A.run c).map Prod.fst = (law p).bind fun G => fixed p (overlay p c G) A := by
  rw [← exact,PMF.map_bind]
  apply congrArg ((law p).bind)
  funext G
  rw [fixed_eval]
  exact project p G _ A.run c rfl

def cost : ℕ ⊕ Unit → ℕ := Sum.elim (fun _ => 0) (fun _ => 1)

open private USimulation.withinTree from SecurityProofs.AppendixC.USimulation

private theorem bounded (p : Profile) (T : FreeMonad (OracleQuery (Spec p)) Z) (c : Cache p)
    (n : ℕ) (ok : USimulation.withinTree cost T n) :
    ∀ z ∈ (cached p T c).support, z.2 ≤ n := by
  induction T generalizing c n with
  | pure x =>
    simpa only [cached_pure,PMF.support_pure,Set.mem_singleton_iff,forall_eq] using (show (0:ℕ) ≤ n by omega)
  | roll call next ih =>
    rcases call with ⟨i,x⟩
    obtain ⟨step,rest⟩ := ok
    rcases i with j | ⟨⟩
    · intro z hz
      obtain ⟨v,_,h⟩ := (PMF.mem_support_bind_iff _ _ _).mp hz
      exact ih v c n (rest v) z h
    · have hn : 1 ≤ n := step
      intro z hz
      erw [cached_read] at hz
      cases hit : c x with
      | some m =>
        rw [hit] at hz
        exact (ih m c (n-1) (rest m) z hz).trans (Nat.sub_le _ _)
      | none =>
        rw [hit] at hz
        obtain ⟨v,_,h⟩ := (PMF.mem_support_bind_iff _ _ _).mp hz
        obtain ⟨u,hu,rfl⟩ := (PMF.mem_support_map_iff _ _ _).mp h
        have b := ih v (Function.update c x (some v)) (n-1) (rest v) u hu
        change u.2 + 1 ≤ n
        omega

theorem query_budget (p : Profile) (A : OracleComp (Spec p) Z) (c : Cache p) (n : ℕ)
    (ok : USimulation.Within cost A n) :
    ∀ z ∈ (cached p A.run c).support, z.2 ≤ n := bounded p A.run c n ok

end
end Frodo.Security.PublicGenLazy
