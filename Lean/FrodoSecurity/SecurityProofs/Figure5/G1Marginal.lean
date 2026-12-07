import SecurityProofs.Figure5.Digest
import Batteries.Tactic.OpenPrivate

/-! Exact marginalization of the public G₁ oracle on the finite set of raw
bitstrings reachable by an adaptive Figure 5 program. G₂ and F retain their
shared lazy caches across every private and public step. -/
namespace Frodo.Security.Figure5G1Marginal
open Games OracleSpec OracleComp Figure5Public JointROM DeferredSampling
open scoped Classical ENNReal
open private resample from SecurityProofs.Shared.DeferredSampling
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {D R K SS X Y : Type}
abbrev Raw (D R K SS : Type) := hashSpec D R K SS
abbrev Cache (D R K SS : Type) := (Raw D R K SS).QueryCache

def handler (H : Bits → D) : QueryImpl (PublicOracles (Raw D R K SS)) (PublicComp (Raw D R K SS)) where
  impl | query i a => match i,a with
    | .inl n,t => OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) t)
    | .inr .G₁,x => pure (H x)
    | .inr .G₂,x => hquery .G₂ x
    | .inr .F,x => hquery .F x

def fixG1 (H : Bits → D) (p : PublicComp (Raw D R K SS) X) : PublicComp (Raw D R K SS) X :=
  simulateQ (handler H) p

theorem fixG1_bind (H : Bits → D) (p : PublicComp (Raw D R K SS) X) (f : X → PublicComp (Raw D R K SS) Y) :
    fixG1 H (p >>= f) = (fixG1 H p >>= fun y => fixG1 H (f y)) := simulateQ_bind ..

theorem fixG1_g1 (H : Bits → D) (a : Bits) :
    fixG1 H (hquery (R:=R) (K:=K) (SS:=SS) .G₁ a) = pure (H a) := simulateQ_query _ _

private def cell (i : ℕ ⊕ HashIndex) (a : (PublicOracles (Raw D R K SS)).domain i) : Finset Bits :=
  match i,a with
  | .inr .G₁,x => {x}
  | _,_ => ∅

variable [Fintype D] [Fintype (R × K)] [Fintype SS]

private instance rangeFin (i : ℕ ⊕ HashIndex) : Fintype ((PublicOracles (Raw D R K SS)).range i) := by
  rcases i with n|(_|_|_)
  · exact inferInstanceAs (Fintype (Fin (n+1)))
  · exact inferInstanceAs (Fintype D)
  · exact inferInstanceAs (Fintype (R×K))
  · exact inferInstanceAs (Fintype SS)

/-- All possible G₁ addresses of an oracle program. Finiteness uses only
finite reply types and leaves the raw bitstring domain unrestricted. -/
def cover (p : PublicComp (Raw D R K SS) X) : Finset Bits :=
  p.construct' (fun _ => ∅) (fun i a _ k => cell i a ∪ Finset.univ.biUnion k) ∅

variable [Nonempty D]

def extend (s : Finset Bits) (T : s → D) (a : Bits) : D :=
  if h : a ∈ s then T ⟨a,h⟩ else Classical.choice ‹Nonempty D›

private def fill (c : Cache D R K SS) (s : Finset Bits) (T : s → D) (a : Bits) : D :=
  (show Option D from c .G₁ a).getD (extend (D:=D) s T a)

private def strip (c : Cache D R K SS) : Cache D R K SS
  | .G₁,_ => none
  | .G₂,a => c .G₂ a
  | .F,a => c .F a

private theorem hit_fill (c : Cache D R K SS) (s : Finset Bits) (a : Bits) (inside : a ∈ s)
    (h : c .G₁ a = none) (v : D) (T : s → D) :
    fill c s (Function.update T ⟨a,inside⟩ v) = fill (c.cacheQuery .G₁ a v) s T := by
  funext b
  by_cases same : b=a
  · subst b; simp [fill,extend,h,inside]
  · have ne (mem : b ∈ s) : (⟨b,mem⟩ : s) ≠ ⟨a,inside⟩ := fun eq => same (congrArg Subtype.val eq)
    by_cases mem : b ∈ s <;> simp [fill,extend,Function.update,mem,ne,same]

private theorem strip_g1 (c : Cache D R K SS) (a : Bits) (v : D) :
    strip (c.cacheQuery .G₁ a v) = strip c := by
  funext i x; cases i <;> simp [strip]

private theorem fill_live (c : Cache D R K SS) (i : HashIndex) (ne : i ≠ .G₁)
    (a : (Raw D R K SS).domain i) (v : (Raw D R K SS).range i) (s : Finset Bits) (T : s → D) :
    fill (c.cacheQuery i a v) s T = fill c s T := by
  funext b; cases i <;> simp_all [fill]

private theorem strip_live (c : Cache D R K SS) (i : HashIndex) (ne : i ≠ .G₁)
    (a : (Raw D R K SS).domain i) (v : (Raw D R K SS).range i) :
    strip (c.cacheQuery i a v) = (strip c).cacheQuery i a v := by
  funext j x
  cases i <;> cases j
  · exact (ne rfl).elim
  · exact (ne rfl).elim
  · exact (ne rfl).elim
  · simp [strip]
  · by_cases h : x = a
    · subst h; simp [strip]
    · simp [strip, h]
  · simp [strip]
  · simp [strip]
  · simp [strip]
  · by_cases h : x = a
    · subst h; simp [strip]
    · simp [strip, h]

variable [Nonempty (R × K)] [Nonempty SS] [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

private instance rawFin (i : HashIndex) : Fintype ((Raw D R K SS).range i) := by
  cases i <;> dsimp [Raw,hashSpec,OracleSpec.range] <;> infer_instance
private instance rawNe (i : HashIndex) : Nonempty ((Raw D R K SS).range i) := by
  cases i <;> dsimp [Raw,hashSpec,OracleSpec.range] <;> infer_instance

private theorem from_cache (p : PublicComp (Raw D R K SS) X) (s : Finset Bits) (covered : cover p ⊆ s)
    (c : Cache D R K SS) (x : X) :
    (probOutput (close c p) x).toReal =
      mean (fun T : s → D => (probOutput (close (strip c) (fixG1 (fill c s T) p)) x).toReal) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure | failure => simp [close,fixG1,StateT.run'_eq,StateT.run_failure']
  | query_bind j a k ih =>
    have children (y : (PublicOracles (Raw D R K SS)).range j) : cover (k y) ⊆ s :=
      fun _ mem => covered (Finset.mem_union_right _ (Finset.mem_biUnion.mpr ⟨y,Finset.mem_univ _,mem⟩))
    rcases j with n|i
    · cases a
      rw [private_step]
      simp only [fixG1,simulateQ_query_bind,Function.comp_def]
      change _ = mean (fun T : s → D => (probOutput (close (strip c)
        (liftM (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) ()) >>= fun y => fixG1 (fill c s T) (k y))) x).toReal)
      have hps (T : s → D) := private_step (strip c) n () (fun y => fixG1 (fill c s T) (k y))
      simp_rw [hps]
      change (probOutput (($[0..n]) >>= _) x).toReal = mean (fun T : s → D => (probOutput (($[0..n]) >>= _) x).toReal)
      simp_rw [show ∀ f : Fin (n+1) → ProbComp X, (probOutput (($[0..n]) >>= f) x).toReal =
        mean (fun y => (probOutput (f y) x).toReal) from fun f => uniform_then f x]
      rw [mean_comm]
      exact congrArg mean (funext fun y => ih y (children y) c)
    · by_cases isG : i = .G₁
      · subst i
        have inside : a ∈ s := covered (Finset.mem_union_left _ (Finset.mem_singleton_self _))
        simp only [fixG1_bind,show ∀ H : Bits → D, fixG1 H (liftM
          (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₁) a)) = pure (H a) from fun H => simulateQ_query (handler (R:=R) (K:=K) (SS:=SS) H) (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₁) a),pure_bind]
        cases h : c .G₁ a with
        | some y =>
          rw [hit_step c .G₁ a y h,ih y (children y) c]
          simp only [fill,h,Option.getD_some]
        | none =>
          rw [miss_step c .G₁ a h,uniform_then]
          have fr (T : s → D) : fill c s T a = T ⟨a,inside⟩ := by simp [fill,h,extend,inside]
          simp_rw [fr]
          let f := fun (T : s → D) (y : D) => (probOutput (close (strip c) (fixG1 (fill c s T) (k y))) x).toReal
          apply Eq.trans _ (resample ⟨a,inside⟩ f).symm
          apply congrArg mean; funext y
          rw [ih y (children y) (c.cacheQuery .G₁ a y),strip_g1]
          simp only [f,hit_fill c s a inside h]
      · have forward (H : Bits → D) : fixG1 (R:=R) (K:=K) (SS:=SS) H (liftM (query (spec:=PublicOracles (Raw D R K SS)) (.inr i) a)) =
            liftM (query (spec:=PublicOracles (Raw D R K SS)) (.inr i) a) := by
          cases i with
          | G₁ => contradiction
          | G₂ => exact simulateQ_query (handler H) (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₂) a)
          | F => exact simulateQ_query (handler H) (query (spec:=PublicOracles (Raw D R K SS)) (.inr .F) a)
        simp only [fixG1_bind,forward]
        have value : strip c i a = c i a := by cases i <;> simp_all [strip]
        cases h : c i a with
        | some y =>
          rw [hit_step c i a y h]
          simp_rw [hit_step (strip c) i a y (value.trans h)]
          exact ih y (children y) c
        | none =>
          rw [miss_step c i a h,uniform_then]
          simp_rw [miss_step (strip c) i a (value.trans h),uniform_then]
          rw [mean_comm]
          apply congrArg mean; funext y
          rw [ih y (children y) (c.cacheQuery i a y),strip_live c i isG]
          simp only [fill_live c i isG]

/-- Fix each reachable G₁ reply once, then run the other two tables live.
The same finite cover is valid for every output and for all larger covers. -/
theorem mean_fix (p : PublicComp (Raw D R K SS) X) (s : Finset Bits) (covered : cover p ⊆ s) (x : X) :
    (probOutput (runROM p) x).toReal =
      mean (fun T : s → D => (probOutput (runROM (fixG1 (extend s T) p)) x).toReal) :=
by
  have emp : strip (∅ : Cache D R K SS) = ∅ := by funext i a; cases i <;> rfl
  have full (T : s → D) : fill (∅ : Cache D R K SS) s T = extend s T := rfl
  simpa only [emp, full, JointROM.close, Games.runROM] using from_cache p s covered ∅ x

/-- A single private draw of the finite G₁ table reproduces the full partial
output law, including aborts, not just the probabilities of Boolean results. -/
theorem law (p : PublicComp (Raw D R K SS) X) (s : Finset Bits) (covered : cover p ⊆ s) :
    (evalDist (runROM p)).run = (evalDist
      (Games.uniform (s → D) >>= fun T => runROM (fixG1 (extend s T) p))).run := by
  apply evalDist_ext_probEvent; intro x
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  rw [UCCAAverage.uniform_mass]
  exact mean_fix p s covered x

/-- Every fixed G₁ table gives a total game whenever the original game was
total, since each table in the cover is sampled with positive probability. -/
theorem legal (p : PublicComp (Raw D R K SS) X) (s : Finset Bits) (covered : cover p ⊆ s)
    (ok : probFailure (runROM p) = 0) (T : s → D) : probFailure (runROM (fixG1 (extend s T) p)) = 0 := by
  let sampler := Games.uniform (s → D)
  let runT := fun t : s → D => runROM (fixG1 (extend s t) p)
  have ab : probFailure (sampler >>= runT) = 0 :=
    (congrArg (fun d : PMF (Option X) => d none) (law p s covered)).symm.trans ok
  rw [probFailure_bind_eq_tsum] at ab
  have all := ENNReal.tsum_eq_zero.mp (add_eq_zero.mp ab).2
  have nz : probOutput sampler T ≠ 0 := by
    have hm : T ∈ sampler.support := by simp [sampler,Games.uniform]
    exact fun z => ((not_mem_support_iff_probOutput_eq_zero ..).mpr z) hm
  exact (mul_eq_zero.mp (all T)).resolve_left nz

theorem advantage (p : PublicComp (Raw D R K SS) Bool) (s : Finset Bits) (covered : cover p ⊆ s)
    (ok : probFailure (runROM p) = 0) :
    indAdvantage (runROM p) ok ≤
      UCCAAverage.expect (Games.uniform (s → D)) (fun T => indAdvantage (runROM (fixG1 (extend s T) p))
        (legal p s covered ok T)) := by
  have eq := congrArg (fun d : PMF (Option Bool) => d (some true)) (law p s covered)
  change probOutput _ true = probOutput _ true at eq
  simp only [Games.indAdvantage_eq]
  rw [eq]
  simpa only [Games.indAdvantage_eq] using
    AdvantageMixture.bound (Games.uniform (s→D)) (by simp [Games.uniform])
      (fun T => runROM (fixG1 (extend s T) p)) (legal p s covered ok)

end
end Frodo.Security.Figure5G1Marginal
