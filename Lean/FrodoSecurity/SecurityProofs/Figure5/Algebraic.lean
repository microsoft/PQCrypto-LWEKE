import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.Shared.ROMExt

/-! Run the complete multi-user Figure 4 game for the algebraic Frodo algorithms.
The adversary retains the raw bitstring G₁, G₂ and F interfaces. -/
namespace Frodo.Security.Figure5Algebraic
open Games OracleSpec OracleComp SimOracle Frodo.Algebraic
noncomputable section
set_option linter.unusedSectionVars false
variable {I : Type} {H : OracleSpec I} {PK SK C K : Type} [DecidableEq C] [Fintype K] [Nonempty K]
private abbrev interp (h : JointROM.Tables H) : QueryImpl (PublicOracles H) ProbComp :=
  idOracle ++ₛₒ JointROM.fixedHandler h

private theorem keys_congr (h : JointROM.Tables H) (P Q : KEM H PK SK C K)
    (e : JointROM.fixed h P.keygen = JointROM.fixed h Q.keygen) (u : ℕ) :
    JointROM.fixed h (drawKeys P.keygen u) = JointROM.fixed h (drawKeys Q.keygen u) := by
  induction u with
  | zero => rfl
  | succ u ih =>
    simp only [JointROM.fixed] at e ih ⊢
    simp only [drawKeys,simulateQ_bind,Function.comp_def, e,ih]

set_option maxHeartbeats 800000 in
/-- Equality of each operation for fixed tables extends to the entire adaptive
CCA experiment, including histories, cross-user queries and aborts. -/
theorem fixed_indCCA_congr (h : JointROM.Tables H) (P Q : KEM H PK SK C K)
    (kg : JointROM.fixed h P.keygen = JointROM.fixed h Q.keygen)
    (enc : ∀ pk, JointROM.fixed h (P.encaps pk) = JointROM.fixed h (Q.encaps pk))
    (dec : ∀ sk ct, JointROM.fixed h (P.decaps sk ct) = JointROM.fixed h (Q.decaps sk ct))
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec u C K) Bool) :
    evalDist (JointROM.fixed h (indCCA P u cap A)) = evalDist (JointROM.fixed h (indCCA Q u cap A)) := by
  let sim := interp h
  have service (keys : Fin u → PK × SK) (b : Bool) (i : Unit ⊕ Unit)
      (x : (ccaSpec u C K).domain i) (hist : Hist u cap C) :
      evalDist (simulateQ sim (((ccaHandler P keys b).impl (query i x)).run hist)) =
      evalDist (simulateQ sim (((ccaHandler Q keys b).impl (query i x)).run hist)) := by
    rcases i with ⟨⟩ | ⟨⟩
    · apply UChallengeGame.challenge_congr
      have eq := enc (keys x).1
      simp only [JointROM.fixed] at eq
      simp only [sim,interp,simulateQ_bind,Function.comp_def,eq]
    · obtain ⟨j,ct⟩ := x
      change evalDist (simulateQ sim (allowedDecaps P (fun i => (keys i).2) hist j ct >>= _)) =
        evalDist (simulateQ sim (allowedDecaps Q (fun i => (keys i).2) hist j ct >>= _))
      by_cases mem : ct ∈ hist.entries j
      · simp [ccaHandler,allowedDecaps,mem]
      · have eq := dec (keys j).2 ct
        simp only [JointROM.fixed] at eq
        simp [ccaHandler,allowedDecaps,mem,sim,interp,simulateQ_bind,simulateQ_map,Function.comp_def,eq]
  have playEq (keys : Fin u → PK × SK) (b : Bool) (hist : Hist u cap C)
      (a : OracleComp (PublicOracles H ++ₒ ccaSpec u C K) Bool) :
      evalDist (simulateQ sim (play (ccaHandler P keys b) a hist)) =
      evalDist (simulateQ sim (play (ccaHandler Q keys b) a hist)) := by
    apply UChallengeGame.sim_state_congr
    intro i x s
    rcases i with i | i
    · rfl
    · exact service keys b i x s
  have ek := keys_congr h P Q kg u
  simp only [JointROM.fixed] at ek ⊢
  simp only [indCCA, indCCAFixed, simulateQ_bind, simulateQ_pure, Function.comp_def]
  rw [evalDist_bind, evalDist_bind]
  congr 1; funext b
  dsimp only [Function.comp_apply]
  rw [ek, evalDist_bind, evalDist_bind]
  congr 1; funext keys
  dsimp only [Function.comp_apply]
  rw [evalDist_bind, evalDist_bind, playEq keys b]

namespace Aligned
open Games.Aligned
variable {d n : ℕ} {T : Domains}
abbrev HashOracles (T : Domains) := hashSpec T.Digest T.NoiseSeed T.Key T.Key
abbrev PairCT (d n : ℕ) (T : Domains) := Body d n × T.Salt
abbrev Stored (d n : ℕ) (T : Domains) := Mat d n 8 × Public d n T × T.Key × T.Digest

def ofSecret (sk : Secret d n T) : Stored d n T := (sk.S, sk.pk, sk.fallback, sk.digest)

def asTables (h : Hashes T) : JointROM.Tables (HashOracles T)
  | .G₁ => h.G₁
  | .G₂ => h.G₂
  | .F => h.F

private theorem table_eq (h : Hashes T) (p : PublicComp (HashOracles T) α) :
    JointROM.fixed (asTables h) p = fixedTable h p := by
  apply congrArg (fun impl => simulateQ impl p)
  apply QueryImpl.ext
  funext a q
  obtain ⟨i,x⟩ := q
  rcases i with i | i
  · rfl
  · cases i <;> rfl

variable [DecidableEq T.Salt] [Fintype T.Salt] [Nonempty T.Salt] [Fintype T.Message] [Nonempty T.Message]
  [Fintype T.Key] [Nonempty T.Key]

/-- The algebraic key, ciphertext and secret representations at the Figure 4
interface. All mathematical operations below are from AlgebraicFrodoKEM. -/
def algebraicAt (o : Ops d n T) (f : Fields d n T) (h : Hashes T)
    (coins : ProbComp (T.NoiseSeed × T.MasterSeed)) :
    KEM (HashOracles T) (Public d n T) (Stored d n T) (PairCT d n T) T.Key where
  keygen := do
    let (r,z) ← liftM coins
    let s ← liftM (uniform T.Key)
    let (pk,sk) := Frodo.Algebraic.keygen (ops o f h) s r z
    return (pk,ofSecret sk)
  encaps pk := do
    let m ← liftM (uniform T.Message)
    let salt ← liftM (uniform T.Salt)
    let (c,k) := Frodo.Algebraic.encaps (ops o f h) pk m salt
    return ((c.body,c.salt),k)
  decaps sk ct := pure (Frodo.Algebraic.decaps (ops o f h) (viewSecret sk) ⟨ct.1,ct.2⟩)

private theorem fixed_draw (h : Hashes T) (p : ProbComp α) :
    fixedTable h (liftM p : PublicComp (HashOracles T) α) = p :=
  UChallengeGame.unif_forward _ _

/-- Identical outcome laws for the complete Figure 4 interaction at each
fixed choice of raw public hash tables. The adversary can query arbitrary
bitstrings and issue prechallenge and cross-user decapsulations. -/
theorem indCCA_fixed_algebraic (o : Ops d n T) (f : Fields d n T) (h : Hashes T)
    (coins : ProbComp (T.NoiseSeed × T.MasterSeed)) (u cap : ℕ)
    (A : (Fin u → Public d n T) → OracleComp (PublicOracles (HashOracles T) ++ₒ ccaSpec u (PairCT d n T) T.Key) Bool) :
    evalDist (fixedTable h (indCCA (saltedFO (pke o coins) f.toWire) u cap A)) =
      evalDist (fixedTable h (indCCA (algebraicAt o f h coins) u cap A)) := by
  simp only [← table_eq]
  apply fixed_indCCA_congr
  · rw [table_eq,table_eq]
    simp only [algebraicAt,saltedFO,Games.fixed_bind,fixed_draw,Games.fixed_pure,
      sfoKeyAt,Games.fixed_g1,Function.comp_def,pke,bind_assoc,pure_bind]
    rfl
  · intro pk
    rw [table_eq,table_eq]
    simp only [algebraicAt,saltedFO,Games.fixed_bind,fixed_draw,Games.fixed_pure,
      sfoEncAt,Games.fixed_g1,Games.fixed_g2,Games.fixed_f,Function.comp_def,pure_bind]
    rfl
  · intro sk ct
    rw [table_eq,table_eq]
    exact Games.Aligned.decaps_eq o f h coins sk ct.1 ct.2


def fromTables (h : JointROM.Tables (HashOracles T)) : Hashes T :=
  ⟨h .G₁, h .G₂, h .F⟩

private theorem as_from (h : JointROM.Tables (HashOracles T)) :
    asTables (fromTables h) = h := by funext i; cases i <;> rfl

instance hashIndexFintype : Fintype HashIndex where
  elems := {.G₁,.G₂,.F}
  complete i := by cases i <;> simp

variable [(HashOracles T).DecidableEq] [∀ i, Fintype ((HashOracles T).range i)]
  [∀ i, Nonempty ((HashOracles T).range i)] [∀ i, SelectableType ((HashOracles T).range i)]

/-- The full Figure 5 lazy-ROM game is an exact finite average of complete
algebraic games over a sufficient set of raw hash addresses. The same
cover works for either output and entails no restriction on adversary inputs. -/
theorem indCCA_algebraic_average (o : Ops d n T) (f : Fields d n T)
    (coins : ProbComp (T.NoiseSeed × T.MasterSeed)) (u cap : ℕ)
    (A : (Fin u → Public d n T) → OracleComp (PublicOracles (HashOracles T) ++ₒ
      ccaSpec u (PairCT d n T) T.Key) Bool) :
    ∃ s : ROMExt.Cover (HashOracles T), ∀ x,
      (probOutput (runROM (indCCA (saltedFO (pke o coins) f.toWire) u cap A)) x).toReal =
        DeferredSampling.mean (fun t : JointROM.Tables (ROMExt.restricted s) =>
          let h := fromTables (ROMExt.complete s ∅ t)
          (probOutput (fixedTable h (indCCA (algebraicAt o f h coins) u cap A)) x).toReal) := by
  obtain ⟨s,hs⟩ := ROMExt.exists_finite_table_average
    (indCCA (saltedFO (pke o coins) f.toWire) u cap A)
  refine ⟨s,fun x => (hs x).trans ?_⟩
  apply congrArg DeferredSampling.mean
  funext t
  let h := ROMExt.complete s ∅ t
  have eq := indCCA_fixed_algebraic o f (fromTables h) coins u cap A
  have fix (p : PublicComp (HashOracles T) Bool) :
      JointROM.fixed h p = fixedTable (fromTables h) p := by
    simpa only [as_from] using table_eq (fromTables h) p
  change (probOutput (JointROM.fixed h _) x).toReal = _
  rw [fix]
  exact congrArg (fun d : OptionT PMF Bool => (d.run (some x)).toReal) eq

end Aligned
end
end Frodo.Security.Figure5Algebraic
