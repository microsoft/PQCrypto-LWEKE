import SecurityProofs.Quantum.JointMeasuredMonitor
import SecurityProofs.Quantum.Figure5.ProspectiveCollision

/-! Coherent public interfaces for the GHS25 key-tagged transform. The
address and challenge law agree with `Lemma4Tight.uTagged`: derivation is
untagged `(message,salt)`, and final hashing takes `(public key,message,
(body,salt))`, not a derived prekey. -/
namespace Frodo.Security.QuantumTagged.CPA
open QROM QuantumPuncture Figure5MixtureSecurity
open QuantumParallel.Controlled (Tree Fits score hit)
open SHAKEMatrix (flat)
open QuantumJointProgramming (program)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 900000

abbrev Slot (u cap : ℕ) := Fin u × Fin cap
abbrev Final (PK M S C : Type) := PK × M × (C × S)
abbrev Addr (PK M S C : Type) := (M × S) ⊕ Final PK M S C
abbrev Tape (M S : Type) (u cap : ℕ) := Slot u cap → M × S

variable {PK M S C R K W : Type} {u cap lanes w : ℕ}

/-- The two finite oracle ranges are serialized on a common answer wire.
The work register can carry an arbitrary unchanged entangled environment. -/
def rom (writeG : R → Word w) (writeF : K → Word w)
    (g : M × S → R) (f : Final PK M S C → K) : Addr PK M S C → Word w :=
  Sum.elim (writeG ∘ g) (writeF ∘ f)

/-- Publish the real ST ciphertext bodies, using all coins from the common
G table in the source experiment. -/
def bodies (enc : PK → M → R → C) (pk : Fin u → PK) (ms : Tape M S u cap)
    (r : Slot u cap → R) : Slot u cap → C := fun i => enc (pk i.1) (ms i).1 (r i)

def finalAt (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) :
    Slot u cap → Final PK M S C := fun i => (pk i.1,(ms i).1,ct i,(ms i).2)

def finalEmbedding (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C)
    (fresh : Function.Injective ms) : Slot u cap ↪ Final PK M S C :=
  ⟨finalAt pk ms ct, fun _ _ e => fresh (congrArg (fun t : Final PK M S C => (t.2.1,t.2.2.2)) e)⟩

variable [Fintype PK] [Fintype M] [Fintype S] [Fintype C] [Fintype R] [Nonempty R]
    [Fintype K] [Nonempty K] [Fintype W]

structure Attack (PK M S C K W : Type) [Fintype PK] [Fintype M] [Fintype S] [Fintype C]
    [Fintype W] (u cap lanes w : ℕ) where
  tree : (Fin u → PK) → (Slot u cap → C) → (Slot u cap → S) → (Slot u cap → K) →
    Tree (Addr PK M S C) W lanes w
  input : (Fin u → PK) → (Slot u cap → C) → (Slot u cap → S) → (Slot u cap → K) →
    State (QuantumParallel.Basis (Addr PK M S C) W lanes w)
  unit : ∀ pk ct s z, ‖input pk ct s z‖ = 1

def acceptance (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ct : Slot u cap → C) (s : Slot u cap → S) (z : Slot u cap → K)
    (g : M × S → R) (f : Final PK M S C → K) : ℝ :=
  score (rom eg ef g f) (A.tree pk ct s z) (A.input pk ct s z)

open private QuantumParallel.Controlled.score_eq QuantumParallel.Controlled.event
  from SecurityProofs.Quantum.JointMeasuredMonitor

theorem acceptance_mem (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ct : Slot u cap → C) (s : Slot u cap → S) (z : Slot u cap → K)
    (g : M × S → R) (f : Final PK M S C → K) :
    acceptance eg ef A pk ct s z g f ∈ Set.Icc (0:ℝ) 1 := by
  rw [acceptance, QuantumParallel.Controlled.score_eq]
  exact ⟨acceptMass_nonneg .., acceptMass_le_one _ _
    ((QuantumParallel.Controlled.leaves_norm ..).trans (A.unit ..))⟩

private theorem avg_mem {X : Type} [Fintype X] (μ : PMF X) (k : X → ℝ)
    (within : ∀ x, k x ∈ Set.Icc 0 1) : mean μ k ∈ Set.Icc 0 1 :=
  ⟨(const_mean μ 0).symm.le.trans (mean_mono μ (fun x _ => (within x).1)),
    (mean_mono μ (fun x _ => (within x).2)).trans_eq (const_mean μ 1)⟩

private def finalDraw (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (ct : Slot u cap → C) (g : M × S → R) (real : Bool) : ℝ :=
  mean (flat (Final PK M S C → K)) fun f =>
    mean (flat (Slot u cap → K)) fun z =>
      acceptance eg ef A pk ct (fun i => (ms i).2) (if real then f ∘ finalAt pk ms ct else z) g f

/-- Genuine front-loaded experiment: each issued ciphertext is computed
from the actual G entry; a real challenge uses the actual F entry.
The quantum controller receives no sampled messages or coins. -/
def sourcePoint (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (real : Bool) : ℝ :=
  mean (flat (M × S → R)) fun g => finalDraw eg ef A pk ms (bodies enc pk ms (g ∘ ms)) g real

theorem sourcePoint_mem (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap) (real : Bool) :
    sourcePoint enc eg ef A pk ms real ∈ Set.Icc (0:ℝ) 1 := by
  unfold sourcePoint finalDraw
  exact avg_mem _ _ fun _ => avg_mem _ _ fun _ => avg_mem _ _ fun _ => acceptance_mem ..

def programmedFinal (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (ct : Slot u cap → C) (g : M × S → R) (fresh : Function.Injective ms) (real : Bool) : ℝ :=
  mean (flat (Final PK M S C → K)) fun f =>
    mean (flat (Slot u cap → K)) fun z =>
      acceptance eg ef A pk ct (fun i => (ms i).2) z g
        (if real then program (finalEmbedding pk ms ct fresh) f z else f)

private theorem finalDraw_eq (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (ct : Slot u cap → C) (g : M × S → R) (fresh : Function.Injective ms) (real : Bool) :
    finalDraw eg ef A pk ms ct g real = programmedFinal eg ef A pk ms ct g fresh real := by
  cases real
  · rfl
  · have eq : ((finalEmbedding pk ms ct fresh) : Slot u cap → Final PK M S C) = finalAt pk ms ct := rfl
    simpa only [finalDraw,programmedFinal,ite_true,const_mean,eq] using
      (QuantumJointProgramming.mean_program_enumerations (finalEmbedding pk ms ct fresh)
        (fun f z => acceptance eg ef A pk ct (fun i => (ms i).2) z g f) inferInstance inferInstance)

/-- Same algorithm and challenge view, represented using a simultaneous
exchange at all distinct derivation and final addresses. -/
def programmedPoint (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (fresh : Function.Injective ms) (real : Bool) : ℝ :=
  mean (flat (M × S → R)) fun g =>
    mean (flat (Slot u cap → R)) fun r =>
      programmedFinal eg ef A pk ms (bodies enc pk ms r) (program ⟨ms,fresh⟩ g r) fresh real

/-- No early-query condition: programming is a distributional identity on
the whole tables, at fixed hidden message/salt tape. -/
theorem source_eq_programmed (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (fresh : Function.Injective ms) (real : Bool) :
    sourcePoint enc eg ef A pk ms real = programmedPoint enc eg ef A pk ms fresh real := by
  unfold sourcePoint programmedPoint
  have law := QuantumJointProgramming.mean_program_enumerations (⟨ms,fresh⟩ : Slot u cap ↪ M × S)
    (fun g r => finalDraw eg ef A pk ms (bodies enc pk ms r) g real) inferInstance inferInstance
  simp only [Function.Embedding.coeFn_mk] at law
  refine law.trans ?_
  apply congrArg (mean (flat (M × S → R))); funext g
  apply congrArg (mean (flat (Slot u cap → R))); funext r
  exact finalDraw_eq eg ef A pk ms _ _ fresh real

end
end Frodo.Security.QuantumTagged.CPA
