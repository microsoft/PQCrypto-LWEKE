import SecurityProofs.Quantum.Tagged.CPAFoundation
import SecurityProofs.Quantum.Figure5.MeasuredGame
import SecurityProofs.Quantum.O2H

/-! One joint comparison for the real and independent-key branches of the
key-tagged CPA game. No hybrid over users, challenge slots, or query lanes. -/
namespace Frodo.Security.QuantumTagged.CPA
open QROM QuantumPuncture Figure5MixtureSecurity
open QuantumParallel.Controlled (Fits hit score)
open SHAKEMatrix (flat)
open QuantumJointProgramming (program program_off)
open Figure5ProspectiveCollision (bad)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 800000
open private Figure5MultiParallelCPA.mean_sqrt_le Figure5MultiParallelCPA.mean_mul_const
  from SecurityProofs.Quantum.Figure5.MultiParallelCPA
open Figure5MeasuredCCA (mean_switch)

variable {PK M S C R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype M] [Fintype S] [Fintype C] [Fintype R] [Nonempty R]
    [Fintype K] [Nonempty K] [Fintype W]

/-- At either typed port the hidden part is exactly a message/salt pair.
The broad marks do not depend on the published public key and body. -/
def messageSalt : Addr PK M S C → M × S
  | .inl a => a
  | .inr a => (a.2.1,a.2.2.2)

def marks (ms : Tape M S u cap) : Finset (Addr PK M S C) :=
  Finset.univ.filter fun a => ∃ i, ms i = messageSalt a

private theorem patch_agree (eg : R → Word w) (ef : K → Word w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) (fresh : Function.Injective ms)
    (g : M × S → R) (f : Final PK M S C → K) (r : Slot u cap → R) (z : Slot u cap → K) (real : Bool) :
    ∀ a ∉ marks ms,
      rom eg ef (program (⟨ms,fresh⟩ : Slot u cap ↪ M × S) g r)
        (if real then program (finalEmbedding pk ms ct fresh) f z else f) a = rom eg ef g f a := by
  intro a no
  have notSeen : ¬ ∃ i, ms i = messageSalt a := fun h => no (Finset.mem_filter.mpr ⟨Finset.mem_univ _,h⟩)
  cases a with
  | inl x =>
    change eg (program (⟨ms,fresh⟩ : Slot u cap ↪ M × S) g r x) = eg (g x)
    exact congrArg eg (program_off _ _ _ x (fun i e => notSeen ⟨i,e⟩))
  | inr x =>
    cases real
    · rfl
    · change ef (program (finalEmbedding pk ms ct fresh) f z x) = ef (f x)
      apply congrArg ef (program_off _ _ _ x _)
      intro i e
      exact notSeen ⟨i,congrArg (fun t : Final PK M S C => (t.2.1,t.2.2.2)) e⟩

/-- Hit probability of one unmodified public controller. Its private marks
are only used to score the run, never to create or select that controller. -/
def hitAt (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C)
    (g : M × S → R) (f : Final PK M S C → K) (z : Slot u cap → K) : ℝ :=
  let s := fun i => (ms i).2
  hit (marks ms) (rom eg ef g f) (A.tree pk ct s z) (A.input pk ct s z)

theorem hitAt_mem (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C)
    (g : M × S → R) (f : Final PK M S C → K) (z : Slot u cap → K) :
    hitAt eg ef A pk ms ct g f z ∈ Set.Icc (0:ℝ) 1 :=
  ⟨QuantumParallel.Controlled.hit_nonneg .., QuantumParallel.Controlled.hit_le_one _ _ _ _ (A.unit ..)⟩

/-- Averages over only the independent ordinary ROMs and candidate keys. -/
def monitor (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) : ℝ :=
  mean (flat (M × S → R)) fun g => mean (flat (Final PK M S C → K)) fun f =>
    mean (flat (Slot u cap → K)) fun z => hitAt eg ef A pk ms ct g f z

private theorem mean_nonneg {X : Type} [Fintype X] (μ : PMF X) (f : X → ℝ)
    (h : ∀ x, 0 ≤ f x) : 0 ≤ mean μ f :=
  (const_mean μ 0).symm.le.trans (mean_mono μ (fun x _ => h x))

theorem monitor_mem (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) :
    monitor eg ef A pk ms ct ∈ Set.Icc (0:ℝ) 1 := by
  unfold monitor
  constructor
  · exact mean_nonneg _ _ fun _ => mean_nonneg _ _ fun _ => mean_nonneg _ _ fun _ => (hitAt_mem ..).1
  have le_mean {I : Type} [Fintype I] (μ : PMF I) (f : I → ℝ) (b : ∀ i, f i ≤ 1) : mean μ f ≤ 1 :=
    (mean_mono μ (fun i _ => b i)).trans_eq (const_mean μ 1)
  exact le_mean _ _ fun _ => le_mean _ _ fun _ => le_mean _ _ fun _ => (hitAt_mem ..).2

private theorem average_bound {I : Type} [Fintype I] (μ : PMF I) (D : ℕ) (x y h L : I → ℝ)
    (nn : ∀ i, 0 ≤ h i) (b : ∀ i, |x i-y i| ≤ 2*Real.sqrt ((D:ℝ)*h i)+L i) :
    |mean μ x - mean μ y| ≤ 2*Real.sqrt ((D:ℝ)*mean μ h)+mean μ L := by
  apply (QuantumPuncture.mean_abs_diff μ x y).trans
  refine (mean_mono μ (fun i _ => b i)).trans ?_
  rw [mean_add, Figure5MultiParallelCPA.mean_mul_const]
  have j := Figure5MultiParallelCPA.mean_sqrt_le μ (fun i => (D:ℝ)*h i)
    (fun i => mul_nonneg (Nat.cast_nonneg D) (nn i))
  rw [Figure5MultiParallelCPA.mean_mul_const] at j
  linarith

private theorem avg_fit (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (pk : Fin u → PK) (ms : Tape M S u cap)
    (fresh : Function.Injective ms) (D Q : ℕ) (ok : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q) :
    |programmedPoint enc eg ef A pk ms fresh true - programmedPoint enc eg ef A pk ms fresh false| ≤
      2*Real.sqrt ((D:ℝ)*mean (flat (Slot u cap → R)) (fun r => monitor eg ef A pk ms (bodies enc pk ms r))) := by
  let G := flat (M × S → R)
  let F := flat (Final PK M S C → K)
  let Z := flat (Slot u cap → K)
  let Rlaw := flat (Slot u cap → R)
  let ct := bodies enc pk ms
  let s := fun i => (ms i).2
  let H := fun r g f z => hitAt eg ef A pk ms (ct r) g f z
  let V := fun (b : Bool) r g f z =>
    acceptance eg ef A pk (ct r) s z (program (⟨ms,fresh⟩ : Slot u cap ↪ M × S) g r)
      (if b then program (finalEmbedding pk ms (ct r) fresh) f z else f)
  have atom (r : Slot u cap → R) (g : M × S → R) (f : Final PK M S C → K) (z : Slot u cap → K) :
      |V true r g f z - V false r g f z| ≤ 2*Real.sqrt ((D:ℝ)*H r g f z) := by
    exact QuantumParallel.Controlled.compare (marks ms) (rom eg ef g f) _ _
      (patch_agree eg ef pk ms (ct r) fresh g f r z true) (patch_agree eg ef pk ms (ct r) fresh g f r z false)
      (A.tree pk (ct r) s z) (A.input pk (ct r) s z) (A.unit ..) D Q (ok ..)
  have bound (r : Slot u cap → R) :
      |mean G (fun g => mean F (fun f => mean Z (V true r g f))) -
        mean G (fun g => mean F (fun f => mean Z (V false r g f)))| ≤
      2*Real.sqrt ((D:ℝ)*monitor eg ef A pk ms (ct r)) := by
    let nn : ∀ g f z, 0 ≤ H r g f z := fun g f z => (hitAt_mem eg ef A pk ms (ct r) g f z).1
    have z (g f) := average_bound Z D (V true r g f) (V false r g f) (H r g f) (fun _ => 0)
      (nn g f) (by intro x; simpa only [add_zero] using atom r g f x)
    have f (g) := average_bound F D _ _ (fun f => mean Z (H r g f)) (fun _ => 0)
      (fun f => mean_nonneg Z _ (nn g f)) (by intro x; simpa only [const_mean] using z g x)
    have g := average_bound G D _ _ (fun g => mean F (fun f => mean Z (H r g f))) (fun _ => 0)
      (fun g => mean_nonneg F _ (fun f => mean_nonneg Z _ (nn g f)))
      (by intro x; simpa only [const_mean] using f x)
    simpa only [const_mean,add_zero,monitor,H,G,F,Z] using g
  have r (b : Bool) : programmedPoint enc eg ef A pk ms fresh b =
      mean Rlaw (fun r => mean G (fun g => mean F (fun f => mean Z (V b r g f)))) := by
    unfold programmedPoint programmedFinal
    exact mean_switch G Rlaw (fun g r => mean F (fun f => mean Z (V b r g f)))
  rw [r true,r false]
  have j := average_bound Rlaw D _ _ (fun r => monitor eg ef A pk ms (ct r)) (fun _ => 0)
    (fun r => (monitor_mem eg ef A pk ms (ct r)).1) (by intro r; simpa only [add_zero] using bound r)
  simpa only [const_mean,add_zero] using j

variable [Nonempty M] [Nonempty S]

/-- Actual uniform G/F front-loaded CPA experiment, with a prescribed public
key law (e.g. the marginal of honest key generation). No secret keys are
used by the attacker. -/
def game (keys : PMF (Fin u → PK)) (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (real : Bool) : ℝ :=
  mean keys fun pk => mean (flat (Tape M S u cap)) fun ms => sourcePoint enc eg ef A pk ms real

def expectedHit (keys : PMF (Fin u → PK)) (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) : ℝ :=
  mean keys fun pk => mean (flat (Tape M S u cap)) fun ms =>
    mean (flat (Slot u cap → R)) fun r => monitor eg ef A pk ms (bodies enc pk ms r)

/-- Exact CPA security reduction for the genuine tagged transform. The
failure of distinctness is one prospective birthday term, not two hybrids.
No multiplicative user/challenge count occurs on the whole-execution hit. -/
theorem game_gap_by_monitor (keys : PMF (Fin u → PK)) (enc : PK → M → R → C)
    (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (D Q : ℕ) (ok : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q) :
    |game keys enc eg ef A true-game keys enc eg ef A false| ≤
      2*Real.sqrt ((D:ℝ)*expectedHit keys enc eg ef A) +
        ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*(Fintype.card S:ℝ)) := by
  let μ := flat (Tape M S u cap)
  let f := fun b pk ms => sourcePoint enc eg ef A pk ms b
  let h := fun pk ms => mean (flat (Slot u cap → R)) fun r => monitor eg ef A pk ms (bodies enc pk ms r)
  have hnn (pk ms) : 0 ≤ h pk ms := mean_nonneg _ _ fun _ => (monitor_mem eg ef A pk ms _).1
  have point (pk ms) : |f true pk ms-f false pk ms| ≤ 2*Real.sqrt ((D:ℝ)*h pk ms)+bad ms := by
    by_cases okTape : Function.Injective ms
    · have a := avg_fit enc eg ef A pk ms okTape D Q ok
      rw [←source_eq_programmed enc eg ef A pk ms okTape true,←source_eq_programmed enc eg ef A pk ms okTape false] at a
      simpa only [Figure5ProspectiveCollision.bad,ite_eq_left okTape,add_zero] using a
    · have a := sourcePoint_mem enc eg ef A pk ms true
      have b := sourcePoint_mem enc eg ef A pk ms false
      have e : |f true pk ms - f false pk ms| ≤ 1 := by
        change |sourcePoint enc eg ef A pk ms true - sourcePoint enc eg ef A pk ms false| ≤ 1
        exact abs_le.mpr ⟨by linarith [a.1,b.2],by linarith [a.2,b.1]⟩
      rw [Figure5ProspectiveCollision.bad,ite_eq_right okTape]
      exact e.trans (le_add_of_nonneg_left (by positivity))
  have avg (pk) := average_bound μ D (f true pk) (f false pk) (h pk) bad (hnn pk) (point pk)
  have all := average_bound keys D _ _ (fun pk => mean μ (h pk)) (fun _ => mean μ bad)
    (fun pk => mean_nonneg μ _ (hnn pk)) avg
  rw [const_mean] at all
  apply all.trans
  apply add_le_add le_rfl
  simpa only [Figure5ProspectiveCollision.collisionMass, Tape, Slot, Fintype.card_prod,Fintype.card_fin,Nat.cast_mul] using
    (Figure5ProspectiveCollision.uniform_collision (I:=Slot u cap) (X:=M × S))

end
end Frodo.Security.QuantumTagged.CPA
