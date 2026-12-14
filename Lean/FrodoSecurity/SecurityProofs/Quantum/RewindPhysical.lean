import SecurityProofs.Quantum.RewindGame
import SecurityProofs.Quantum.RewindExtract

/-! A serial script with physical challenge swaps and ordinary oracle calls.
The history indices require every block to hand its outgoing list to the
next block. Only the execution uses hidden challenge messages and coins. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Physical
open Rewind.Frame Serial Public RewindAmplify
open Frodo SHAKEMatrix
open scoped Classical
noncomputable section
set_option maxHeartbeats 300000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
set_option linter.unusedSectionVars false
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

attribute [local instance 2000] Classical.typeDecidableEq
abbrev History (Z J : Type) := Z → List J

/-- The public implementation may use the ciphertext, salt and public
key in every tag. The proof quantifies over all compatible secret tapes. -/
structure Block (Z : Type) [Fintype Z] (enc : Encrypt PK M R C)
    (ts : J → Target C PK S) (i o : History Z J) where
  run : (J → Address PK M S) → (J → R) → Unitary (Basis Z PK M S R)
  compile : Unitary (Basis Z PK M S R)
  correct : ∀ x r, (∀ j, tag enc (x j) (r j) = ts j) → ∀ v,
    undo x r o (run x r v) = compile (undo x r i v)

variable {enc : Encrypt PK M R C} {ts : J → Target C PK S} {i o l : History Z J}

def Block.join (B : Block Z enc ts i o) (D : Block Z enc ts o l) : Block Z enc ts i l where
  run x r := (B.run x r).trans (D.run x r)
  compile := B.compile.trans D.compile
  correct x r good v := by
    simp only [LinearIsometryEquiv.trans_apply,D.correct x r good,B.correct x r good]

/-- Includes a recorded extraction with controlled rejection. -/
def Block.common (U : Unitary (Basis Z PK M S R))
    (law : ∀ x r, (∀ j, tag enc (x j) (r j) = ts j) → ∀ v,
      undo x r o (U v) = U (undo x r i v)) : Block Z enc ts i o where
  run _ _ := U
  compile := U
  correct := law

/-- A coherent first-match gate computed entirely from public tags. -/
def Block.extract {H E : Type} [Fintype H] [Fintype E]
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E) :
    Block (H × E) enc ts (fun he => issued he.1) (fun he => issued he.1) :=
  Block.common (publicCoherent enc ts issued t out)
    (fun x r ok v => undo_public enc x r ts issued t out v ok)

def advance (i : History Z J) (pick : Z → Option J) : History Z J :=
  fun z => (pick z).toList ++ i z

/-- The request may select a different slot in each history. An inactive
history is padded with the identity. -/
def Block.issue (i : History Z J) (pick : Z → Option J) : Block Z enc ts i (advance i pick) where
  run x r := undo x r fun z => (pick z).toList
  compile := LinearIsometryEquiv.refl ℂ _
  correct x r _ v := by
    ext ⟨z,d⟩
    change v (z, swaps x r (pick z).toList (swaps x r ((pick z).toList ++ i z) d)) =
      v (z, swaps x r (i z) d)
    cases pick z with
    | none => rfl
    | some j =>
      simp only [Option.toList_some,List.cons_append,List.nil_append,swaps_cons]
      exact congrArg (fun d => v (z,d)) (QuantumChallengeCell.swap_twice _ _ _)

/-- The history is threaded through a fixed list of ordinary calls.
Each block can contain interleaved issuances and extraction gates. -/
inductive Body (Z : Type) [Fintype Z] (enc : Encrypt PK M R C) (ts : J → Target C PK S)
    (K : Type) : History Z J → History Z J → Type
  | done (a) : Body Z enc ts K a a
  | next {a b} (call : Call Z J PK M S R C K)
      (post : Block Z enc ts call.issued a) (tail : Body Z enc ts K a b) :
      Body Z enc ts K call.issued b

def Body.compile {i o : History Z J} : Body Z enc ts K i o → List (Op Z J PK M S R C K)
  | .done _ => []
  | .next c B rest => ⟨LinearIsometryEquiv.refl ℂ _,c,B.compile⟩ :: rest.compile

def Body.run {i o : History Z J} (x : J → Address PK M S) (r : J → R) (f : Table PK M C S K) :
    Body Z enc ts K i o → State (Basis Z PK M S R) → State (Basis Z PK M S R)
  | .done _, v => v
  | .next c B rest, v => rest.run x r f (B.run x r (c.gate f v))

theorem Body.correct (B : Body Z enc ts K i o) (x : J → Address PK M S)
    (r : J → R) (f : Table PK M C S K) (good : ∀ j, tag enc (x j) (r j) = ts j)
    (v : State (Basis Z PK M S R)) :
    undo x r o (B.run x r f v) = execute x r f B.compile (undo x r i v) := by
  induction B generalizing v with
  | done => rfl
  | next c post tail ih =>
    rw [Body.run,ih,post.correct x r good,Body.compile]
    change _ = execute x r f tail.compile
      (post.compile (undo x r c.issued (c.gate f ((undo x r c.issued).symm (undo x r c.issued v)))))
    rw [LinearIsometryEquiv.symm_apply_apply]

structure Script (Z : Type) [Fintype Z] (enc : Encrypt PK M R C)
    (ts : J → Target C PK S) (K : Type) where
  start : Z
  first : History Z J
  last : History Z J
  init : Block Z enc ts (fun _ => []) first
  body : Body Z enc ts K first last
  decision : Finset Z

def Script.compile (B : Script Z enc ts K) : Serial.Script Z J PK M S R C K where
  start := (B.start,fun _ => none)
  prepare := B.init.compile
  ops := B.body.compile
  accept := B.decision ×ˢ Finset.univ

def Script.run (B : Script Z enc ts K) (x : J → Address PK M S)
    (r : J → R) (f : Table PK M C S K) : ℝ :=
  let input := prepared (B.init.run x r) (B.start,fun _ => none)
  QROM.acceptMass (B.decision ×ˢ Finset.univ) (B.body.run x r f input)

theorem Script.correct (B : Script Z enc ts K) (x : J → Address PK M S)
    (r : J → R) (f : Table PK M C S K) (good : ∀ j, tag enc (x j) (r j) = ts j) :
    B.run x r f = QROM.acceptMass B.compile.accept
      (execute x r f B.compile.ops (prepared B.compile.prepare B.compile.start)) := by
  unfold Script.run
  erw [← undo_decision x r B.last,Body.correct _ x r f good]
  unfold prepared
  rw [B.init.correct x r good,undo_empty]
  rfl

def tags (pk : J → PK) (s : J → S) (ct : J → C) (j : J) : Target C PK S :=
  (ct j,pk j,s j)

abbrev Strategy (Z J K S : Type) [Fintype Z] [Fintype S] (enc : Encrypt PK M R C) :=
  (pk : J → PK) → (s : J → S) → (J → K) → (ct : J → C) → Script Z enc (tags pk s ct) K

def compile (A : Strategy Z J K S enc) : Controller Z J PK M S R C K :=
  fun pk s k ct => (A pk s k ct).compile

def outcome (A : Strategy Z J K S enc) (t : Input J PK M R S C K) (b : Bool) : ℝ :=
  let x := triples t.pk t.salt t.msg
  let c := ciphertexts enc t.pk t.msg t.coins
  let k := if b then t.aux.1 ∘ Patch.addresses x c else t.aux.2
  (A t.pk t.salt k c).run x t.coins t.aux.1

def experiment (keys : PMF (J → PK)) (A : Strategy Z J K S enc) (b : Bool) : ℝ :=
  avg (weight keys (flat (Coins J PK M C S K))) fun t => outcome A t b

theorem outcome_eq (A : Strategy Z J K S enc) (b : Bool) (t : Input J PK M R S C K) :
    outcome A t b = Serial.outcome enc (compile A) t b := by
  let x := triples t.pk t.salt t.msg
  let c := ciphertexts enc t.pk t.msg t.coins
  let k := if b then t.aux.1 ∘ Patch.addresses x c else t.aux.2
  exact Script.correct (A t.pk t.salt k c) x t.coins t.aux.1 (fun _ => rfl)

def on_duplicate (A : Strategy Z J K S enc) : Fallback (Input J PK M R S C K) where
  value b t := outcome A t b
  prob b t := by rw [outcome_eq]; exact outcome_prob ..

theorem experiment_eq (keys : PMF (J → PK)) (A : Strategy Z J K S enc) (b : Bool) :
    experiment keys A b = Serial.experiment (on_duplicate A) keys enc (compile A) b := by
  unfold experiment Serial.experiment
  congr 1
  funext t
  simp only [mixed,on_duplicate,outcome_eq,ite_self]

/-- Both rates for physical scripts with presampled challenge coins.
Initial and final blocks, adaptive swap selection, and extraction are
allowed. The hypothesis counts ordinary serial G and H queries. -/
theorem rates (keys : PMF (J → PK)) (A : Strategy Z J K S enc) (q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).body.compile.length ≤ q) :
    let ν := flat (Coins J PK M C S K)
    |experiment keys A true - experiment keys A false| / 2 ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*q*advantage keys enc (adversary (simulation (compile A)) ν .once) +
            8*q*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary (simulation (compile A)) ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M) := by
  rw [experiment_eq,experiment_eq]
  exact transformed (on_duplicate A) keys enc (compile A) q L hL size count

def goodPart (keys : PMF (J → PK)) (F : Bool → Input J PK M R S C K → ℝ) (b : Bool) : ℝ :=
  avg (weight keys (flat (Coins J PK M C S K))) fun t =>
    if eligible t.pk t.salt t.msg then F b t else 0

def swapped (A : Strategy Z J K S enc) (b : Bool) (t : Input J PK M R S C K) :=
  outcome A t b

/-- The fallback on duplicate tapes agrees with the original experiment.
Only the difference on good tapes enters the distinguishing bias. -/
theorem goodPart_gap (keys : PMF (J → PK)) (A : Strategy Z J K S enc)
    (honest : Fallback (Input J PK M R S C K)) (η : ℝ)
    (reads : ∀ b, |goodPart keys honest.value b - goodPart keys (swapped A) b| ≤ η) :
    let ν := flat (Coins J PK M C S K)
    |avg (weight keys ν) (honest.value true) - avg (weight keys ν) (honest.value false)| / 2 ≤
      η + |Serial.experiment honest keys enc (compile A) true -
        Serial.experiment honest keys enc (compile A) false| / 2 := by
  intro ν
  let w : Input J PK M R S C K → ℝ := weight keys ν
  let X := fun b => avg w (honest.value b)
  let Y := Serial.experiment honest keys enc (compile A)
  have close (b : Bool) : |X b - Y b| ≤ η := by
    have eq : X b - Y b = goodPart keys honest.value b - goodPart keys (swapped A) b := by
      unfold X Y Serial.experiment goodPart avg
      rw [← Finset.sum_sub_distrib,← Finset.sum_sub_distrib]
      apply Finset.sum_congr rfl
      intro t _
      simp only [mixed,swapped,outcome_eq]
      split <;> simp [w,ν]
    rw [eq]
    exact reads b
  have first := abs_sub_le (X true) (Y true) (X false)
  have last := abs_sub_le (Y true) (Y false) (X false)
  rw [abs_sub_comm (Y false)] at last
  change |X true - X false| / 2 ≤ η + |Y true - Y false| / 2
  linarith only [first,last,close true,close false]

/-- The comparison on good tapes is discharged by Online.Adversary.reads.
The expectation here is unnormalized. The ineligible part cancels. -/
theorem bridge (keys : PMF (J → PK)) (A : Strategy Z J K S enc) (q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).body.compile.length ≤ q)
    (honest : Fallback (Input J PK M R S C K)) (η : ℝ)
    (reads : ∀ b, |goodPart keys honest.value b - goodPart keys (swapped A) b| ≤ η) :
    let ν := flat (Coins J PK M C S K)
    |avg (weight keys ν) (honest.value true) - avg (weight keys ν) (honest.value false)| / 2 ≤
      η + (
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*q*advantage keys enc (adversary (simulation (compile A)) ν .once) +
            8*q*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary (simulation (compile A)) ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M)) := by
  exact le_trans (goodPart_gap keys A honest η reads)
    (add_le_add le_rfl (transformed honest keys enc (compile A) q L hL size count))

end
end Frodo.Security.QuantumPuncture.Rewind.Physical
