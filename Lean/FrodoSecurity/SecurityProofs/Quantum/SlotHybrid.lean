import SecurityProofs.Figure5.UserHybridGame
import SecurityProofs.Figure5.SlotReduction

/-! Multi-user, multi-challenge localization with a carried external register.
The equality of open programs is valid before interpreting any quantum operation.
Scoring after the common setup average preserves the signed hybrid gaps. -/
namespace Frodo.Security.QuantumSlotHybrid
open Games Figure5UserHybrid Figure5UserSetup OracleSpec OracleComp
open private Figure5SlotHybrid.mode_adj Figure5SlotHybrid.script_congr from SecurityProofs.Figure5.SlotReduction
open private Figure5UserHybrid.triangle from SecurityProofs.Figure5.UserHybridGame
open scoped Classical
noncomputable section
variable {I PK SK C K Ω : Type} {H : OracleSpec I} [DecidableEq C] [Fintype K] [Nonempty K]

/-- The external receiver sees its own public key. The local receiver simulator
is given only the other keypairs and the original challenge history. -/
def localUser (P : KEM H PK SK C K) (j : Fin u) (os : Others j (PK×SK)) (pk : PK)
    (A : Attack u H PK C K) (cap : ℕ) :=
  emulate P j os (A (insert j pk fun i neq => (os i neq).1)) (Hist.empty : Hist u cap C)

/-- All non-selected slots are implemented with the public encapsulation
algorithm. The unique forwarded challenge and every forwarded decapsulation
use the target receiver under the original per-receiver blacklist. -/
def localSlot (P : KEM H PK SK C K) (j : Fin u) (slot : Fin cap) (os : Others j (PK×SK))
    (pk : PK) (A : Attack u H PK C K) :=
  Figure5SlotHybrid.embed P (fun _ => pk) slot.val (localUser P j os pk A cap) (Hist.empty : Hist 1 cap C)

def multi (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K) (cap : ℕ)
    (branches : Fin u → Bool) :=
  run P keys branches (A fun i => (keys i).1) (Hist.empty : Hist u cap C)

def one (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K)
    (j : Fin u) (slot : Fin cap) (b : Bool) :=
  Figure5SlotHybrid.eval P (fun _ => keys j) b (localSlot P j slot (fun i _ => keys i) (keys j).1 A)
    (Hist.empty : Hist 1 1 C)

private theorem user_eq (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K)
    (cap : ℕ) (j : Fin u) (b : Bool) :
    Figure5SlotHybrid.eval P (fun _ => keys j) b (localUser P j (fun i _ => keys i) (keys j).1 A cap)
      (Hist.empty : Hist 1 cap C) = multi P keys A cap (before (if b then j.val+1 else j.val)) := by
  rw [←adjacent j b]
  have eq : insert j (keys j).1 (fun i _ => (keys i).1) = fun i => (keys i).1 := by
    funext i;by_cases e : i=j
    · subst i;simp
    · simp [e]
  unfold localUser multi
  rw [eq,Figure5SlotHybrid.eval,←run_play]
  exact emulate_run P j _ keys (fun _ _ => rfl) _ rfl b _ _ _ rfl

private def atSlot (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K)
    (cap : ℕ) (j : Fin u) (t : ℕ) :=
  Figure5SlotHybrid.script P (fun _ => keys j) (fun i => decide (i<t))
    (localUser P j (fun i _ => keys i) (keys j).1 A cap) (Hist.empty : Hist 1 cap C)

private theorem slot_eq (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K)
    (j : Fin u) (slot : Fin cap) (b : Bool) :
    one P keys A j slot b = atSlot P keys A cap j (if b then slot.val+1 else slot.val) := by
  unfold one localSlot atSlot
  rw [Figure5SlotHybrid.embed_law,Figure5SlotHybrid.mode_adj]
  simp [Figure5SlotHybrid.Tracks,Hist.empty]

private theorem end_eq (P : KEM H PK SK C K) (keys : Fin u → PK×SK) (A : Attack u H PK C K)
    (cap : ℕ) (j : Fin u) (b : Bool) :
    atSlot P keys A cap j (if b then cap else 0) = multi P keys A cap (before (if b then j.val+1 else j.val)) := by
  rw [←user_eq P keys A cap j b,Figure5SlotHybrid.actual]
  apply Figure5SlotHybrid.script_congr
  intro i hi;cases b <;> simp [hi]

/-- The score can evaluate an adaptive quantum instrument at a common random
setup. The source parameters and the public scheme may depend on that setup.
No restriction on stopping before a slot, on intermediate measurement, or
on the order of challenges enters the proof. -/
theorem sum_slots (P : Ω → KEM H PK SK C K) (keys : Ω → Fin u → PK×SK)
    (A : Ω → Attack u H PK C K) (cap : ℕ) (score : (Ω → PublicComp H Bool) → ℝ) :
    |score (fun w => multi (P w) (keys w) (A w) cap (fun _ => false))-
     score (fun w => multi (P w) (keys w) (A w) cap (fun _ => true))| ≤
    ∑ j : Fin u, ∑ t : Fin cap,
      |score (fun w => one (P w) (keys w) (A w) j t false)-
       score (fun w => one (P w) (keys w) (A w) j t true)| := by
  let M := fun i => score (fun w => multi (P w) (keys w) (A w) cap (before i))
  have zero : (before 0 : Fin u → Bool) = fun _ => false := by funext i;simp [before]
  have last : (before u : Fin u → Bool) = fun _ => true := by funext i;simp [before,i.isLt]
  have users := Figure5UserHybrid.triangle M u
  change |_ - _| ≤ _
  rw [←zero,←last]
  apply users.trans
  apply Finset.sum_le_sum;intro j _
  let S := fun t => score (fun w => atSlot (P w) (keys w) (A w) cap j t)
  have z : S 0 = M j.val := congrArg score (funext fun w => end_eq (P w) (keys w) (A w) cap j false)
  have l : S cap = M (j.val+1) := congrArg score (funext fun w => end_eq (P w) (keys w) (A w) cap j true)
  rw [←z,←l]
  simpa only [slot_eq,Bool.false_eq_true,if_false,if_true,S] using Figure5UserHybrid.triangle S cap

end
end Frodo.Security.QuantumSlotHybrid
