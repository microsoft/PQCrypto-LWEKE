import SecurityProofs.Quantum.GHS5.Clock
import SecurityProofs.Quantum.GHS5.Emit
import SecurityProofs.Quantum.GHS5.CompressedDef

/-! Evaluation of a local phase in one transcript sector. The
continuation is required to agree only on legal successor histories. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

variable [NeZero c]
local notation "Memory" => Mem n Z PK M S C K
local notation "Node" => CPA u c PK M R C S K Z
local notation "Cell" => Token Z PK M S C K
local notation "Book" => Log (Slot u c)
local notation "Replies" => Online.Tape (Slot u c) S K C
local notation "Input" => Ket (PK × M × S) R Z

local instance (priority := 2000) : Fintype (DB (PK × M × S) R) :=
  letI : DecidableEq (PK × M × S) := Classical.typeDecidableEq _
  inferInstance

def pairs (salt : Slot u c → S) (w : GHS5.Tape u c PK M C S K) (j : Slot u c) :=
  (w.2.1 j,salt j)

def afterWrite (enc : PK → M → R → C) (pk : Slot u c → PK) (l : Book)
    (t : Node) (k : Replies → Cell → Input → ℝ) (a : Replies) (v : Input) : ℝ :=
  ∑ y, k a y (part (fun x => token enc pk l t a x.1 x.2) y v)

def localValue (enc : PK → M → R → C) (pk : Fin u → PK)
    (z : R) (salt : Slot u c → S) (w : GHS5.Tape u c PK M C S K) (b : Bool)
    (l : Book) (a : Replies) (t : Node) (v : Input) (k : Replies → Cell → Input → ℝ) :=
  let run := afterWrite enc (copies pk) (choice l t :: l) t k
  let u₀ := compute (gate t) v
  match choice l t with
  | none => run a u₀
  | some j => if j ∈ slots l then 0 else
      ∑ r, run (Function.update a j
        (Online.Circuit.answer enc (copies pk) (w.1,w.2.2) b j (pairs salt w j) r))
        (honest (copies pk j,pairs salt w j) z r u₀)

private theorem compute_id (v : Input) :
    compute (LinearIsometryEquiv.refl ℂ (State Z)) v = v := by
  ext ⟨z,d⟩
  rfl

theorem local_step (enc : PK → M → R → C) (pk : Fin u → PK)
    (z : R) (salt : Slot u c → S) (w : GHS5.Tape u c PK M C S K) (b : Bool)
    (l : Book) (a : Replies) (ps : List CPA.Phase) (t : Node) (v : Input)
    (ok : legal pk (slots l) a t) (fits : CPA.Fits (.work::ps) t)
    (k : Replies → Cell → Input → ℝ) (zero : ∀ a y, k a y 0 = 0)
    (ih : ∀ a' y v', legal pk (slots (choice l t :: l)) a' (advance .work t y) →
      CPA.Fits ps (advance .work t y) →
      k a' y v' = CPA.live enc pk z salt w b (advance .work t y) v') :
    localValue enc pk z salt w b l a t v k = CPA.live enc pk z salt w b t v := by
  cases t with
  | observe f t =>
    simp only [localValue,choice,gate,compute_id,afterWrite,token]
    rw [regroup (obs (PK:=PK) (M:=M) (S:=S) (C:=C) (K:=K))
      (by intro x y eq; simpa [obs] using eq)
      (fun x => f x.1) v (k a) (zero a), CPA.live]
    apply Finset.sum_congr rfl
    intro o _
    simp only [CPA.Fits,CPA.phase,ne_eq,not_true_eq_false,if_false] at fits
    exact ih a (obs o) _ (ok o) (fits o)
  | extract i ct s t =>
    obtain ⟨allowed,rest⟩ := ok
    have safe : (ct,copies pk (i,(0 : Fin c)),s) ∉
        (slots (none::l)).map (labels (copies pk) a) := allowed
    simp only [localValue,choice,gate,compute_id,afterWrite,token,safe,not_false_eq_true,↓reduceIte]
    rw [regroup (hit (Z:=Z) (C:=C) (K:=K))
      (by intro x y eq; simpa [hit] using eq)
      (fun x => QuantumExtract.extraction (fibers enc (copies pk (i,(0 : Fin c))) ct s) x.2)
      v (k a) (zero a), CPA.live]
    apply Finset.sum_congr rfl
    intro o _
    simp only [CPA.Fits,CPA.phase,ne_eq,not_true_eq_false,if_false] at fits
    exact ih a (hit o) _ (rest o) (fits o)
  | challenge j t =>
    obtain ⟨fresh,rest⟩ := ok
    have used : j ∈ slots (some j::l) := by
      change j ∈ j :: slots l
      exact List.mem_cons_self
    simp only [choice,if_neg fresh] at ih
    simp only [CPA.Fits,CPA.phase,ne_eq,not_true_eq_false,if_false] at fits
    simp only [localValue,choice,if_neg fresh,gate,compute_id,afterWrite,token,
      if_pos used,Function.update_self,CPA.live]
    apply Finset.sum_congr rfl
    intro r _
    let ans := Online.Circuit.answer enc (copies pk) (w.1,w.2.2) b j (pairs salt w j) r
    let o := (ans.2.2,ans.1,ans.2.1)
    rw [regroup_const _ _ _ (zero (Function.update a j ans))]
    have eq := ih (Function.update a j ans) (reply o)
      (honest (copies pk j,pairs salt w j) z r v) (rest o) (fits o)
    cases b <;> simpa [advance,reply,o,ans,Online.Circuit.answer,pairs,copies] using eq
  | gate U t =>
    simp only [localValue,choice,gate,afterWrite,token]
    rw [regroup_const _ _ _ (zero a),CPA.live]
    simp only [CPA.Fits,CPA.phase,ne_eq,not_true_eq_false,if_false] at fits
    exact ih a none _ ok fits
  | done E =>
    simp only [localValue,choice,gate,compute_id,afterWrite,token]
    rw [regroup_const _ _ _ (zero a)]
    exact ih a none _ ok (CPA.fits_done E ps)
  | readG _ _ | readH _ _ | readKey _ _ =>
    simp only [localValue,choice,gate,compute_id,afterWrite,token]
    rw [regroup_const _ _ _ (zero a)]
    simp [CPA.Fits,CPA.phase] at fits
    exact ih a none _ ok fits

end
end Frodo.Security.GHS5.Compile
