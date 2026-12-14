import SecurityProofs.Quantum.GHS5.Game

/-! A public FFP-CCA solver for the salted deterministic PKE of GHS.
The solver simulates challenges locally and checks a nonempty extraction
with the ST decryption oracle. Only the challenger holds decryption keys. -/
namespace Frodo.Security.GHS5.FFP
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open private QuantumExtract.first_mem from SecurityProofs.Quantum.ExtractSelected
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 550000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

/-- The solver receives only a message or rejection from ST.Dec. The
final submission consists of a user, a message and a salt. -/
inductive Program (u : ℕ) (PK M R C S Z : Type) [Fintype Z] where
  | abort
  | submit (i : Fin u) (m : M) (s : S)
  | gate (U : Unitary Z) (t : Program u PK M R C S Z)
  | read (p : Port (PK × M × S) R Z) (t : Program u PK M R C S Z)
  | observe (f : Z → Z) (t : Z → Program u PK M R C S Z)
  | draw (a : PK × M × S) (t : R → Program u PK M R C S Z)
  | extract (i : Fin u) (ct : C) (s : S) (t : Option (PK × M × S) → Program u PK M R C S Z)
  | decrypt (i : Fin u) (ct : C) (s : S) (t : Option M → Program u PK M R C S Z)

private def successAt {X : Type} [LinearOrder X] [Fintype X] (x : X) (z : R)
    (fail : R → Bool) (v : Ket X R Z) : ℝ :=
  ‖cut x (fun o => fail (o.getD z)) v true‖^2

/-- Figure 10. Re-encrypt the proposed message with the supplied salt and
the same G database, then check that the base decryption fails to recover it. -/
def success (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (z : R) (m : M) (s : S)
    (v : Ket (PK × M × S) R Z) : ℝ :=
  successAt (p,m,s) z (fun y => decide (P.dec sk (P.enc p m y) ≠ some m)) v

def run (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK) (z : R) :
    Program u PK M R C S Z → Ket (PK × M × S) R Z → ℝ
  | .abort, _ => 0
  | .submit i m s, v => success P (pk i) (sk i) z m s v
  | .gate U t, v => run P pk sk z t (compute U v)
  | .read p t, v => run P pk sk z t (Sequence.query p v)
  | .observe f t, v => ∑ j, run P pk sk z (t j) (Measured.visible f v j)
  | .draw a t, v => ∑ y, run P pk sk z (t y) (cut a (fun o => o.getD z) v y)
  | .extract i ct s t, v =>
      ∑ a, run P pk sk z (t a) (extPart (fibers P.enc (pk i) ct s) v a)
  | .decrypt i ct s t, v =>
      let r := request P (pk i) (sk i) ct s z
      ∑ b, run P pk sk z (t ((r.answer b).map fun a => a.2.1)) (cut r.x r.verify v b)

/-- The three budgets count ordinary G reads, extractions and ST.Dec
calls on every branch. The final verification belongs to the challenger. -/
def Within : Program u PK M R C S Z → ℕ → ℕ → ℕ → Prop
  | .abort, _, _, _ | .submit .., _, _, _ => True
  | .gate _ t, g, e, d => Within t g e d
  | .read _ t, g, e, d => 0 < g ∧ Within t (g-1) e d
  | .observe _ t, g, e, d => ∀ j, Within (t j) g e d
  | .draw _ t, g, e, d => 0 < g ∧ ∀ y, Within (t y) (g-1) e d
  | .extract _ _ _ t, g, e, d => 0 < e ∧ ∀ a, Within (t a) g (e-1) d
  | .decrypt _ _ _ t, g, e, d => 0 < d ∧ ∀ m, Within (t m) g e (d-1)

/-- Unlike the KEM adversary, this solver receives no challenge oracle.
It chooses its own bit, salt vector, H table, messages and dummy keys. -/
def solver (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) :
    Plan u c PK M R C S K Z → History u C S → Program u PK M R C S Z
  | .done _, _ => .abort
  | .gate U t, l => .gate U (solver enc pk z salt w b t l)
  | .readG p t, l => .read p (solver enc pk z salt w b t l)
  | .readH p t, l => .gate (fixedQuery p w.1) (solver enc pk z salt w b t l)
  | .observe f t, l => .observe f fun j => solver enc pk z salt w b (t j) l
  | .challenge j t, l =>
      let p := pk j.1
      let m := w.2.1 j
      let s := salt j
      .draw (p,m,s) fun y =>
        let ct := enc p m y
        let k := if b then w.1 (p,m,ct,s) else w.2.2 j
        solver enc pk z salt w b (t (ct,s,k)) ((j.1,ct,s)::l)
  | .decap i ct s t, l =>
      if Plan.forbidden true pk l i ct s then .abort else
      .extract i ct s fun
        | none => solver enc pk z salt w b (t none) l
        | some a => .decrypt i ct s fun m =>
          if m.map (fun m' => (pk i,m',s)) = some a then
            solver enc pk z salt w b (t (Plan.outcome w.1 (pk i) ct s (some a))) l
          else .submit i a.2.1 a.2.2

/-- An address outside the public-key and salt slice has zero extraction mass. -/
private theorem off_target (enc : PK → M → R → C) (p : PK) (ct : C) (s : S)
    (a : PK × M × S) (v : Ket (PK × M × S) R Z) (off : ¬(a.1 = p ∧ a.2.2 = s)) :
    extPart (fibers enc p ct s) v (some a) = 0 := by
  have miss (db : DB (PK × M × S) R) :
      QuantumExtract.extraction (fibers enc p ct s) db ≠ some a := by
    intro hit
    have mem := (Finset.mem_filter.mp (QuantumExtract.first_mem _ _ hit)).2
    cases h : db a with
    | none => simp [h,QuantumExtract.inFiber] at mem
    | some y =>
      simp [h,QuantumExtract.inFiber,fibers,QuantumExtract.fiber] at mem
      exact off mem.2
  rw [← ext_zero (fibers enc p ct s) (some a)]
  have eq : recordBranch (fun _ : Z => fibers enc p ct s) (compress v) (some a) =
      recordBranch (fun _ : Z => fibers enc p ct s)
        (compress (0 : Ket (PK × M × S) R Z)) (some a) := by
    funext db j
    simp [recordBranch,miss]
  ext ⟨j,db⟩
  simp only [extPart,decompressed,WithLp.equiv_symm_apply,PiLp.toLp_apply,eq]

private theorem success_eq (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (z : R)
    (ct : C) (s : S) (a : PK × M × S) (v : Ket (PK × M × S) R Z) (b : Bool) :
    let r := request P p sk ct s z
    let w := cut r.x r.verify (extPart r.S v (some a)) b
    success P p sk z a.2.1 a.2.2 w = r.score a w := by
  intro r w
  by_cases h : a.1 = p ∧ a.2.2 = s
  · rcases a with ⟨p',m,s'⟩
    obtain ⟨rfl,rfl⟩ := h
    rfl
  · have zero : extPart r.S v (some a) = 0 := off_target P.enc p ct s a v h
    have empty : w = 0 := by
      ext ⟨j,db⟩
      simp [w,zero,cut]
    have null (x : PK × M × S) (f : Option R → Bool) :
        cut x f (0 : Ket (PK × M × S) R Z) true = 0 := by
      ext ⟨j,db⟩
      simp [cut]
    simp only [success,successAt,Request.score,empty,null,norm_zero]

theorem solver_eq (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (t : Plan u c PK M R C S K Z) (l : History u C S) (v : Ket (PK × M × S) R Z) :
    run P pk sk z (solver P.enc pk z salt w b t l) v =
      (Plan.compile P pk sk z salt w b true t l).ffp v := by
  induction t generalizing l v with
  | done => rfl
  | gate _ _ ih | readG _ _ ih | readH _ _ ih => exact ih _ _
  | observe _ _ ih | challenge _ _ ih =>
    simp only [solver,Plan.compile,run,Tree.ffp,ih]
  | decap i ct s t ih =>
    rw [solver,Plan.compile]
    split
    · rfl
    rw [run,Tree.ffp]
    apply Finset.sum_congr rfl
    rintro (_ | a) _
    · exact ih none _ _
    rw [run,Tree.audit]
    apply Finset.sum_congr rfl
    intro j _
    let r := request P (pk i) (sk i) ct s z
    have stamp : ((r.answer j).map fun a => a.2.1).map (fun m => (pk i,m,s)) = r.answer j := by
      unfold Request.answer
      split <;> rfl
    rw [stamp]
    split
    · exact ih _ _ _
    · exact success_eq P (pk i) (sk i) z ct s a v j

private theorem budget (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (t : Plan u c PK M R C S K Z) (l : History u C S) (slots : Finset (Slot u c))
    (g h d k : ℕ) (cap : t.Bounded slots g h d) (room : d ≤ k) :
    Within (solver enc pk z salt w b t l) (g+slots.card) d k := by
  induction t generalizing l slots g h d k with
  | done => trivial
  | gate _ _ ih => exact ih l slots g h d k cap room
  | readH _ _ ih => exact ih l slots g (h-1) d k cap.2 room
  | observe _ _ ih => exact fun j => ih j l slots g h d k (cap j) room
  | readG p t ih =>
    obtain ⟨pos,rest⟩ := cap
    refine ⟨by omega, ?_⟩
    rw [show g + slots.card - 1 = (g-1) + slots.card by omega]
    exact ih l slots (g-1) h d k rest room
  | challenge j t ih =>
    obtain ⟨mem,rest⟩ := cap
    have pos := Finset.card_pos.mpr ⟨j,mem⟩
    refine ⟨by omega, fun y => ?_⟩
    rw [show g + slots.card - 1 = g + (slots.erase j).card by
          rw [Finset.card_erase_of_mem mem]; omega]
    exact ih _ _ _ g h d k (rest _) room
  | decap i ct s t ih =>
    obtain ⟨pos,rest⟩ := cap
    rw [solver]
    split
    · trivial
    refine ⟨pos, ?_⟩
    rintro (_ | a)
    · exact ih none l slots g h (d-1) k (rest none) (by omega)
    refine ⟨by omega, fun m => ?_⟩
    dsimp only
    split
    · exact ih _ l slots g h (d-1) (k-1) (rest _) (by omega)
    · trivial

theorem solver_budget (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) (t : Plan u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d : ℕ) (cap : t.Bounded slots g h d) :
    Within (solver enc pk z salt w b t l) (g+slots.card) d d :=
  budget enc pk z salt w b t l slots g h d d cap le_rfl

/-- Each draw constructs a challenge locally. Check the entire public
target at every extraction, even after a measurement or an ST reply. -/
def Avoids (enc : PK → M → R → C) (pk : Fin u → PK) :
    Program u PK M R C S Z → List (PK × C × S) → Prop
  | .abort, _ | .submit .., _ => True
  | .gate _ t, issued | .read _ t, issued => Avoids enc pk t issued
  | .observe _ t, issued => ∀ j, Avoids enc pk (t j) issued
  | .draw (p,m,s) t, issued => ∀ r, Avoids enc pk (t r) ((p,enc p m r,s)::issued)
  | .extract i ct s t, issued =>
      (pk i,ct,s) ∉ issued ∧ ∀ a, Avoids enc pk (t a) issued
  | .decrypt _ _ _ t, issued => ∀ m, Avoids enc pk (t m) issued

theorem solver_avoids (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (t : Plan u c PK M R C S K Z) (l : History u C S) :
    Avoids enc pk (solver enc pk z salt w b t l) (l.map fun x => (pk x.1,x.2)) := by
  induction t generalizing l with
  | done => trivial
  | gate _ _ ih | readG _ _ ih | readH _ _ ih => exact ih l
  | observe _ _ ih => exact fun j => ih j l
  | challenge j t ih =>
    intro r
    let p := pk j.1
    let m := w.2.1 j
    let s := salt j
    let ct := enc p m r
    exact ih (ct,s,if b then w.1 (p,m,ct,s) else w.2.2 j) ((j.1,ct,s)::l)
  | decap i ct s t ih =>
    rw [solver]
    split
    · trivial
    next allowed =>
      refine ⟨?_, ?_⟩
      · intro hit
        obtain ⟨⟨j,a,r⟩,mem,eq⟩ := List.mem_map.mp hit
        change (pk j,a,r) = (pk i,ct,s) at eq
        obtain ⟨same,rest⟩ := Prod.mk.inj eq
        obtain ⟨rfl,rfl⟩ := Prod.mk.inj rest
        exact allowed ⟨j,mem,same⟩
      · rintro (_ | a)
        · exact ih none l
        intro m
        dsimp only
        split
        · exact ih _ l
        · trivial

end
end Frodo.Security.GHS5.FFP
