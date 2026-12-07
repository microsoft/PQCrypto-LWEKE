import SecurityProofs.Quantum.Figure5.ExtractTerminalTransport

/-! Direct execution of a post-challenge continuation on just the visible
register and the shared oracle table. A previously measured honest answer
can be retained in a separate private register throughout the continuation. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.update Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
noncomputable section
set_option maxHeartbeats 250000
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private def bareAux (u : Setup p) (ch : Cipher p) : {i : Bool} → Program p Z i → i=false → Measured.Tree p (Derive p) Z
  | _,.done E,_ => .done (E ×ˢ Finset.univ)
  | _,.gate U t,h => .gate U (bareAux u ch t h)
  | _,.g1 P t,h => .gate (fixedQuery P u.g) (bareAux u ch t h)
  | _,.g2 P t,h => .read P (bareAux u ch t h)
  | _,.finalHash P t,h => .gate (fixedQuery P u.f) (bareAux u ch t h)
  | _,.observe l t,h => .observe l (fun i => bareAux u ch (t i) h)
  | _,.decap ct t,h => if some ch=some ct then bareAux u ch (t none) h
    else .decap (request u ct) (fun k => bareAux u ch (t (some k)) h)
  | _,.challenge _,h => False.elim (by contradiction)

def bareLower (u : Setup p) (ch : Cipher p) (t : Program p Z false) := bareAux u ch t rfl

private theorem compute_tag (y : Pair p) (v : Figure5ExtractReply.Input p Z) (U : Unitary Z) :
    compute (liftGate U) (tag y v)=tag y (compute U v) := by
  ext ⟨⟨o,z⟩,db⟩
  change liftGate U (Sequence.atTable (tag y v) db) (o,z) = if o=some y then compute U v (z,db) else 0
  rw [liftGate,QuantumChallengeCell.act_apply]
  by_cases h : o=some y
  · have same : (WithLp.equiv 2 _).symm (fun z => Sequence.atTable (tag y v) db (o,z))=Sequence.atTable v db := by
      ext z; simp [Sequence.atTable,tag,h]
    rw [same,if_pos h];rfl
  · have zero : (WithLp.equiv 2 (Z → ℂ)).symm (fun z => Sequence.atTable (tag y v) db (o,z))=0 := by
      ext z; simp [Sequence.atTable,tag,h]
    rw [zero,map_zero,if_neg h];rfl

private theorem query_tag (y : Pair p) (v : Figure5ExtractReply.Input p Z) (P : Port (Derive p) (Pair p) Z) :
    MeasNoRecord.applyPort (liftPort P) (tag y v)=tag y (MeasNoRecord.applyPort P v) := by
  ext ⟨⟨o,z⟩,db⟩
  have eq (j : Option (Pair p)) : Sequence.update (liftPort (p:=p) P) j = (Equiv.refl (Option (Pair p))).prodCongr (Sequence.update P j) := by
    cases j <;> rfl
  change (if ((Sequence.update (liftPort (p:=p) P) (db (P.address z))).symm (o,z)).1=some y then
      v (((Sequence.update (liftPort (p:=p) P) (db (P.address z))).symm (o,z)).2,db) else 0) = _
  rw [eq];rfl

private theorem measure_tag (y : Pair p) (v : Figure5ExtractReply.Input p Z) (l : Z→Z)
    (o : Option (Pair p)) (i : Z) :
    Measured.visible (fun (w : Work p Z) => (none,l w.2)) (tag y v) (o,i) =
      if o=none then tag y (Measured.visible l v i) else 0 := by
  ext ⟨⟨j,z⟩,db⟩
  cases o <;> by_cases e : j=some y <;> by_cases lz : l z=i <;> simp_all [Measured.visible,tag]

private theorem run_on_zero {X W : Type} [LinearOrder X] [Fintype X] [Fintype W]
    (mode : Measured.Mode) (pr : Ietf.Primitives) (t : Measured.Tree p X W) :
    Measured.run mode pr t 0=0 := by
  have e := Measured.run_bounds mode pr t 0
  rw [norm_zero,zero_pow (by decide : 2≠0)] at e
  exact le_antisymm e.2 e.1

/-- Terminal answers, all public queries, and subsequent classically
adaptive observations are independent of the retained challenge answer. -/
private theorem post_aux (mode : Measured.Mode) (pr : Ietf.Primitives) (u : Setup p) (b : Bool) (w : Z)
    (ch : Cipher p) {i : Bool} (t : Program p Z i) (h : i=false) (y : Pair p) (v : Figure5ExtractReply.Input p Z) :
    Measured.run mode pr (lower pr u b w t (some ch)) (tag y v) =
      Measured.run mode pr (bareAux u ch t h) v := by
  induction t generalizing v with
  | done E =>
    simp only [lower,bareAux,Measured.run]
    have e := Figure5ExtractSchedule.tag_mass E y v
    unfold QROM.acceptMass at e ⊢
    apply e.trans
    apply Finset.sum_congr _ (fun _ _=>rfl)
    ext i; simp
  | gate U t ih | g1 U t ih | finalHash U t ih =>
    simp only [lower,bareAux,Measured.run,compute_tag];exact ih h _
  | g2 P t ih =>
    simp only [lower,bareAux,Measured.run]
    change Measured.run mode pr _ (MeasNoRecord.applyPort (liftPort P) (tag y v))=_
    rw [query_tag];exact ih h _
  | observe l t ih =>
    simp only [lower,bareAux,Measured.run,Fintype.sum_prod_type,measure_tag,Fintype.sum_option,
      reduceCtorEq,if_true,if_false,run_on_zero,Finset.sum_const_zero,add_zero]
    apply Finset.sum_congr rfl;intro i _;exact ih i h _
  | decap ct t ih =>
    simp only [lower,bareAux]
    split
    · exact ih none h _
    · simp only [Measured.run,Figure5ExtractSchedule.branch_tag]
      apply Finset.sum_congr rfl;intro o _;exact ih (some o.2) h _
  | challenge => contradiction

theorem post_tag (mode : Measured.Mode) (pr : Ietf.Primitives) (u : Setup p) (b : Bool) (w : Z)
    (ch : Cipher p) (t : Program p Z false) (y : Pair p) (v : Figure5ExtractReply.Input p Z) :
    Measured.run mode pr (lower pr u b w t (some ch)) (tag y v) =
      Measured.run mode pr (bareLower u ch t) v := post_aux mode pr u b w ch t rfl y v

end
end Frodo.Security.Figure5MeasuredCCA
