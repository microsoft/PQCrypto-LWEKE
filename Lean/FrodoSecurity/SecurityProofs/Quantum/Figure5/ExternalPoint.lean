import SecurityProofs.Quantum.Figure5.ExternalTrace

/-! Pointwise external-only comparison. The distance to an unnormalized
no-hit execution is charged exactly once per external query. -/
namespace Frodo.Security.Figure5External
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractReply (Work Reg mode block Ket)
open Figure5ExtractSchedule (Instruction Schedule publicReads)
open Figure5ExtractAvoid (Vacant Supported)
open QuantumPuncture QROM QuantumChallengeCell
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqPoint (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 350000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private theorem miss_vac (a : Derive p) (k : Field p) (c : Context p) (v : Ket p Z) (vh : Vacant a v) :
    Vacant a (H c (keep (Figure5ExtractMonitor.locus addr (a.2.1,k)) v)) := by
  let S := Figure5ExtractMonitor.locus (addr (W:=Work p Z × Bool)) (a.2.1,k)
  apply Figure5ExtractAvoid.query_vac
  · intro i db occ
    by_cases h : (i,db) ∈ S
    · simp only [keep,WithLp.equiv_symm_apply,PiLp.toLp_apply,show (i,db) ∈ Figure5ExtractMonitor.locus addr (a.2.1,k) from h,if_true]
    · simp only [keep,WithLp.equiv_symm_apply,PiLp.toLp_apply,show (i,db) ∉ Figure5ExtractMonitor.locus addr (a.2.1,k) from h,if_false,vh i db occ]
  · intro i off db
    have aeq : i.1 = Sum.inr (Sum.inl a) := not_not.mp off
    apply if_pos
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_univ _,?_⟩
    change Figure5QuantumMonitor.marksAddress i.1 (a.2.1,k)
    rw [aeq]; rfl

private theorem visible_vac (a : Derive p) (U : Unitary (Reg p Z)) (v : Ket p Z) (vh : Vacant a v) :
    Vacant a (byDatabase (fun _ => U) v) := by
  intro i db occ
  rw [byDatabase_apply]
  have zero : (WithLp.equiv 2 _).symm (fun j => v (j,db))=(0 : State (Reg p Z)) := by ext j;exact vh _ _ occ
  rw [zero,map_zero];rfl

private theorem dist_branch (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (m : Field p)
    (s : Salt p) (y : Pair p) (z fb : Field p) (t : List (Instruction p Z)) (v : Ket p Z) :
    let a : Derive p := (g pk,m,s)
    let ch : Cipher p := ((pke p pr).encrypt pk m y.1,s)
    let ref : Context p := ⟨pr,pk,g,f,fb,ch⟩
    let f' := Function.update f (ch.1,s,y.2) z
    let L := Figure5ExtractMonitor.locus addr (m,y.2)
    Vacant a v → ready ref L t v →
      dist (Figure5ExtractSchedule.run pr pk g f' fb ch t (frame a y v)) (frame a y (survive ref L t v)) ≤
        ((weights ref L t v).map Real.sqrt).sum := by
  intro a ch ctx f' L
  let alt := {ctx with f:=f'}
  induction t generalizing v with
  | nil => simp [Figure5ExtractSchedule.run,survive,weights]
  | cons i t ih =>
    intro va hygiene
    cases i with
    | gate U =>
      have eq := gate_frame pr pk a y (.visible U) v
      change dist (Figure5ExtractSchedule.run pr pk g f' fb ch t (byDatabase (fun _ => U) (frame a y v))) _ ≤ _
      rw [show byDatabase (fun _ => U) (frame a y v) = frame a y (byDatabase (fun _ => U) v) from eq]
      exact ih _ (visible_vac a U v va) hygiene
    | decap target =>
      have bound := Figure5ExtractMacro.untouched pr pk g f m s y fb z target v va hygiene.1
      change dist (Figure5ExtractSchedule.run pr pk g f' fb ch t (block pr pk g f' fb ch target (frame a y v))) _ ≤ _
      rw [bound.2]
      have nv : Vacant a (unit ctx (.decap target) v) := by simpa only [unit,blockGate_apply] using bound.1
      have e : unit ctx (.decap target) v = block pr pk g f fb ch target v := blockGate_apply ..
      exact e ▸ (ih _ nv hygiene.2)
    | ask =>
      let v' := H ctx (keep L v)
      have same : H alt (frame a y (keep L v)) = frame a y v' :=
        (Figure5ExtractFlag.access mode).off a y g f f' (fun u h => Function.update_of_ne
          (fun (e : u=(ch.1,s,y.2)) => h (congrArg (fun j : Final p => j.2.2) e)) _ _) v
      let execute := Figure5ExtractSchedule.run pr pk g f' fb ch t
      have tri := dist_triangle (execute (H alt (frame a y v))) (execute (H alt (frame a y (keep L v))))
        (frame a y (survive ctx L t v'))
      rw [show dist (execute (H alt (frame a y v))) (execute (H alt (frame a y (keep L v)))) = dist v (keep L v)
        from (run_dist alt t _ _).trans (((H alt).dist_map _ _).trans ((frame a y).dist_map _ _)),same] at tri
      have drop : dist v (keep L v)=Real.sqrt (acceptMass L v) := by
        rw [dist_eq_norm,←removed_sq,Real.sqrt_sq (norm_nonneg _)]
      rw [drop] at tri
      exact tri.trans (add_le_add_right (ih v' (miss_vac a y.2 ctx v va) hygiene) _)

open private Figure5ExtractPoint.accept_frame from SecurityProofs.Quantum.Figure5.ExtractPoint
private theorem norm_run (ctx : Context p) (t : List (Instruction p Z)) (v : Ket p Z) :
    ‖Figure5ExtractSchedule.run ctx.pr ctx.pk ctx.g ctx.f ctx.fb ctx.ch t v‖=‖v‖ := by
  induction t generalizing v with
  | nil => rfl
  | cons i t ih => rw [run_cons ctx,ih,LinearIsometryEquiv.norm_map]

theorem point (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (m : Field p) (s : Salt p)
    (y : Pair p) (z fb : Field p) (C : Schedule p Z) :
    let a : Derive p := (g pk,m,s)
    let ch : Cipher p := ((pke p pr).encrypt pk m y.1,s)
    let ctx : Context p := ⟨pr,pk,g,f,fb,ch⟩
    let ft := Function.update f (ch.1,s,y.2) z
    let input : Ket p Z := emptyInit C.input
    let L := Figure5ExtractMonitor.locus addr (m,y.2)
    ready ctx L C.instructions input →
    |Figure5ExtractSchedule.score pr pk g ft fb ch C (conditioned a y C.input) -
      Figure5ExtractSchedule.score pr pk g f fb ch C (conditioned a y C.input)| ≤
      2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) + 2*Real.sqrt ((publicReads C.instructions:ℝ)*
        Figure5ExtractMonitor.hit addr (layers ctx (.refl ℂ _) C.instructions) (H ctx) input m y.2) := by
  intro a ch ctx ft input L hy
  let r := fun (f' : F p) => Figure5ExtractSchedule.run pr pk g f' fb ch C.instructions
  let u := conditioned a y C.input
  let w := frame a y input
  have vac : Vacant a input := by
    intro i db occ; apply if_neg; intro e; exact occ (by rw [e])
  have branch (f' : F p) (z' : Field p) (h : Function.update f (ch.1,s,y.2) z'=f') :
      dist (r f' w) (frame a y (survive ctx L C.instructions input)) ≤
        Real.sqrt ((publicReads C.instructions:ℝ)*Figure5ExtractMonitor.hit addr (layers ctx (.refl ℂ _) C.instructions) (H ctx) input m y.2) := by
    have e := dist_branch pr pk g f m s y z' fb C.instructions input vac hy
    rw [h] at e
    exact e.trans (weights_cs ctx m y.2 C.instructions input)
  have x := branch ft z rfl
  have zself : Function.update f (ch.1,s,y.2) (f (ch.1,s,y.2))=f := Function.update_eq_self .. 
  have y' := branch f _ zself
  have uni (f' : F p) : ‖r f' u‖=1 := (norm_run {ctx with f:=f'} C.instructions u).trans (conditioned_unit a y _ C.unit)
  have move (f' : F p) : dist (r f' u) (r f' w) ≤ Real.sqrt (2/(Fintype.card (Pair p):ℝ)) := by
    rw [show dist (r f' u) (r f' w)=dist u w from run_dist {ctx with f:=f'} C.instructions u w,dist_eq_norm]
    exact conditioned_close a y _ C.unit
  have acc := QuantumHybrid.acceptMass_diff_le (Figure5ExtractPoint.visibleEvent C.accept) (r ft u) (r f u) (uni ft) (uni f)
  rw [←dist_eq_norm] at acc
  have a₁ := dist_triangle (r ft u) (r ft w) (r f u)
  have a₂ := dist_triangle (r ft w) (frame a y (survive ctx L C.instructions input)) (r f u)
  have a₃ := dist_triangle (frame a y (survive ctx L C.instructions input)) (r f w) (r f u)
  rw [dist_comm (frame a y (survive ctx L C.instructions input)) (r f w),dist_comm (r f w) (r f u)] at a₃
  exact acc.trans (by linarith [move f,move ft])

end
end Frodo.Security.Figure5External
