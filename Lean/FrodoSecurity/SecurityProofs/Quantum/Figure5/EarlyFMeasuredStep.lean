import SecurityProofs.Quantum.Figure5.MeasuredReply
import SecurityProofs.Quantum.EarlyF
import SecurityProofs.Quantum.ClassicalDecapCoupling

/-! The price of reprogramming F before an independently planted challenge.
A public coherent read has one final-hash address per basis index. The
simulator's classical reply also has one, even when its private extraction
and its reread are in a state entangled with the source workspace. -/
namespace Frodo.Security.Figure5MeasuredCCA.PreHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MixtureSecurity QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) orderEqCell (p : Profile) [l : LinearOrder (Derive p)] : DecidableEq (Derive p) := l.toDecidableEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 1800000
open private QuantumEarlyF.one from SecurityProofs.Quantum.EarlyF
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def tag (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (t : Option (Derive p))
    (db : DB (Derive p) (Pair p)) : Field p := t.elim u.fallback fun x =>
  (db x).elim u.fallback fun y => if y∈targetFiber pr (request u ct) x then y.2 else u.fallback

theorem key_value (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (t : Option (Derive p))
    (db : DB (Derive p) (Pair p)) (f : F p) :
    Measured.key .sim pr (request {u with f:=f} ct) t db = f (ct.1,ct.2,tag pr u ct t db) := by
  cases t with
  | none => exact raw_at f (ct.1,ct.2,u.fallback)
  | some x =>
    cases h : db x with
    | none => simpa only [Measured.key,simulatedReply,Option.elim_some,h,replyAt,tag,Option.elim_none] using!
        (raw_at f (ct.1,ct.2,u.fallback))
    | some y =>
      simp only [Measured.key,simulatedReply,Option.elim_some,h,replyAt,tag]
      change (if y∈targetFiber pr (request u ct) x then _ else _) = f (ct.1,ct.2,if y∈targetFiber pr (request u ct) x then y.2 else u.fallback)
      split
      · exact raw_at f (ct.1,ct.2,y.2)
      · exact raw_at f (ct.1,ct.2,u.fallback)

private theorem indicators {K : Type} [Fintype K] [DecidableEq K] (a b : K) (v : ℂ) :
    (∑ i : K, ‖(if i=a then v else 0)-(if i=b then v else 0)‖^2) =
      if a=b then 0 else 2*‖v‖^2 := by
  classical
  by_cases eq : a=b
  · subst b; simp
  · have coord (i : K) : ‖(if i=a then v else 0)-(if i=b then v else 0)‖^2 =
        (if i=a then ‖v‖^2 else 0)+(if i=b then ‖v‖^2 else 0) := by
      by_cases xa : i=a <;> by_cases xb : i=b <;> simp_all
    simp [coord,eq,Finset.sum_add_distrib,two_mul]

/-- Total squared change when a hidden tag can alter exactly one label per
basis element. The sum includes every emitted classical output. -/
private theorem relabel {I K L : Type} [Fintype I] [Fintype K] [Fintype L] [DecidableEq L] (site : I → K)
    (old : I → L) (new : K → I → L) (off : ∀ k i, site i≠k → new k i=old i) (v : I → ℂ) :
    (∑ k, ∑ j : L, ∑ i, ‖(if j=new k i then v i else 0)-(if j=old i then v i else 0)‖^2) ≤ 2*∑ i, ‖v i‖^2 := by
  classical
  simp_rw [Finset.sum_comm (s:=Finset.univ (α:=L)) (t:=Finset.univ (α:=I)),indicators]
  rw [Finset.sum_comm,Finset.mul_sum]
  apply Finset.sum_le_sum; intro i _
  calc
    _ ≤ ∑ k : K, if k=site i then 2*‖v i‖^2 else 0 := by
      apply Finset.sum_le_sum; intro k _
      by_cases e : k=site i
      · rw [if_pos e]; split <;> first | positivity | exact le_rfl
      · rw [if_neg e,off _ _ (Ne.symm e),if_pos rfl]
    _ = _ := by simp

abbrev In (p : Profile) (Z : Type) [Fintype Z] := Ket (Derive p) (Pair p) Z
abbrev Outcomes (p : Profile) := Option (Derive p) × Field p

theorem decap_energy (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (fs : Field p → F p)
    (off : ∀ k (a : Final p), a.2.2 ≠ k → fs k a=u.f a) (v : In p Z) :
    (∑ k, ∑ o : Outcomes p,
      ‖Measured.branch .sim pr (request {u with f:=fs k} ct) v o.1 o.2 -
        Measured.branch .sim pr (request u ct) v o.1 o.2‖^2) ≤ 2*‖v‖^2 := by
  let w := fun t => Measured.projected pr (request u ct) v t
  have one (t : Option (Derive p)) :
      (∑ k, ∑ j, ‖Measured.branch .sim pr (request {u with f:=fs k} ct) v t j -
        Measured.branch .sim pr (request u ct) v t j‖^2) ≤ 2*‖w t‖^2 := by
    let addr := fun i : Z × DB (Derive p) (Pair p) => (ct.1,ct.2,tag pr u ct t i.2)
    have h := relabel (K:=Field p) (L:=Field p) (I:=Z × DB (Derive p) (Pair p)) (fun i => (addr i).2.2) (fun i => u.f (addr i)) (fun k i => fs k (addr i))
      (fun k i => off k (addr i)) (fun i => w t i)
    have br (f : F p) (j : Field p) (i : Z × DB (Derive p) (Pair p)) :
        Measured.branch .sim pr (request {u with f:=f} ct) v t j i =
        if j=f (addr i) then w t i else 0 := by
      change (if j=Measured.key .sim pr (request {u with f:=f} ct) t i.2 then w t i else 0) = _
      rw [key_value pr u ct t i.2 f]
    have old (j : Field p) (i : Z × DB (Derive p) (Pair p)) :
        Measured.branch .sim pr (request u ct) v t j i =
        if j=u.f (addr i) then w t i else 0 := br u.f j i
    calc
      _ = ∑ k, ∑ j, ∑ i, ‖(if j=fs k (addr i) then w t i else 0)-(if j=u.f (addr i) then w t i else 0)‖^2 := by
        apply Finset.sum_congr rfl; intro k _
        apply Finset.sum_congr rfl; intro j _
        rw [PiLp.norm_sq_eq_of_L2]
        apply Finset.sum_congr rfl; intro i _
        change ‖Measured.branch .sim pr (request {u with f:=fs k} ct) v t j i - Measured.branch .sim pr (request u ct) v t j i‖^2 = _
        rw [br (fs k) j i,old]
      _ ≤ 2*∑ i : Z × DB (Derive p) (Pair p), ‖w t i‖^2 := h
      _ = _ := by
        congr 1
        exact (PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB (Derive p) (Pair p) => ℂ) (w t)).symm
  rw [←Measured.branch_total .sim pr (request u ct) v]
  simp only [Fintype.sum_prod_type,Measured.branch_sum_key,Finset.mul_sum]
  rw [Finset.sum_comm]; exact Finset.sum_le_sum fun t _ => one t

private def withDB (P : Port (Final p) (Field p) Z) :
    Port (Final p) (Field p) (Z × DB (Derive p) (Pair p)) :=
  ⟨fun i => P.address i.1,fun k => (P.write k).prodCongr (Equiv.refl _),fun k i => P.fixed k i.1⟩

theorem query_energy (u : Setup p) (fs : Field p → F p)
    (off : ∀ k (a : Final p), a.2.2 ≠ k → fs k a=u.f a)
    (P : Port (Final p) (Field p) Z) (v : In p Z) :
    (∑ k, ‖compute (fixedQuery P (fs k)) v - compute (fixedQuery P u.f) v‖^2) ≤ 4*‖v‖^2 := by
  let Q := withDB P
  have point (f : F p) : compute (fixedQuery P f) v=fixedQuery Q f v := by ext i; rfl
  simp_rw [point]
  rw [PiLp.norm_sq_eq_of_L2,Finset.mul_sum]
  calc
    _ ≤ ∑ k, 4*acceptMass (QuantumEarlyF.site (fun a : Final p => a.2.2) Q k) v := by
      apply Finset.sum_le_sum; intro k _
      have h := QuantumEarlyF.one u.f (fs k) Q (fun a => a.2.2) k (off k) v
      rw [dist_eq_norm] at h
      nlinarith [sq_nonneg (‖fixedQuery Q (fs k) v-fixedQuery Q u.f v‖),
        mul_self_le_mul_self (norm_nonneg _) h,Real.sq_sqrt (acceptMass_nonneg (QuantumEarlyF.site (fun a : Final p => a.2.2) Q k) v)]
    _ = _ := by
      simp only [acceptMass,QuantumEarlyF.site,Finset.sum_filter,Finset.mul_sum,mul_ite,mul_zero]
      rw [Finset.sum_comm]; apply Finset.sum_congr rfl; intro i _; simp

end
end Frodo.Security.Figure5MeasuredCCA.PreHash
