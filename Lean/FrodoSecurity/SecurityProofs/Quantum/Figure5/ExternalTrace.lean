import SecurityProofs.Quantum.Figure5.ExtractMacro
import SecurityProofs.Quantum.Figure5.ExtractScheduleCPA

/-! Puncture only the adversary's tagged oracle instructions. The embedded
decapsulation response blocks remain in the reference gates between queries. -/
namespace Frodo.Security.Figure5External
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractReply (Work Reg mode block Ket)
open Figure5ExtractSchedule (Instruction Schedule publicReads)
open Figure5ExtractAvoid (Vacant Supported)
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 150000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
abbrev Wire (p : Profile) (Z : Type) := Basis p (Work p Z × Bool)

private def executeU {I : Type} [Fintype I] (H : Unitary I) : List (Unitary I) → Unitary I
  | [] => .refl ℂ _
  | u::t => (u.trans H).trans (executeU H t)
private theorem executeU_apply {I : Type} [Fintype I] (H : Unitary I) (us : List (Unitary I)) (v : State I) :
    executeU H us v=Figure5ExtractPoint.execute H us v := by
  induction us generalizing v with
  | nil => rfl
  | cons u t ih => exact ih _

def blockGate (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) : Unitary (Wire p Z) :=
  (executeU (Figure5ExtractFlag.query mode g f)
    ((Figure5ExtractReply.stages pr pk (g pk) fb ch target).map (prep pr pk (g pk) ch))).trans
      (prep pr pk (g pk) ch (Figure5ExtractReply.finish pk (g pk) ch target))

theorem blockGate_apply (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Ket p Z) : blockGate pr pk g f fb ch target v=block pr pk g f fb ch target v := by
  simp only [blockGate,LinearIsometryEquiv.trans_apply,executeU_apply,block]

structure Context (p : Profile) where
  pr : Ietf.Primitives
  pk : Pub p
  g : G₁ p
  f : F p
  fb : Field p
  ch : Cipher p

def H (c : Context p) : Unitary (Wire p Z) := Figure5ExtractFlag.query mode c.g c.f

def unit (c : Context p) : Instruction p Z → Unitary (Wire p Z)
  | .ask => H c
  | .gate U => byDatabase fun _ => U
  | .decap target => blockGate c.pr c.pk c.g c.f c.fb c.ch target

theorem run_cons (c : Context p) (i : Instruction p Z) (t : List (Instruction p Z)) (v : Ket p Z) :
    Figure5ExtractSchedule.run c.pr c.pk c.g c.f c.fb c.ch (i::t) v =
      Figure5ExtractSchedule.run c.pr c.pk c.g c.f c.fb c.ch t (unit c i v) := by
  cases i with
  | gate U => rfl
  | ask => rfl
  | decap target =>
    exact congrArg (Figure5ExtractSchedule.run c.pr c.pk c.g c.f c.fb c.ch t)
      (blockGate_apply c.pr c.pk c.g c.f c.fb c.ch target v).symm

theorem run_dist (c : Context p) (t : List (Instruction p Z)) (v w : Ket p Z) :
    dist (Figure5ExtractSchedule.run c.pr c.pk c.g c.f c.fb c.ch t v)
      (Figure5ExtractSchedule.run c.pr c.pk c.g c.f c.fb c.ch t w) = dist v w := by
  induction t generalizing v w with
  | nil => rfl
  | cons i t ih => rw [run_cons c,run_cons c,ih,LinearIsometryEquiv.dist_map]

def layers (c : Context p) (pending : Unitary (Wire p Z)) : List (Instruction p Z) → List (Unitary (Wire p Z))
  | [] => []
  | .ask::t => pending::layers c (.refl ℂ _) t
  | i::t => layers c (pending.trans (unit c i)) t

theorem layer_count (c : Context p) (pending : Unitary (Wire p Z)) (t : List (Instruction p Z)) :
    (layers c pending t).length=publicReads t := by
  induction t generalizing pending with
  | nil => rfl
  | cons i t ih => cases i <;> simp only [layers,publicReads,List.length_cons,ih]

def next (c : Context p) (S : Finset (Wire p Z)) : Instruction p Z → Ket p Z → Ket p Z
  | .ask,v => H c (keep S v)
  | i,v => unit c i v

def survive (c : Context p) (S : Finset (Wire p Z)) : List (Instruction p Z) → Ket p Z → Ket p Z
  | [], v => v
  | i::t,v => survive c S t (next c S i v)

def weights (c : Context p) (S : Finset (Wire p Z)) : List (Instruction p Z) → Ket p Z → List ℝ
  | [], _ => []
  | .ask::t,v => acceptMass S v :: weights c S t (next c S .ask v)
  | i::t,v => weights c S t (unit c i v)

/-- Fresh control wires are only required before each compiled decapsulation.
The predicate is evaluated on the actual unnormalized no-hit prefix. -/
def ready (c : Context p) (S : Finset (Wire p Z)) : List (Instruction p Z) → Ket p Z → Prop
  | [],_ => True
  | .decap target::t,v => Supported (Figure5ExtractMacro.initial c.pk) v ∧ ready c S t (unit c (.decap target) v)
  | i::t,v => ready c S t (next c S i v)

theorem weights_length (c : Context p) (S : Finset (Wire p Z)) (t : List (Instruction p Z)) (v : Ket p Z) :
    (weights c S t v).length=publicReads t := by
  induction t generalizing v with
  | nil => rfl
  | cons i t ih => cases i <;> simp only [weights,publicReads,List.length_cons,ih]

theorem weights_pos (c : Context p) (S : Finset (Wire p Z)) (t : List (Instruction p Z)) (v : Ket p Z)
    (x : ℝ) (h : x ∈ weights c S t v) : 0≤x := by
  induction t generalizing v with
  | nil => contradiction
  | cons i t ih =>
    cases i with
    | gate U => exact ih _ h
    | decap target => exact ih _ h
    | ask =>
      rcases List.mem_cons.mp h with rfl|h
      · exact acceptMass_nonneg ..
      · exact ih _ h

theorem weights_find (c : Context p) (m k : Field p) (t : List (Instruction p Z)) (v : Ket p Z)
    (pending : Unitary (Wire p Z)) :
    Figure5ExtractMonitor.hit addr (layers c pending t) (H c) v m k =
      (weights c (Figure5ExtractMonitor.locus addr (m,k)) t (pending v)).sum := by
  induction t generalizing pending v with
  | nil =>
    change (∑ j : Fin 0, firstHit [] v j) = 0
    exact Fin.sum_univ_zero _
  | cons i t ih =>
    cases i with
    | gate U => exact ih _ _
    | decap target => exact ih _ _
    | ask =>
      rw [layers,Figure5ExtractMonitor.hit,List.map_cons,find_cons,weights,List.sum_cons]
      exact congrArg (_+·) (ih _ (.refl ℂ _))

private theorem cs (xs : List ℝ) (pos : ∀ x∈xs,0≤x) :
    (xs.map Real.sqrt).sum ≤ Real.sqrt ((xs.length:ℝ)*xs.sum) := by
  have sumfn (s : List ℝ) : s.sum=∑ i : Fin s.length,s[i] := by
    induction s with
    | nil => simp
    | cons a t ih =>
      change _ = ∑ i : Fin (t.length+1), (a::t)[i]
      rw [List.sum_cons,ih,Fin.sum_univ_succ];rfl
  have h := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=fun _ : Fin xs.length => (1:ℝ))
    (g:=fun i => xs[i]) (fun _ => zero_le_one) (fun i => pos _ (List.getElem_mem i.isLt))
  simp only [Real.sqrt_one,one_mul,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,mul_one] at h
  rw [←Real.sqrt_mul (Nat.cast_nonneg xs.length),←sumfn] at h
  have mapped (ys : List ℝ) : (ys.map Real.sqrt).sum = ∑ i : Fin ys.length, Real.sqrt ys[i] := by
    induction ys with
    | nil => simp
    | cons a t ih =>
      change _ = ∑ i : Fin (t.length+1), Real.sqrt (a::t)[i]
      rw [List.map_cons,List.sum_cons,ih,Fin.sum_univ_succ];rfl
  rwa [←mapped] at h

theorem weights_cs (c : Context p) (m k : Field p) (t : List (Instruction p Z)) (v : Ket p Z) :
    ((weights c (Figure5ExtractMonitor.locus addr (m,k)) t v).map Real.sqrt).sum ≤
      Real.sqrt ((publicReads t:ℝ)*Figure5ExtractMonitor.hit addr (layers c (.refl ℂ _) t) (H c) v m k) := by
  rw [weights_find,←weights_length c (Figure5ExtractMonitor.locus addr (m,k)) t v]
  exact cs _ (weights_pos c _ t v)

end
end Frodo.Security.Figure5External
