import SecurityProofs.Quantum.Figure5.ExtractMonitor
import SecurityProofs.Quantum.ClassicalDecapCoupling

/-! Adaptive reference queries with projective first-hit monitoring. Classical
outcomes are retained as separate unnormalized branches. -/
namespace Frodo.Security.QuantumAdaptiveLoose
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {I O : Type} [Fintype I]

structure Move (I : Type) [Fintype I] where
  act : State I → State I
  norm : ∀ v, ‖act v‖ = ‖v‖
  sub : ∀ v w, act (v-w) = act v-act w

def Move.ofUnitary (U : Unitary I) : Move I := ⟨U,U.norm_map,U.map_sub⟩

structure Instrument (I O : Type) [Fintype I] [Fintype O] where
  out : State I → O → State I
  total : ∀ v, ∑ o, ‖out v o‖^2 = ‖v‖^2
  sub : ∀ v w o, out (v-w) o = out v o-out w o

inductive Tree (p : Profile) (I : Type) [Fintype I] : Type 1 where
  | done (E : Finset I)
  | gate (U : Move I) (t : Tree p I)
  | split {O : Type} [Fintype O] (M : Instrument I O) (t : O → Tree p I)
  | ask (addr : I → Addr p) (H : Move I) (t : Tree p I)

def fits : Tree p I → ℕ → Prop
  | .done _,_ => True
  | .gate _ t,q => fits t q
  | @Tree.split _ _ _ _ _ _ t,q => ∀ o, fits (t o) q
  | .ask _ _ t,q => 0<q ∧ fits t (q-1)

def hit : Tree p I → Secrets p → State I → ℝ
  | .done _,_,_ => 0
  | .gate U t,k,v => hit t k (U.act v)
  | @Tree.split _ _ _ _ _ M t,k,v => ∑ o, hit (t o) k (M.out v o)
  | .ask a H t,k,v =>
    let S := Figure5ExtractMonitor.locus a k
    acceptMass S v + hit t k (H.act (keep S v))

def survivor : Tree p I → Secrets p → State I → ℝ
  | .done E,_,v => acceptMass E v
  | .gate U t,k,v => survivor t k (U.act v)
  | @Tree.split _ _ _ _ _ M t,k,v => ∑ o, survivor (t o) k (M.out v o)
  | .ask a H t,k,v => survivor t k (H.act (keep (Figure5ExtractMonitor.locus a k) v))

def Stable (score : State I → ℝ) := ∀ v w, |score v-score w| ≤ (‖v‖+‖w‖)*‖v-w‖

/-- Source continuation probabilities correspond to the reference outside
the monitored subspace on histories retaining the invariant P. -/
def Matches (k : Secrets p) (P : State I → Prop) : Tree p I → (State I → ℝ) → Prop
  | .done E,score => ∀ v, P v → score v=acceptMass E v
  | .gate U t,score => ∃ h, (∀ v, P v → score v=h (U.act v)) ∧
        (∀ v, P v → P (U.act v)) ∧ Matches k P t h
  | @Tree.split _ _ _ O _ M t,score => ∃ h : O → State I → ℝ, (∀ v, P v → score v=∑ o, h o (M.out v o)) ∧
        (∀ v o, P v → P (M.out v o)) ∧ ∀ o, Matches k P (t o) (h o)
  | .ask a H t,score =>
    let S := Figure5ExtractMonitor.locus a k
    ∃ h, Stable score ∧ (∀ v, P v → score (keep S v)=h (H.act (keep S v))) ∧
                        (∀ v, P v → P (H.act (keep S v))) ∧ Matches k P t h

theorem hit_bounds (t : Tree p I) (k : Secrets p) (v : State I) : 0≤hit t k v ∧ hit t k v≤‖v‖^2 := by
  induction t generalizing v with
  | done => exact ⟨le_rfl,sq_nonneg _⟩
  | gate U t ih => simpa only [hit,U.norm] using ih (U.act v)
  | split M t ih =>
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o _).1),(Finset.sum_le_sum fun o _ => (ih o _).2).trans_eq (M.total v)⟩
  | ask a H t ih =>
    refine ⟨add_nonneg (acceptMass_nonneg ..) (ih _).1,?_⟩
    apply (add_le_add_right (ih _).2 _).trans_eq
    rw [H.norm,mass_split]

open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree

private theorem split_gap [Fintype O] (M : Instrument I O) (v : State I) (q : ℕ) (x y z : O → ℝ)
    (hz : ∀ o,0≤z o) (h : ∀ o,|x o-y o|≤2*‖M.out v o‖*Real.sqrt ((q:ℝ)*z o)) :
    |(∑ o,x o)-∑ o,y o| ≤ 2*‖v‖*Real.sqrt ((q:ℝ)*∑ o,z o) := by
  apply (QuantumDecapInstrument.Measured.diff_sum ..).trans ((Finset.sum_le_sum fun i _ => h i).trans _)
  have cs := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun i => ‖M.out v i‖) (fun i => Real.sqrt ((q:ℝ)*z i))
  simp_rw [Real.sq_sqrt (mul_nonneg (Nat.cast_nonneg q) (hz _))] at cs
  rw [M.total,Real.sqrt_sq (norm_nonneg _),←Finset.mul_sum] at cs
  simpa only [mul_assoc,Finset.mul_sum] using (mul_le_mul_of_nonneg_left cs (by norm_num : (0:ℝ)≤2))

private theorem keep_norm (S : Finset I) (v : State I) : ‖keep S v‖ ≤ ‖v‖ := by
  have e := mass_split S v
  nlinarith [norm_nonneg v,norm_nonneg (keep S v),acceptMass_nonneg S v]

private theorem query_cs (n : ℕ) (h t : ℝ) (hh : 0≤h) (ht : 0≤t) :
    Real.sqrt h + Real.sqrt ((n:ℝ)*t) ≤ Real.sqrt (((n:ℝ)+1)*(h+t)) := by
  rw [Real.sqrt_mul (Nat.cast_nonneg _)]
  apply Real.le_sqrt_of_sq_le
  have e := sq_nonneg (Real.sqrt (n:ℝ)*Real.sqrt h-Real.sqrt t)
  nlinarith [Real.sq_sqrt hh,Real.sq_sqrt ht,Real.sq_sqrt (Nat.cast_nonneg (α:=ℝ) n),
    mul_pow (Real.sqrt (n:ℝ)) (Real.sqrt h) 2,
    mul_pow (Real.sqrt (n:ℝ)) (Real.sqrt t) 2]

theorem comparison (k : Secrets p) (P : State I→Prop) (t : Tree p I) (score : State I→ℝ)
    (coupled : Matches k P t score) (q : ℕ) (cap : fits t q) (v : State I) (hv : P v) :
    |score v-survivor t k v| ≤ 2*‖v‖*Real.sqrt ((q:ℝ)*hit t k v) := by
  induction t generalizing score v q with
  | done E => simp [survivor,coupled v hv,hit]
  | gate U t ih =>
    obtain ⟨h,eq,inv,match'⟩ := coupled
    simpa only [eq v hv,survivor,hit,U.norm] using ih h match' q cap (U.act v) (inv v hv)
  | split M t ih =>
    obtain ⟨h,eq,inv,match'⟩ := coupled
    rw [eq v hv]
    exact split_gap M v q _ _ _ (fun o => (hit_bounds ..).1)
      (fun o => ih o (h o) (match' o) q (cap o) (M.out v o) (inv v o hv))
  | ask a H t ih =>
    obtain ⟨h,st,eq,inv,match'⟩ := coupled
    cases q with
    | zero => exact False.elim (Nat.not_lt_zero _ cap.1)
    | succ n =>
      let S := Figure5ExtractMonitor.locus a k
      let w := H.act (keep S v)
      have move := st v (keep S v)
      have normDrop : ‖v-keep S v‖=Real.sqrt (acceptMass S v) := by rw [←removed_sq,Real.sqrt_sq (norm_nonneg _)]
      rw [normDrop,eq v hv] at move
      have hkeep : ‖w‖≤‖v‖ := (H.norm _).le.trans (keep_norm ..)
      have d := (abs_sub_le (score v) (h w) (survivor t k w)).trans
        (add_le_add move (ih h match' n cap.2 w (inv v hv)))
      have cs := query_cs n _ _ (acceptMass_nonneg S v) (hit_bounds t k w).1
      change _ ≤ 2*‖v‖*Real.sqrt (((n+1:ℕ):ℝ)*(acceptMass S v+hit t k w))
      rw [Nat.cast_add,Nat.cast_one]
      apply d.trans
      calc
        _ ≤ 2*‖v‖*(Real.sqrt (acceptMass S v)+Real.sqrt ((n:ℝ)*hit t k w)) := by
          rw [mul_add]; apply add_le_add
          · apply mul_le_mul_of_nonneg_right _ (Real.sqrt_nonneg _); linarith [keep_norm S v]
          · gcongr
        _ ≤ _ := mul_le_mul_of_nonneg_left cs (by positivity)

end
end Frodo.Security.QuantumAdaptiveLoose
