import SecurityProofs.Quantum.ClassicalDecapTree

/-! The real, unrecorded Figure 5 instrument on a shared quantum table. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence QROM
open Measured (Tree visible)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
set_option maxRecDepth 6000

def reply (pr : Ietf.Primitives) (r : Request p X) (k : Field p) (v : Ket X (G2Answer p) Z) :
    Ket X (G2Answer p) Z := (WithLp.equiv 2 _).symm fun a => if k=realReply pr r a.2 then v a else 0

theorem reply_total (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    ∑ k, ‖reply pr r k v‖^2=‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X (G2Answer p) => ℂ)]
  rw [Finset.sum_comm]; simp [reply,apply_ite]

theorem reply_sub (pr : Ietf.Primitives) (r : Request p X) (k : Field p) (u v : Ket X (G2Answer p) Z) :
    reply pr r k (u-v)=reply pr r k u-reply pr r k v := by
  ext a; by_cases h : k=realReply pr r a.2 <;> simp [reply,h]

def run (pr : Ietf.Primitives) (win : Bool) : Tree p X Z → Ket X (G2Answer p) Z → ℝ
  | .done e,v => acceptMass (if win then e else eᶜ) v
  | .gate U t,v => run pr win t (compute U v)
  | .read P t,v => run pr win t (Sequence.query P v)
  | .observe l t,v => ∑ o, run pr win (t o) (visible l v o)
  | .decap r t,v => ∑ k, run pr win (t k) (reply pr r k v)

/-- Upper bound on actual shared-table reads along each path, including
the secret-address read used to implement each real decapsulation. -/
def queries : Tree p X Z → ℕ → Prop
  | .done _,_ => True
  | .gate _ t,n => queries t n
  | .read _ t,n => 0<n ∧ queries t (n-1)
  | .observe _ t,n => ∀ o, queries (t o) n
  | .decap _ t,n => 0<n ∧ ∀ k, queries (t k) (n-1)

/-- The adversary's final observation is independent of the oracle database. -/
def visibleEnds : Tree p X Z → Prop
  | .done e => ∃ V : Finset Z, e=V ×ˢ Finset.univ
  | .gate _ t | .read _ t => visibleEnds t
  | .observe _ t => ∀ o, visibleEnds (t o)
  | .decap _ t => ∀ k, visibleEnds (t k)

theorem conserve (pr : Ietf.Primitives) (t : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    run pr true t v+run pr false t v=‖v‖^2 := by
  induction t generalizing v with
  | done e => simp only [run,if_true,Bool.false_eq_true,if_false,acceptMass,Finset.sum_add_sum_compl,PiLp.norm_sq_eq_of_L2]
  | gate U t ih => exact (ih _).trans (congrArg (·^2) (compute_norm U _))
  | read P t ih => exact (ih _).trans (congrArg (·^2) ((Sequence.query P).norm_map _))
  | observe l t ih => simp only [run,←Finset.sum_add_distrib,ih,Measured.visible_total]
  | decap r t ih => simp only [run,←Finset.sum_add_distrib,ih,reply_total]

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
