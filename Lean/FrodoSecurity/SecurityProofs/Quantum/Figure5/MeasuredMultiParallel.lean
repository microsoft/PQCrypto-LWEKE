import SecurityProofs.Quantum.Figure5.MeasuredMultiComparison
import SecurityProofs.Quantum.MeasuredParallel

/-! Give the adaptive multi-user measured Figure 5 source a parallel public
interface. A layer is one programmed batch of tagged queries; the classical
challenger cannot intervene between its lanes. We use serialization only for
exact evaluation and for the decapsulation comparison's physical read count.
The program keeps its original parallel depth for a subsequent monitor. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open Figure5Expansion hiding Table
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 750000
variable {p : Profile} {W : Type} [Fintype W] {n u cap : ℕ}

abbrev Work (p : Profile) (W : Type) (n : ℕ) := QuantumMeasuredParallel.Workspace p W n
abbrev Layer (p : Profile) (W : Type) [Fintype W] (n : ℕ) := QuantumMeasuredParallel.Layer p W n
abbrev Seq (p : Profile) (W : Type) [Fintype W] (n u : ℕ) := Figure5MeasuredMulti.Program p (Work p W n) u

inductive Program (p : Profile) (W : Type) [Fintype W] (n u : ℕ) where
  | done (e : Finset (Work p W n))
  | abort
  | gate (U : Unitary (Work p W n)) (t : Program p W n u)
  | layer (s : Layer p W n) (t : Program p W n u)
  | observe (f : Work p W n → Work p W n) (t : Work p W n → Program p W n u)
  | challenge (j : Fin u) (t : Figure5MeasuredCCA.Cipher p × Field p → Program p W n u)
  | decap (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) (t : Option (Field p) → Program p W n u)

/-- Depth, total active lanes, and attempted classical decapsulations are
separate per-path budgets. Over-cap challenge paths are harmlessly included. -/
def Fits : Program p W n u → ℕ → ℕ → ℕ → Prop
  | .done _,_,_,_ | .abort,_,_,_ => True
  | .gate _ t,D,Q,d => Fits t D Q d
  | .layer s t,D,Q,d => 0 < D ∧ s.active.card ≤ Q ∧ Fits t (D-1) (Q-s.active.card) d
  | .observe _ t,D,Q,d | .challenge _ t,D,Q,d => ∀ o, Fits (t o) D Q d
  | .decap _ _ t,D,Q,d => 0 < d ∧ ∀ o, Fits (t o) D Q (d-1)

open private QuantumMeasuredParallel.g1 QuantumMeasuredParallel.g2 QuantumMeasuredParallel.finalHash
  QuantumMeasuredParallel.join_query from SecurityProofs.Quantum.MeasuredParallel

private def lane (j : Fin n) (t : Seq p W n u) : Seq p W n u :=
  .g1 (QuantumMeasuredParallel.g1 j) (.g2 (QuantumMeasuredParallel.g2 j)
    (.finalHash (QuantumMeasuredParallel.finalHash j) t))

private def lanes : List (Fin n) → Seq p W n u → Seq p W n u
  | [],t => t
  | j::rest,t => lane j (lanes rest t)

/-- Decompose each tagged lane into typed ports. This does not imply that
executing the source adversary is charged three layers per public layer. -/
def compile : Program p W n u → Seq p W n u
  | .done E => .done E
  | .abort => .abort
  | .gate U t => .gate U (compile t)
  | .layer s t => .gate s.prepare (lanes s.active.toList (compile t))
  | .observe L t => .observe L (fun o => compile (t o))
  | .challenge j t => .challenge j (fun e => compile (t e))
  | .decap j ct t => .decap j ct (fun k => compile (t k))

private theorem lanes_fits (js : List (Fin n)) (t : Seq p W n u) (g f d : ℕ)
    (ok : fitsPublic t g f d) : fitsPublic (lanes js t) (g+2*js.length) (f+js.length) d := by
  induction js with
  | nil => simpa [lanes] using ok
  | cons j js ih =>
    have h : fitsPublic (lane j (lanes js t)) (g+2*js.length+2) (f+js.length+1) d := by
      simp [lane,fitsPublic,ih]
    simpa [lanes,Nat.mul_add,Nat.add_assoc] using h

theorem compile_fits (t : Program p W n u) (D Q d : ℕ) (ok : Fits t D Q d) :
    fitsPublic (compile t) (2*Q) Q d := by
  induction t generalizing D Q d with
  | done | abort => trivial
  | gate U t ih => exact ih D Q d ok
  | layer s t ih =>
    obtain ⟨hd,hq,ht⟩ := ok
    have h := lanes_fits s.active.toList (compile t) _ _ d (ih (D-1) (Q-s.active.card) d ht)
    rw [Finset.length_toList, ← Nat.mul_add, Nat.sub_add_cancel hq] at h
    exact h
  | observe _ _ ih | challenge _ _ ih => exact fun o => ih o D Q d (ok o)
  | decap _ _ _ ih => exact ⟨ok.1,fun o => ih o D Q (d-1) (ok.2 o)⟩

private theorem lanes_direct (pr : Ietf.Primitives) (cfg : Config p u cap)
    (real : Bool) (h : G₂ p) (js : List (Fin n)) (nd : js.Nodup) (t : Seq p W n u)
    (hist : History p u cap) (v : State (Work p W n)) :
    direct pr cfg real h (lanes js t) hist v = direct pr cfg real h t hist
      (QuantumParallel.query js.toFinset (oracle p cfg.g h cfg.f) v) := by
  induction js generalizing v with
  | nil =>
    have same : QuantumParallel.query (∅ : Finset (Fin n)) (oracle p cfg.g h cfg.f) v=v := by
      ext ⟨x,y,w⟩; change v (x,QuantumParallel.answers ∅ (oracle p cfg.g h cfg.f) x y,w) = _
      apply congrArg (fun r => v (x,r,w)); funext i; simp [QuantumParallel.answers]
    simpa only [lanes,List.toFinset_nil,same]
  | cons j js ih =>
    simp only [lanes,lane,direct,QuantumMeasuredParallel.lane_state]
    rw [ih nd.of_cons,List.toFinset_cons,QuantumMeasuredParallel.join_query]
    simpa using (List.nodup_cons.mp nd).1

/-- Evaluation directly in the batched interface, including the authentic
challenge and decapsulation replies from the very same ordinary tables. -/
def batched (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (h : G₂ p) :
    Program p W n u → History p u cap → State (Work p W n) → ℝ
  | .done E,_,v => QROM.acceptMass E v
  | .abort,_,_ => 0
  | .gate U t,hist,v => batched pr cfg real h t hist (U v)
  | .layer s t,hist,v => batched pr cfg real h t hist
      (QuantumParallel.query s.active (oracle p cfg.g h cfg.f) (s.prepare v))
  | .observe L t,hist,v => ∑ o, batched pr cfg real h (t o) hist
      (QuantumDecapInstrument.MeasNoRecord.project L v o)
  | .challenge j t,hist,v =>
    if room : (hist.entries j).length < cap then
      let e := challengeReply pr (cfg.slot j ⟨(hist.entries j).length,room⟩) real h
      batched pr cfg real h (t e) (hist.record j e.1 room) v
    else 0
  | .decap j ct t,hist,v =>
    if ct ∈ hist.entries j then batched pr cfg real h (t none) hist v
    else batched pr cfg real h
      (t (some (Figure5ChallengeFirstNoF.dec pr (cfg.keys j) cfg.g h cfg.f ct))) hist v

theorem compile_direct (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (h : G₂ p)
    (t : Program p W n u) (hist : History p u cap) (v : State (Work p W n)) :
    direct pr cfg real h (compile t) hist v = batched pr cfg real h t hist v := by
  induction t generalizing hist v with
  | done | abort => rfl
  | gate _ _ ih => exact ih _ _
  | layer s t ih =>
    rw [compile,direct,lanes_direct _ _ _ _ _ s.active.nodup_toList,Finset.toList_toFinset,batched]
    exact ih _ _
  | observe _ _ ih => simp only [compile,direct,batched,ih]
  | challenge _ _ ih => simp only [compile,direct,batched,ih]
  | decap _ _ _ ih => simp only [compile,direct,batched,ih]

structure Strategy (p : Profile) (W : Type) [Fintype W] (n u : ℕ) where
  initial : (Fin u → Pub p) → State (Work p W n)
  unit : ∀ pk, ‖initial pk‖ = 1
  play : (Fin u → Pub p) → Program p W n u

def compileStrategy (A : Strategy p W n u) : Figure5MeasuredMulti.Strategy p (Work p W n) u :=
  ⟨A.initial,A.unit,fun pk => compile (A.play pk)⟩

def source (base : Ietf.Primitives) (A : Strategy p W n u) (cap : ℕ) (real : Bool) : ℝ :=
  mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
    mean (tableLaw p) fun T => mean (flat (Raw p)) fun raw =>
      let pr := primitives p base T
      let v := restrictions p raw
      let cfg := generate pr coins tape v.1 v.2.2
      batched pr cfg real v.2.1 (A.play cfg.pubs) Hist.empty (A.initial cfg.pubs)

theorem source_eq (base : Ietf.Primitives) (A : Strategy p W n u) (cap : ℕ) (real : Bool) :
    source base A cap real = sourceGame base (compileStrategy A) cap real := by
  unfold source sourceGame compileStrategy
  apply congrArg (mean (flat (Fin u → KeyCoins p))); funext coins
  apply congrArg (mean (flat (Tape p u cap))); funext tape
  apply congrArg (mean (tableLaw p)); funext T
  apply congrArg (mean (flat (Raw p))); funext raw
  exact (compile_direct _ _ _ _ _ _ _).symm

/-- Real decapsulation is replaced once for the parallel source; the active
lane count controls the internal reads. This stops at the shared simulated
experiment, not a depth-sensitive security bound on that experiment. -/
theorem source_cca_bound_by_joint_sim [LinearOrder (Derive p)] (base : Ietf.Primitives)
    (A : Strategy p W n u) (cap D Q d : ℕ) (ok : ∀ pk, Fits (A.play pk) D Q d)
    (w : Work p W n) :
    |source base A cap true - source base A cap false| ≤
      |simulatedGame base (compileStrategy A) cap true w - simulatedGame base (compileStrategy A) cap false w| +
      2 * QuantumDecapInstrument.MeasuredComparison.jointBranchLoss p u (2*Q+Q+u*cap) d := by
  let b : QROM.Budget := ⟨u,cap,2*Q,Q,d,D,0,0,0,⟨1,by decide⟩,0⟩
  have fit : boundedStrategy (compileStrategy A) b := fun pk => compile_fits (A.play pk) D Q d (ok pk)
  rw [source_eq,source_eq]
  exact Figure5MeasuredMulti.source_cca_bound_by_joint_sim base (compileStrategy A) cap b fit w

end
end Frodo.Security.Figure5MeasuredMulti.Parallel
