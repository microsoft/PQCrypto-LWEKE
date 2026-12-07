import SecurityProofs.Quantum.Figure5.AdaptiveLooseMixture

/-! Resource counts of an arbitrary finite measured program. Each transcript
chooses one continuation. A common bound for a family takes the largest such
count over the keys and auxiliary contexts that index that family. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose.Context
open Frodo Figure5Profile Figure5QuantumCPA Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
variable {p : Profile} {E Z : Type} [Fintype E] [Fintype Z]

def fullCost : {b : Bool} → Program p Z b → ℕ
  | _,.done _ => 0
  | _,.gate _ t => fullCost t
  | _,.g1 _ t | _,.g2 _ t | _,.finalHash _ t => fullCost t + 1
  | _,.observe _ t => Finset.univ.sup fun o => fullCost (t o)
  | _,.decap _ t => (Finset.univ.sup fun o => fullCost (t o))+1
  | _,.challenge t => Finset.univ.sup fun c : Cipher p × Field p => fullCost (t c.1 c.2)

theorem fits_of_cost {b : Bool} (P : Program p Z b) (g f d : ℕ)
    (hg : fullCost P≤g) (hf : fullCost P≤f) (hd : fullCost P≤d) : fits P g f d := by
  induction P generalizing g f d with
  | done => trivial
  | gate _ _ ih => exact ih g f d hg hf hd
  | g1 _ _ ih | g2 _ _ ih =>
    simp only [fullCost] at hg hf hd
    exact ⟨by omega, ih (g-1) f d (by omega) (by omega) (by omega)⟩
  | finalHash _ _ ih =>
    simp only [fullCost] at hg hf hd
    exact ⟨by omega, ih g (f-1) d (by omega) (by omega) (by omega)⟩
  | observe _ t ih =>
    intro o
    have h := Finset.le_sup (f:=fun a => fullCost (t a)) (Finset.mem_univ o)
    exact ih o g f d (h.trans hg) (h.trans hf) (h.trans hd)
  | decap _ t ih =>
    simp only [fullCost] at hg hf hd
    refine ⟨by omega,?_⟩; intro o
    have h := Finset.le_sup (f:=fun a => fullCost (t a)) (Finset.mem_univ o)
    exact ih o g f (d-1) (by omega) (by omega) (by omega)
  | challenge t ih =>
    intro c k
    have h := Finset.le_sup (f:=fun a : Cipher p × Field p => fullCost (t a.1 a.2)) (Finset.mem_univ (c,k))
    exact ih c k g f d (h.trans hg) (h.trans hf) (h.trans hd)

def contextCost (p : Profile) (A : StrategyFamily p E Z) : ℕ :=
  Finset.univ.sup fun i : E × Table p × Pub p => fullCost ((A i.1 i.2.1).play i.2.2)

def contextBudget (p : Profile) (A : StrategyFamily p E Z) : QROM.Budget where
  users := 1
  challenges := 1
  q := contextCost p A
  qF := contextCost p A
  qD := contextCost p A
  depth := contextCost p A
  saltBits := 8*p.saltBytes
  lambda := 8*p.secBytes
  gamma := 8*p.seedSEBytes
  messages := ⟨Fintype.card (Field p),Fintype.card_pos⟩
  delta := table4 p

theorem contextBudget_cap (A : StrategyFamily p E Z) (e : E) (T : Table p) :
    boundedStrategy (A e T) (contextBudget p A) := by
  intro pk
  have h := Finset.le_sup (f:=fun i : E × Table p × Pub p => fullCost ((A i.1 i.2.1).play i.2.2))
    (Finset.mem_univ (e,T,pk))
  exact fits_of_cost _ _ _ _ h h h

end
end Frodo.Security.Figure5MeasuredCCA.Loose.Context
