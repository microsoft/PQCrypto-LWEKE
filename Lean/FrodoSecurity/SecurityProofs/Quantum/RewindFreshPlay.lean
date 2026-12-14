import SecurityProofs.Quantum.RewindAverage
import SecurityProofs.Quantum.RewindCircuit

/-! Live challenge sampling. At each request the experiment samples a
new message and salt independently, then reads the compressed oracle at
the resulting address. A safe tree never uses a slot twice along a path. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000

variable {J PK A R Z : Type} [Fintype J] [Fintype PK] [Fintype A]
  [Fintype R] [Nonempty R] [Fintype Z]
attribute [local instance 2000] Classical.typeDecidableEq

/-- The honest experiment has no message or salt tape. -/
def Tree.live (pk : J → PK) (z : R) :
    Tree J PK A R Z → State (Space Z PK A R) → ℝ
  | .finish E, v => QROM.acceptMass E v
  | .gate U tail, v => tail.live pk z (U v)
  | .split p next, v => ∑ j, (next j).live pk z (project p j v)
  | .ask j next, v =>
    (∑ a : A, ∑ r, (next a r).live pk z (honest (pk j,a) z r v)) / Fintype.card A

variable {cap q : ℕ} {D : Finset J} {T : Tree J PK A R Z}

/-- A continuation cannot consult slots that have already been issued. -/
private theorem Tree.play_agree (safe : Safe cap D q T) (pk : J → PK) (z : R)
    (v : State (Space Z PK A R)) (t s : J → A) (same : ∀ j ∉ D, t j = s j) :
    T.play pk z false t v = T.play pk z false s v := by
  induction safe generalizing v with
  | finish => rfl
  | gate preserve rest ih => rw [play,play,ih _ same]
  | split rest ih =>
    rw [play,play]
    exact sum_congr rfl fun j _ => ih j _ same
  | @ask D q j next new budget rest ih =>
    rw [play,play,same j new]
    apply sum_congr rfl
    intro r _
    apply ih
    exact fun i hi => same i fun h => hi (mem_insert_of_mem h)

/-- Unconditional averaging over the entire slot tape yields the
same probability as drawing a fresh pair at each adaptive request. -/
theorem Tree.online [Nonempty A] (safe : Safe cap D q T) (pk : J → PK) (z : R)
    (v : State (Space Z PK A R)) :
    (∑ t : J → A, T.play pk z false t v) / Fintype.card (J → A) = T.live pk z v := by
  induction safe generalizing v with
  | finish =>
    have nz : (Fintype.card (J → A) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
    rw [live]
    simp only [play, sum_const,card_univ,nsmul_eq_mul,mul_div_cancel_left₀ _ nz]
  | gate preserve rest ih => rw [live]; simp only [play,ih]
  | split rest ih =>
    simp only [live,play]
    rw [sum_comm,sum_div]
    exact sum_congr rfl fun j _ => ih j _
  | @ask D q j next new budget rest ih =>
    rw [refresh j (fun t => (Tree.ask j next).play pk z false t v),live]
    apply congrArg (· / (Fintype.card A : ℝ))
    apply sum_congr rfl
    intro a _
    simp only [play, Function.update_self, Bool.false_eq_true, ↓reduceIte]
    rw [sum_comm,sum_div]
    apply sum_congr rfl
    intro r _
    rw [← ih a r]
    apply congrArg (· / (Fintype.card (J → A) : ℝ))
    apply sum_congr rfl
    intro t _
    apply play_agree (rest a r)
    intro i hi
    rw [Function.update_of_ne (show i ≠ j from fun e => hi (mem_insert.mpr (.inl e)))]

namespace Circuit
open Rewind.Frame (Address)
open Serial (Basis Table)
open Public (Encrypt)
variable {M S C K : Type} [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]
  {enc : Encrypt PK M R C} {pk : J → PK} {h : Z → Log J}

/-- The online experiment also samples a fresh key at every valid request.
The real branch uses the hash instead, ignoring that extra sample. -/
def interact {h : Z → Log J} (f : Table PK M C S K) (b : Bool) (z : R) :
    Circuit Z S K enc pk h → Log J → Tape J S K C → State (Basis Z PK M S R) → ℝ
  | .done E, _, _, v => QROM.acceptMass (E ×ˢ univ) v
  | .localGate U rest, l, u, v => rest.interact f b z l u (U.apply u v)
  | .query o rest, l, u, v => rest.interact f b z l u (o.call.gate f v)
  | .request p _ rest, l, u, v =>
    ∑ opt : Option J, match opt with
      | none => rest.interact f b z (none::l) u (project p none v)
      | some j => if j ∈ slots l then 0 else
          (∑ k : K, (∑ a : M × S, ∑ r, rest.interact f b z (some j::l)
            (Function.update u j (answer enc pk (f,fun _ => k) b j a r))
            (honest (pk j,a) z r (project p (some j) v))) / Fintype.card (M × S)) /
            Fintype.card K

/-- A continuation can read the spare-key tape only outside its prefix. -/
private theorem tree_keys (B : Circuit Z S K enc pk h) (f : Table PK M C S K)
    (b : Bool) (l : Log J) (u : Tape J S K C) (k k' : J → K)
    (same : ∀ j ∉ slots l, k j = k' j) :
    B.tree (f,k) b l u = B.tree (f,k') b l u := by
  induction B generalizing l u with
  | done => rfl
  | localGate U rest ih => rw [tree,tree,ih _ _ same]
  | query o rest ih => rw [tree,tree,ih _ _ same]
  | request p fresh rest ih =>
    rw [tree,tree]
    apply congrArg (Tree.split p)
    funext opt
    cases opt with
    | none => exact ih (none::l) u same
    | some j =>
      dsimp only
      split
      · rfl
      next new =>
        apply congrArg (Tree.ask j)
        funext a r
        have eq : answer enc pk (f,k) b j a r = answer enc pk (f,k') b j a r := by
          simp only [answer,same j new]
        rw [eq]
        apply ih
        exact fun i hi => same i fun mem => hi (List.mem_cons_of_mem _ mem)

theorem live_keys (B : Circuit Z S K enc pk h) (f : Table PK M C S K)
    (b : Bool) (z : R) (l : Log J) (u : Tape J S K C) (v : State (Basis Z PK M S R)) :
    (∑ k : J → K, (B.tree (f,k) b l u).live pk z v) / Fintype.card (J → K) =
      B.interact f b z l u v := by
  induction B generalizing l u v with
  | done =>
    have nz : (Fintype.card (J → K) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
    simp only [interact,tree,Tree.live,sum_const,card_univ,nsmul_eq_mul,mul_div_cancel_left₀ _ nz]
  | localGate U rest ih =>
    simp only [interact,tree,Tree.live]
    exact ih _ _ _
  | query o rest ih =>
    simp only [interact,tree,Tree.live]
    exact ih _ _ _
  | request p fresh rest ih =>
    simp only [interact,tree,Tree.live]
    rw [sum_comm,sum_div]
    apply sum_congr rfl
    intro opt _
    cases opt with
    | none => exact ih _ _ _
    | some j =>
      dsimp only
      by_cases old : j ∈ slots l
      · simp [old,Tree.live,QROM.acceptMass]
      simp only [ite_eq_right old, Tree.live]
      rw [refresh j]
      apply congrArg (· / (Fintype.card K : ℝ))
      apply sum_congr rfl
      intro y _
      rw [← sum_div, div_right_comm]
      apply congrArg (· / (Fintype.card (M × S) : ℝ))
      rw [sum_comm,sum_div]
      apply sum_congr rfl
      intro a _
      rw [sum_comm,sum_div]
      apply sum_congr rfl
      intro r _
      rw [← ih]
      apply congrArg (· / (Fintype.card (J → K) : ℝ))
      apply sum_congr rfl
      intro k _
      have eq : answer enc pk (f,Function.update k j y) b j a r =
          answer enc pk (f,fun _ => y) b j a r := by
        simp only [answer,Function.update_self]
      rw [eq,tree_keys rest f b (some j::l) _ (Function.update k j y) k]
      intro i hi
      exact Function.update_of_ne (fun e => hi (List.mem_cons.mpr (.inl e))) _ _
end Circuit

end
end Frodo.Security.QuantumPuncture.Rewind.Online
