import SecurityProofs.Shared.PublicGenLazy
import SecurityProofs.Classical.Figure5.OneTesterWork

/-! Public Gen as an adaptive oracle alongside the original classical CCA
and signed-coefficient interfaces. A participant can interleave matrix
reads, ordinary oracle calls and failures. -/
namespace Frodo.Security.Figure5ClassicalGen
open Frodo Ietf Games OracleSpec OracleComp Figure5Profile USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {I X S : Type} {O : OracleSpec I} {p : Profile}

abbrev Shared (p : Profile) (O : OracleSpec I) := O ++ₒ (SHAKEMatrix.Seed →ₒ PublicGenLazy.Matrix p)

def specialize (p : Profile) (G : PublicGenLazy.Table p) (P : OracleComp (Shared p O) X) : OracleComp O X :=
  P.construct' pure (fun i => match i with
    | .inl i => fun x _ k => query i x >>= k
    | .inr () => fun s _ k => k (G s)) failure

def originalCost (cost : I→ℕ) : I ⊕ Unit → ℕ := Sum.elim cost (fun _ => 0)

theorem original_budget (p : Profile) (G : PublicGenLazy.Table p) (P : OracleComp (Shared p O) X)
    (w : I→ℕ) (n : ℕ) (budget : Within (originalCost w) P n) : Within w (specialize p G P) n := by
  induction P using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · exact ⟨budget.1, fun y => ih y _ (budget.2 y)⟩
    · exact ih (G x) _ (budget.2 _)

/-- Residual callbacks can inspect and update shared state. Any matrix
queries they make go through the same Gen interface as the participant's. -/
abbrev Callbacks (p : Profile) (O : OracleSpec I) (S : Type) :=
  (i : I) → O.domain i → S → OracleComp (PublicGenLazy.Spec p) (O.range i × S)

def route (K : Callbacks p O S) (P : OracleComp O X) : S → OracleComp (PublicGenLazy.Spec p) (X × S) :=
  P.construct' (fun x s => pure (x,s)) (fun i x _ k s => do
    let (y,next) ← K i x s
    k y next) (fun _ => failure)

def joint (K : Callbacks p O S) : Callbacks p (Shared p O) S
  | .inl i => K i
  | .inr () => fun seed s => do
      let a ← query (spec:=PublicGenLazy.Spec p) (Sum.inr ()) seed
      return (a,s)

private theorem fixed_bind (p : Profile) (G : PublicGenLazy.Table p) (P : OracleComp (PublicGenLazy.Spec p) X)
    (f g : X → OracleComp (PublicGenLazy.Spec p) S)
    (same : ∀x,PublicGenLazy.fixed p G (f x)=PublicGenLazy.fixed p G (g x)) :
    PublicGenLazy.fixed p G (P >>= f)=PublicGenLazy.fixed p G (P >>= g) := by
  unfold PublicGenLazy.fixed OracleComp.evalDistWhen at *
  simp only [simulateQ_bind,Function.comp_def]
  have eq : (fun x => simulateQ ⟨fun q => OptionT.lift (PublicGenLazy.answer p G q)⟩ (f x)) =
      (fun x => simulateQ ⟨fun q => OptionT.lift (PublicGenLazy.answer p G q)⟩ (g x)) := funext same
  rw [eq]

open private PublicGenLazy.fixed_eval from SecurityProofs.Shared.PublicGenLazy

private theorem read_fixed (p : Profile) (G : PublicGenLazy.Table p) (s : SHAKEMatrix.Seed)
    (k : PublicGenLazy.Matrix p → OracleComp (PublicGenLazy.Spec p) X) :
    PublicGenLazy.fixed p G (OracleComp.lift (query (spec:=PublicGenLazy.Spec p) (.inr ()) s) >>= k)
      = PublicGenLazy.fixed p G (k (G s)) := by
  rw [PublicGenLazy.fixed_eval,PublicGenLazy.fixed_eval]
  change (FreeMonad.roll (query (spec:=PublicGenLazy.Spec p) (.inr ()) s) (fun y => (k y).run)).mapM _ = _
  rw [FreeMonad.mapM_roll]
  exact PMF.pure_bind ..

theorem source_eq (p : Profile) (G : PublicGenLazy.Table p) (K : Callbacks p O S)
    (P : OracleComp (Shared p O) X) (s : S) :
    PublicGenLazy.fixed p G (route (joint K) P s)=PublicGenLazy.fixed p G (route K (specialize p G P) s) := by
  induction P using OracleComp.inductionOn generalizing s with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with i | ⟨⟩
    · apply fixed_bind p G (K i x s)
      rintro ⟨y,s'⟩;exact ih y s'
    · change PublicGenLazy.fixed p G (((OracleComp.lift (query (spec:=PublicGenLazy.Spec p) (.inr ()) x)) >>=
        fun y => pure (y,s)) >>= _) = _
      rw [bind_assoc]
      simp only [pure_bind]
      rw [read_fixed]
      exact ih (G x) s

def work (charge : I→ℕ) : I ⊕ Unit → ℕ := Sum.elim charge (fun _ => 1)

/-- Add the participant's Gen query cap to the aggregate charge for
the other callbacks, including paths ended by a failure. -/
theorem combined (P : OracleComp (Shared p O) X) (charge : I→ℕ) (q b : ℕ)
    (gen : Within (work (fun _ => 0)) P q) (other : Within (originalCost charge) P b) :
    Within (work charge) P (q+b) := by
  induction P using OracleComp.inductionOn generalizing q b with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨g,gt⟩ := gen
    obtain ⟨o,ot⟩ := other
    rcases i with i|⟨⟩
    · change charge i ≤ b at o
      change charge i ≤ q+b ∧ _ 
      refine ⟨by omega,fun y => ?_⟩
      exact (ih y _ _ (gt y) (ot y)).mono (by change q-0+(b-charge i) ≤ q+b-charge i; omega)
    · change 1 ≤ q at g
      change 1 ≤ q+b ∧ _
      refine ⟨by omega,fun y => ?_⟩
      exact (ih y _ _ (gt y) (ot y)).mono (by change q-1+(b-0) ≤ q+b-1; omega)

theorem route_budget (K : Callbacks p O S) (P : OracleComp O X) (q : ℕ) (charge : I→ℕ)
    (budget : Within charge P q)
    (callbacks : ∀i x s, Within PublicGenLazy.cost (K i x s) (charge i)) (s : S) :
    Within PublicGenLazy.cost (route K P s) q := by
  induction P using OracleComp.inductionOn generalizing q s with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨enough,later⟩ := budget
    exact (Within.bind (callbacks i x s) (m:=q-charge i) (fun ys => ih ys.1 _ (later ys.1) ys.2)).mono (by omega)

theorem online (K : Callbacks p O S) (P : OracleComp (Shared p O) X) (s : S) (c : PublicGenLazy.Cache p)
    (charge : I→ℕ) (q : ℕ) (budget : Within (work charge) P q)
    (callbacks : ∀i x s, Within PublicGenLazy.cost (K i x s) (charge i)) :
    let R := route (joint K) P s
    (PublicGenLazy.cached p R.run c).map Prod.fst = (Figure5FreshGenSource.law p).bind (fun G =>
      PublicGenLazy.fixed p (PublicGenLazy.overlay p c G) (route K (specialize p (PublicGenLazy.overlay p c G) P) s)) ∧
    ∀ z ∈ (PublicGenLazy.cached p R.run c).support, z.2≤q := by
  intro R
  constructor
  · exact (PublicGenLazy.cached_output p R c).trans (congrArg _ (funext fun G => source_eq p _ K P s))
  · apply PublicGenLazy.query_budget p R c q
    apply route_budget _ P q _ budget
    rintro (i|⟨⟩) x s
    · exact callbacks i x s
    · exact ⟨by rfl,fun _ => trivial⟩

end
end Frodo.Security.Figure5ClassicalGen
