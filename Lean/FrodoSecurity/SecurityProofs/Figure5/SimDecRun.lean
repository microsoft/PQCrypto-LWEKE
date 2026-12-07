import SecurityProofs.Figure5.SimDec
import SecurityProofs.Figure5.CrossRejectBudget

/-! A secret-key-free Figure 5 continuation. It records only public
G₂ queries and performs one public final hash per permitted decapsulation.
The instrumented version emits the precise permitted queries to a private
observer which always resumes with unit. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
abbrev Pub (D R K SS : Type) := PublicOracles (hashSpec D R K SS)
abbrev Ghost (C S R K : Type) := Fin 1 × (C×S) × Rows R K
abbrev Audit (D R K SS C S : Type) := Pub D R K SS ++ₒ (Ghost C S R K →ₒ Unit)

def extend (i : ℕ ⊕ HashIndex) (a : (Pub D R K SS).domain i) (v : (Pub D R K SS).range i) (rows : Rows R K) :=
  match i,a,v with | .inr .G₂,x,y => (x,y)::rows | _,_,_ => rows

def walk {I : Type} {O : OracleSpec I} (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : List Bool → Option M) (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (send : (i : ℕ ⊕ HashIndex) → (Pub D R K SS).domain i → OracleComp O ((Pub D R K SS).range i))
    (note : Ghost C S R K → OracleComp O Unit) (A : OracleComp (Full D R K SS C S) X) :
    Rows R K → OracleComp O X :=
  A.construct' (fun y _ => pure y) (fun i x _ cont rows => match i,x,cont with
    | .inl i,x,k => send i x >>= fun v => k v (extend i x v rows)
    | .inr (.inl ()),_,_ => failure
    | .inr (.inr ()),(j,ct),k => if ct ∈ h.entries j then k none rows else do
      let _ ← note (j,ct,rows)
      let z ← send (.inr .F) (endAddress P w decode pk d fb ct rows)
      k (some z) rows) (fun _ => failure)

def run (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (A : OracleComp (Full D R K SS C S) X) :
    Rows R K → PublicComp (hashSpec D R K SS) X :=
  walk P w decode pk d fb h (fun i x => OracleComp.lift (query i x)) (fun _ => pure ()) A

def compile (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (A : OracleComp (Full D R K SS C S) X) :
    Rows R K → OracleComp (Audit D R K SS C S) X :=
  walk P w decode pk d fb h (fun i x => OracleComp.lift (query (spec:=Audit D R K SS C S) (.inl i) x))
    (fun v => OracleComp.lift (query (spec:=Audit D R K SS C S) (.inr ()) v)) A

def ghostCost : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inr () => 1 | _ => 0

/-- Every trace marker comes from a permitted original decapsulation. -/
theorem ghost_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (A : OracleComp (Full D R K SS C S) X)
    (rows : Rows R K) (q : ℕ) (bd : USimulation.Within Figure5CrossReject.decapsCost A q) :
    USimulation.Within ghostCost (compile P w decode pk d fb h A rows) q := by
  induction A using OracleComp.inductionOn generalizing rows q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨cost,rest⟩ := bd
    rcases i with i | (⟨⟩|⟨⟩)
    · exact ⟨Nat.zero_le _,fun v => ih v _ _ (rest v)⟩
    · trivial
    · obtain ⟨j,ct⟩ := x
      change USimulation.Within ghostCost (if ct ∈ h.entries j then _ else _) q
      by_cases ban : ct ∈ h.entries j
      · rw [if_pos ban]; apply ih none
        exact USimulation.Within.mono (rest none) (Nat.sub_le ..)
      · rw [if_neg ban]
        exact ⟨cost,fun _ => ⟨Nat.zero_le _,fun v => ih (some v) _ _ (rest _)⟩⟩

end
end Frodo.Security.Figure5SimDec
