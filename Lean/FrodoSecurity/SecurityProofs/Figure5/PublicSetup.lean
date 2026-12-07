import SecurityProofs.Figure5.PublicTable
import SecurityProofs.Figure5.Algebraic

/-! Raw three-oracle experiments for the first encapsulation. Honest reads of
the digest and challenge G₂ address occur before the observer starts. The
observer's other G₂ answers come from the original shared random oracle. -/
namespace Frodo.Security.Figure5Public
open OracleSpec OracleComp Games DeferredSampling Figure5Split Figure5GameROM
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C M S Z : Type}
abbrev H (D R K SS : Type) := hashSpec D R K SS

def setup (pub : Bits) (address : D → Bits) (p : D → R → K → Post R K SS Bool) :
    PublicComp (H D R K SS) Bool := do
  let d ← hquery .G₁ pub
  let (r,k) ← hquery .G₂ (address d)
  embed (p d r k)

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS]

def initial (pub a : Bits) (d : D) (q : R×K) : (H D R K SS).QueryCache :=
  ((∅ : (H D R K SS).QueryCache).cacheQuery .G₁ pub d).cacheQuery .G₂ a q

theorem lookup (pub : Bits) (address : D → Bits) (p : D → R → K → Post R K SS Bool) :
    runROM (setup pub address p) =
      (($ᵗ D) >>= fun d => ($ᵗ (R×K)) >>= fun q =>
        JointROM.close (initial pub (address d) d q) (embed (p d q.1 q.2))) := by
  change JointROM.close ∅ ((liftM (query (spec:=PublicOracles (H D R K SS)) (.inr .G₁) pub)) >>= _) = _
  erw [JointROM.miss_step (H:=H D R K SS) ∅ .G₁ pub (by rfl)]
  apply congrArg (fun f => ($ᵗ D) >>= f); funext d
  exact JointROM.miss_step (H:=H D R K SS) _ .G₂ (address d)
    (by simp [QueryCache.cacheQuery,Function.update]; rfl) _

private theorem firstF (pub a : Bits) (d : D) (q : R×K) :
    fPart (initial (SS:=SS) pub a d q) = ∅ := by
  funext i x; cases i; simp [initial,fPart,QueryCache.cacheQuery,Function.update]; rfl

private theorem firstG (pub a : Bits) (d : D) (q : R×K) (s : Finset Bits) (T : s → R×K) :
    filled (initial (SS:=SS) pub a d q) s T = Function.update (base s T) a q := by
  funext x; by_cases h : x = a <;> simp [initial,filled,QueryCache.cacheQuery,Function.update,h] <;> rfl

/-- Sample the challenge entry freshly, independently of every off-address
G₂ answer. This is a probability identity for the literal raw lazy ROM. -/
theorem setup_mean (pub : Bits) (address : D → Bits) (p : D → R → K → Post R K SS Bool)
    (s : Finset Bits) (covers : ∀ d r k, support (p d r k) ⊆ s) :
    Pr (runROM (setup pub address p)) =
      mean (fun d => mean (fun T : s → R×K => mean (fun r => mean (fun k =>
        Pr (lazyGame ∅ (run (Function.update (base s T) (address d) (r,k)) (p d r k))))))) := by
  rw [lookup,Pr,uniform_then]
  apply congrArg mean; funext d
  rw [fresh_pair_law (fun r k => JointROM.close (initial pub (address d) d (r,k)) (embed (p d r k))) true]
  simp only [uniform_then]
  let f := fun (r : R) (k : K) (T : s → R×K) =>
    Pr (lazyGame ∅ (run (Function.update (base s T) (address d) (r,k)) (p d r k)))
  have each (r : R) (k : K) : Pr (JointROM.close (initial pub (address d) d (r,k)) (embed (p d r k))) =
      mean (f r k) := by
    rw [post_mean _ s (covers d r k)]
    simp only [firstG,firstF,f]
  change mean (fun r => mean (fun k => Pr (JointROM.close (initial pub (address d) d (r,k)) (embed (p d r k))))) = _
  simp_rw [each]
  conv_lhs => arg 1; ext r; rw [mean_comm]
  rw [mean_comm]

end
end Frodo.Security.Figure5Public
