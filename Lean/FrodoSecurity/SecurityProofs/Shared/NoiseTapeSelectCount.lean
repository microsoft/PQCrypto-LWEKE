import SecurityProofs.Shared.NoiseTapeSelectBudget
import SecurityProofs.Shared.NoiseTapeROM

/-! Number of independent noise coordinates sufficient for the full selector,
including the one external user, the locally generated keys, and all explicit
expansion requests of the original Figure 4 adversary. -/
namespace Frodo.Security.NoiseTapeSelect
open Games OracleComp OracleSpec NoiseTape AdaptiveNoise USimulation UChallengeGame
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S K : Type}

abbrev Idx := ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) ⊕ Domain
def keyCost : Idx → ℕ | .inr .key => 1 | _ => 0
def encCost : Idx → ℕ | .inr .enc => 1 | _ => 0
def fCost : Idx → ℕ | .inl t => UQueryExtraction.fCost t | _ => 0
def dCost : Idx → ℕ | .inl t => UQueryExtraction.dCost t | _ => 0

def externalDecaps (u qD : ℕ) := if u=1 then 0 else qD
def keyCount (u qK : ℕ) := 1+u+qK
def encCount (u cap qE qF qD : ℕ) := u*cap+qE+qF+2*externalDecaps u qD
def count (p : Profile) (u cap qK qE qF qD : ℕ) :=
  keyCount u qK * (16*p.n) + encCount u cap qE qF qD * (16*p.n+64)

theorem keyWeight (u : ℕ) : sourceWeight u 1 0 = keyCost := by
  funext i; rcases i with ((n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩) <;> simp [sourceWeight,keyCost]

theorem enc_weight (A : OracleComp (Src p u M S C K) α) (qE qF qD : ℕ)
    (he : Within encCost A qE) (hf : Within fCost A qF) (hd : Within dCost A qD) :
    Within (sourceWeight u 0 1) A (qE+qF+2*externalDecaps u qD) := by
  by_cases one : u=1
  · have eq : sourceWeight u 0 1 = fun i => encCost i + fCost i := by
      funext i; rcases i with ((n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩) <;>
        simp [sourceWeight,encCost,fCost,UQueryExtraction.fCost,one]
    rw [eq]
    simpa only [externalDecaps,one,if_true,Nat.mul_zero,Nat.add_zero] using
      UEmbedSolver.within_add _ _ _ _ _ he hf
  · have eq : sourceWeight u 0 1 = fun i => (encCost i + fCost i) + (dCost i+dCost i) := by
      funext i; rcases i with ((n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩) <;>
        simp [sourceWeight,encCost,fCost,dCost,UQueryExtraction.fCost,UQueryExtraction.dCost,one]
    simpa only [eq,externalDecaps,one,if_false,two_mul] using
      UEmbedSolver.within_add _ _ _ _ _ (UEmbedSolver.within_add _ _ _ _ _ he hf)
        (UEmbedSolver.within_add _ _ _ _ _ hd hd)

variable [Fintype M] [Nonempty M] [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype S] [Nonempty S] [Fintype C] [Fintype K] [Nonempty K] [SelectableType K]
  [Fintype (Seed p)] [Nonempty (Seed p)]

theorem selector_caps [NeZero u] (P : Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (qK qE qF qD : ℕ)
    (hk : ∀ pk, Within keyCost (A pk) qK) (he : ∀ pk, Within encCost (A pk) qE)
    (hf : ∀ pk, Within fCost (A pk) qF) (hd : ∀ pk, Within dCost (A pk) qD) :
    FreshCaps (profileSeed p) (slots p.n) (rom P 1 cap (solver P cap dummy A)).run ∅
      (frodoCaps (keyCount u qK) (encCount u cap qE qF qD)) := by
  apply caps_of_within
  · apply (Within.bind (draw_budget (p:=p) (Games.uniform (M × S → Seed p)) 1 0)
        (fun G => experiment_budget P G 1 cap (solver P cap dummy A) 1 0 _ (fun pk =>
          solver_budget P cap dummy A pk 1 0 qK (fun as => keyWeight u ▸ hk as)))).mono
    simp [keyCount,Nat.add_assoc]
  · let b := qE+qF+2*externalDecaps u qD
    apply (Within.bind (draw_budget (p:=p) (Games.uniform (M × S → Seed p)) 0 1)
        (fun G => experiment_budget P G 1 cap (solver P cap dummy A) 0 1 _ (fun pk =>
          solver_budget P cap dummy A pk 0 1 b (fun as => enc_weight _ qE qF qD (he as) (hf as) (hd as))))).mono
    have hp : 0 < u := Nat.pos_of_ne_zero (NeZero.ne u)
    have countUsers : (u-1)*cap+cap = u*cap := by rw [←Nat.succ_mul]; congr 1; omega
    simp only [Nat.zero_mul,Nat.mul_zero,Nat.mul_one,Nat.one_mul,Nat.zero_add,b,encCount]
    omega

theorem selector_tape [NeZero u] (P : Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (qK qE qF qD : ℕ)
    (hk : ∀ pk, Within keyCost (A pk) qK) (he : ∀ pk, Within encCost (A pk) qE)
    (hf : ∀ pk, Within fCost (A pk) qF) (hd : ∀ pk, Within dCost (A pk) qD) (μ : PMF ℤ) :
    let prog := rom P 1 cap (solver P cap dummy A)
    let n := count p u cap qK qE qF qD
    game (profileSeed p) (slots p.n) μ prog =
      (Hybrid.inds n (fun _ => μ)).bind (replay none (expand _ _ prog.run ∅) n) := by
  dsimp only
  apply game_eq_eager
  simpa only [frodo_width_budget,count] using budget_of_caps _ _ _ _ _
    (selector_caps P cap dummy A qK qE qF qD hk he hf hd)

theorem selector_substitution [NeZero u] (P : Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (qK qE qF qD : ℕ)
    (hk : ∀ pk, Within keyCost (A pk) qK) (he : ∀ pk, Within encCost (A pk) qE)
    (hf : ∀ pk, Within fCost (A pk) qF) (hd : ∀ pk, Within dCost (A pk) qD)
    (Q : PMF ℤ) (a : ℝ) (ha : 1<a) (ac : ∀ x, mass Q x = 0 → mass (signedLaw p) x = 0)
    (moment : Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x)^a)) :
    let prog := rom P 1 cap (solver P cap dummy A)
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) Q prog) (some true)).toReal *
        Real.exp ((count p u cap qK qE qF qD : ℝ)*Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^
        (1-1/a) :=
  frodo_ideal_bytes_substitution p _ Q _ _ (selector_caps P cap dummy A qK qE qF qD hk he hf hd)
    a ha ac moment

end
end Frodo.Security.NoiseTapeSelect
