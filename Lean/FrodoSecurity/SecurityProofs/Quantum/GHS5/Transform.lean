import SecurityProofs.Quantum.GHS5.Tree
import SecurityProofs.AppendixC.STU

/-! The explicit-rejection salted transform of GHS, Figures 10 and 15.
The G address names the public key, message and salt. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 550000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

def Spread (P : STU.Base PK SK C M R) (p : PK) (ε : ℝ) : Prop :=
  ∀ m ct, ((Finset.univ.filter fun y => P.enc p m y = ct).card : ℝ) / Fintype.card R ≤ ε

/-- Eq. (7) preimages for a public target (ct, pk, salt). -/
def fibers (enc : PK → M → R → C) (p : PK) (ct : C) (s : S) : PK × M × S → Finset R :=
  QuantumExtract.fiber (fun x y => (enc x.1 x.2.1 y, x.1, x.2.2)) (ct,p,s)

def request (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (ct : C) (s : S) (z : R) :
    Request (PK × M × S) R where
  S := fibers P.enc p ct s
  x := (p,(P.dec sk ct).getD (Classical.arbitrary M),s)
  valid := (P.dec sk ct).isSome
  zero := z
  fails i y := decide (P.dec sk (P.enc p i.2.1 y) ≠ some i.2.1)
  witness := by
    rintro ⟨p',m,s'⟩ wrong y hy
    simp only [fibers,QuantumExtract.fiber,Finset.mem_filter,Prod.mk.injEq] at hy
    obtain ⟨_,hit,rfl,rfl⟩ := hy
    simp only [decide_eq_true_eq]
    intro good
    rw [hit] at good
    simp [good] at wrong

theorem request_small (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (ct : C) (s : S) (z : R)
    {ε : ℝ} (spread : Spread P p ε) :
    (request P p sk ct s z).Small ε := by
  rintro ⟨p',m,s'⟩
  apply le_trans _ (spread m ct)
  apply div_le_div_of_nonneg_right _ (by positivity)
  apply Nat.cast_le.mpr
  apply Finset.card_le_card
  intro r hr
  simp only [request,fibers,QuantumExtract.fiber,Finset.mem_filter,Prod.mk.injEq] at hr
  have same : p' = p := hr.2.2.1
  subst p'
  exact Finset.mem_filter.mpr ⟨Finset.mem_univ _,hr.2.1⟩

theorem request_away (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (ct : C) (s : S) (z : R)
    (i : PK × M × S) (ne : i.2.2 ≠ (request P p sk ct s z).x.2.2) :
    (request P p sk ct s z).S i = ∅ := by
  change i.2.2 ≠ s at ne
  ext y
  simp [request,fibers,QuantumExtract.fiber,ne]

/-- On ordinary tables the secret test is exactly ST decryption. -/
theorem decrypt_eq (P : STU.Base PK SK C M R) (p : PK) (sk : SK) (ct : C) (s : S) (z : R)
    (G : PK × M × S → R) :
    let r := request P p sk ct s z
    r.answer (r.pred (some (G r.x))) =
      (P.dec sk ct).bind fun m => if P.enc p m (G (p,m,s)) = ct then some (p,m,s) else none := by
  cases h : P.dec sk ct with
  | none => simp [request,h,Request.answer]
  | some m =>
    by_cases hit : P.enc p m (G (p,m,s)) = ct <;>
      simp [request,h,Request.pred,Request.answer,fibers,QuantumExtract.inFiber,
        QuantumExtract.fiber,hit]

end
end Frodo.Security.GHS5
