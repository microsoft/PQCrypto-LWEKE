import SecurityProofs.Figure5.OneChallengeForm
import SecurityProofs.Figure5.MaskReplay

/-! Joining the two phases with a fixed supplied challenge reply incurs
the original pathwise budget once. Cutting off on an earlier replay only
shortens that path. -/
namespace Frodo.Security.Figure5OneChallengeForm
open OracleComp OracleSpec Games Figure5Game USimulation
open Figure5DecapGuess (Full)
open Figure5Mask (Q)
open scoped Classical
noncomputable section
set_option maxHeartbeats 1200000
variable {PK C S D R K SS : Type}
open private send_bind send_pure send_public from SecurityProofs.Figure5.OneChallengeForm

def joined (p : Src D R K SS C S Bool) (e : (C×S)×SS) : Src D R K SS C S Bool :=
  Figure5Mask.send (split p) >>= fun xs => resume p xs e

private theorem same_public (i : ℕ ⊕ HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i)
   (k : (PublicOracles (hashSpec D R K SS)).range i → Src D R K SS C S Bool) (e : (C×S)×SS) :
    joined (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) e =
      OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= fun y => joined (k y) e := by
  unfold joined
  change (Figure5Mask.send (OracleComp.lift (query (spec:=Q D R K SS C S) (.inl i) x) >>= fun y => split (k y) >>= fun xs => pure (⟨.inl i,y⟩::xs)) >>= _) = _
  simp only [send_bind,bind_assoc,send_pure,pure_bind,send_public]
  congr 1; funext v; congr 1; funext xs
  change (if eq : (Sum.inl i : (ℕ ⊕ HashIndex) ⊕ Unit) = .inl i then _ else _) = _
  rw [dif_pos rfl]; rfl

private theorem same_decap (ct : C×S) (k : Option SS → Src D R K SS C S Bool) (e : (C×S)×SS) :
    joined (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= k) e =
      (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= fun y => joined (k y) e) := by
  unfold joined
  change (Figure5Mask.send (OracleComp.lift (query (spec:=Q D R K SS C S) (.inr ()) ct) >>= fun y => split (k y) >>= fun xs => pure (⟨.inr (),y⟩::xs)) >>= _) = _
  simp only [send_bind,bind_assoc,send_pure,pure_bind]
  rfl

theorem joined_budget (p : Src D R K SS C S Bool) (e : (C×S)×SS) (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ)
    (q : ℕ) (ok : Within cost p q) : Within cost (joined p e) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨head,tail⟩ := ok
    rcases i with i | (⟨⟩|⟨⟩)
    · erw [same_public i x k e]; exact ⟨head,fun v => ih v _ (tail v)⟩
    · exact Within.mono (tail e) (Nat.sub_le ..)
    · obtain ⟨j,ct⟩ := x
      have zero : j = 0 := Subsingleton.elim _ _; subst j
      erw [same_decap ct k e]; exact ⟨head,fun v => ih v _ (tail v)⟩

/-- The challenge-first reference attacker uses at most the source's global
budget, including when calls occur on both sides of the challenge. -/
theorem moved_budget [DecidableEq C] [DecidableEq S] (A : Attack 1 PK D R K SS C S)
    (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ) (q : ℕ) (ok : ∀ pub, Within cost (A pub) q)
    (pk : PK) (ct : C×S) (z : SS) :
    Within cost (Figure5MaskReplay.observer (pre A) (post A) pk ct z) q :=
  Figure5MaskReplay.guard_budget cost ct _ _ q (joined_budget _ (ct,z) cost q (ok fun _ => pk))

end
end Frodo.Security.Figure5OneChallengeForm
