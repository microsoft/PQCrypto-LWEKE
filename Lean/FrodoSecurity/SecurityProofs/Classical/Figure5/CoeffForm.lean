import SecurityProofs.Classical.Figure5.CoeffSimScan
import SecurityProofs.Figure5.OneChallengeFormBudget

/-! Normalize a one-user participant through its first encapsulation while the
coefficient oracle is still live. Each request before the challenge is issued
once. The supplied honest challenge is fed to the original continuation. -/
namespace Frodo.Security.Figure5CoeffForm
open Frodo Games OracleComp OracleSpec USimulation Figure5Profile Figure5CoeffSim
open Figure5OneChallengeForm (pre post split resume)
open Figure5MaskReplay (guard)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false

abbrev Attacker (p : Profile) := (Fin 1 → Pub p) → OracleComp (Source p) Bool

/-- The source ceases at its first challenge and continues with the supplied
reply. Replaying a future ciphertext in the prefix ends that run in the same
way as the guarded split/replay normalization. -/
def move (p : Profile) (ct : Body p × Salt p) (z : Field p)
    (A : OracleComp (Source p) Bool) : OracleComp (Source p) Bool :=
  A.construct' pure (fun i x k next => match i,x,k,next with
    | .inl (.inl j),x,_,f => OracleComp.lift (query (spec:=Source p) (.inl (.inl j)) x) >>= f
    | .inl (.inr (.inl ())),_,k,_ => k (ct,z)
    | .inl (.inr (.inr ())),(_,b),_,f => if b=ct then pure true else
        OracleComp.lift (query (spec:=Source p) (.inl (.inr (.inr ()))) (0,b)) >>= f
    | .inr d,s,_,f => OracleComp.lift (query (spec:=Source p) (.inr d) s) >>= f) failure

def observer (p : Profile) (A : Attacker p) : Observer p :=
  fun pk ct z => move p ct z (A fun _ => pk)

theorem move_budget (p : Profile) (ct : Body p × Salt p) (z : Field p)
    (A : OracleComp (Source p) Bool) (cost : _ → ℕ) (q : ℕ) (ok : Within cost A q) :
    Within cost (move p ct z A) q := by
  induction A using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := ok
    rcases i with (j|(⟨⟩|⟨⟩))|d
    · exact ⟨hc,fun v => ih v _ (hk v)⟩
    · exact Within.mono (hk (ct,z)) (Nat.sub_le ..)
    · obtain ⟨j,b⟩ := x
      change Within cost (if b=ct then _ else _) _
      split
      · trivial
      · exact ⟨hc,fun v => ih v _ (hk v)⟩
    · exact ⟨hc,fun v => ih v _ (hk v)⟩

theorem budget (p : Profile) (A : Attacker p) (cost : _ → ℕ) (q : ℕ) (hb : ∀ pub, Within cost (A pub) q)
    (pk : Pub p) (ct : Body p × Salt p) (z : Field p) : Within cost (observer p A pk ct z) q :=
  move_budget p ct z _ cost q (hb _)

variable {D R K SS C S X Y : Type} [DecidableEq C] [DecidableEq S]

private theorem guarded_bind (ct : C × S)
    (k : Y → OracleComp (Figure5DecapGuess.Full D R K SS C S) Bool)
    (a : OracleComp (Figure5Mask.Q D R K SS C S) X) (f : X → OracleComp (Figure5Mask.Q D R K SS C S) Y) :
    guard ct k (a >>= f) = guard ct (fun x => guard ct k (f x)) a := by
  induction a using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x g ih =>
    rw [bind_assoc]
    rcases i with i|⟨⟩
    · exact congrArg _ (funext ih)
    · change (if x=ct then _ else _) = (if x=ct then _ else _)
      split
      · rfl
      · exact congrArg _ (funext ih)

private def previous (ct : C × S) (z : SS)
    (A : OracleComp (Figure5DecapGuess.Full D R K SS C S) Bool) :=
  guard ct (fun xs => resume A xs (ct,z)) (split A)

private theorem old_public (ct : C×S) (z : SS)
    (i : ℕ⊕HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i)
    (k : (PublicOracles (hashSpec D R K SS)).range i → OracleComp (Figure5DecapGuess.Full D R K SS C S) Bool) :
    previous ct z (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inl i) x) >>= k) =
      (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inl i) x) >>= fun v => previous ct z (k v)) := by
  unfold previous
  change (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inl i) x) >>= fun v =>
    guard ct _ (split (k v) >>= fun xs => pure (⟨.inl i,v⟩::xs))) = _
  congr 1; funext v
  rw [guarded_bind]
  congr 1; funext xs
  change (if eq : (Sum.inl i : (ℕ ⊕ HashIndex) ⊕ Unit) = .inl i then _ else _) = _
  rw [dif_pos rfl]; rfl

private theorem old_decap (ct b : C×S) (z : SS)
    (k : Option SS → OracleComp (Figure5DecapGuess.Full D R K SS C S) Bool) :
    previous ct z (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inr (.inr ())) (0,b)) >>= k) =
      if b=ct then pure true else
        (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inr (.inr ())) (0,b)) >>=
          fun v => previous ct z (k v)) := by
  unfold previous
  change (if b=ct then _ else _) = _
  split
  · rfl
  · change (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inr (.inr ())) (0,b)) >>= fun v =>
      guard ct _ (split (k v) >>= fun xs => pure (⟨.inr (),v⟩::xs))) = _
    congr 1; funext v
    rw [guarded_bind]
    rfl

/-- Fixing an expansion table preserves the path budget on all remaining
oracles, for every table and every continuation that depends on its answers. -/
theorem freeze_budget {p : Profile} {O : OracleSpec I} (T : NoiseTape.Tables p)
    (A : OracleComp (O ++ₒ NoiseTape.Expand p) X) (cost : I ⊕ AdaptiveNoise.Domain → ℕ)
    (q : ℕ) (ok : Within cost A q) : Within (fun i => cost (.inl i)) (freeze T A) q := by
  induction A using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨head,tail⟩ := ok
    cases i with
    | inl i =>
      erw [freeze_left T i x k]
      exact ⟨head,fun v => ih v _ (tail v)⟩
    | inr d =>
      erw [freeze_right T d x k]
      exact Within.mono (ih _ _ (tail (T d x))) (Nat.sub_le ..)

private theorem fixed_move (p : Profile) (T : NoiseTape.Tables p) (ct : Body p × Salt p) (z : Field p)
    (A : OracleComp (Source p) Bool) :
    freeze T (move p ct z A) = previous ct z (freeze T A) := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with (j|(u|u))|d
    · change freeze T (OracleComp.lift (query (spec:=Source p) (.inl (.inl j)) x) >>= fun v => move p ct z (k v)) =
        previous ct z (freeze T (OracleComp.lift (query (spec:=Source p) (.inl (.inl j)) x) >>= k))
      rw [freeze_left,freeze_left,old_public]
      exact congrArg _ (funext ih)
    · cases u
      change freeze T (k (ct,z)) = previous ct z (freeze T
        (OracleComp.lift (query (spec:=Source p) (.inl (.inr (.inl ()))) x) >>= k))
      rw [freeze_left]
      rfl
    · cases u
      obtain ⟨j,b⟩ := x
      have e : j=0 := Subsingleton.elim _ _; subst j
      change freeze T (if b=ct then pure true else OracleComp.lift
        (query (spec:=Source p) (.inl (.inr (.inr ()))) (0,b)) >>= fun v => move p ct z (k v)) =
        previous ct z (freeze T (OracleComp.lift (query (spec:=Source p) (.inl (.inr (.inr ()))) (0,b)) >>= k))
      rw [freeze_left,old_decap]
      split
      · rfl
      · rw [freeze_left]; exact congrArg _ (funext ih)
    · change freeze T (OracleComp.lift (query (spec:=Source p) (.inr d) x) >>= fun v => move p ct z (k v)) =
        previous ct z (freeze T (OracleComp.lift (query (spec:=Source p) (.inr d) x) >>= k))
      rw [freeze_right,freeze_right]
      exact ih _

theorem fixed_observer (p : Profile) (T : NoiseTape.Tables p) (A : Attacker p)
    (pk : Pub p) (ct : Body p × Salt p) (z : Field p) :
    freeze T (observer p A pk ct z) = Figure5MaskReplay.observer
      (pre (fun pub => freeze T (A pub))) (post (fun pub => freeze T (A pub))) pk ct z :=
  fixed_move p T ct z _

end
end Frodo.Security.Figure5CoeffForm
