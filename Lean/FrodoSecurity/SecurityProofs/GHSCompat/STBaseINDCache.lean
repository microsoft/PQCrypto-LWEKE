import SecurityProofs.AppendixC.STBaseINDCache

/-! The auxiliary random oracle is independent of every operation of the
unsalted base scheme. An ordinary IND attacker can implement it using only
private randomness, sampling once per new address and reusing cached answers. -/
namespace Frodo.Security.STBaseIND
open Games OracleComp OracleSpec STChallenge UChallenge
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M D R α β : Type} [DecidableEq D] [SelectableType R]

open private at_get from SecurityProofs.AppendixC.STBaseINDCache

/-- Base IND-CPA with an independent public oracle on arbitrary addresses. -/
def auxiliary (D : Type) (P : STU.Base PK SK C M R) : PKE (D →ₒ R) PK SK C M where
  keygen := liftM P.keygen
  encrypt pk m := do return P.enc pk m (← liftM ($ᵗ R))
  decrypt sk c := pure (P.dec sk c)

private theorem cache_play (P : STU.Base PK SK C M R) (pub : Fin u → PK) (b : Bool)
    (h : Counter u cap) (c : Cache D R) (B : INDComp (D →ₒ R) u M C α)
    (post : α × Counter u cap → β) :
    close c (Games.play (cpaHandler (auxiliary D P) pub b) B h >>= fun v => pure (post v)) =
      close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (cacheAt B c) h >>= fun v => pure (post v)) := by
  induction B using OracleComp.inductionOn generalizing h c with
  | pure z =>
    change close c (Games.play _ (pure z) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ (pure z) h >>= _)
    simp [Games.play,close,StateT.run'_eq]
  | failure =>
    change close c (Games.play _ failure h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ failure h >>= _)
    simp [Games.play,close,StateT.run'_eq]
  | query_bind i x k ih =>
    rcases i with (n|⟨⟩)|⟨⟩
    · change close c (Games.play (cpaHandler (auxiliary D P) pub b) (OracleComp.lift (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= k) h >>= fun v => pure (post v)) =
        close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= fun y => cacheAt (k y) c) h >>= fun v => pure (post v))
      rw [play_public, play_public, bind_assoc, bind_assoc]
      have h1 : close c ((OracleComp.lift (query (spec:=PublicOracles (D →ₒ R)) (.inl n) x)) >>=
          fun y => Games.play (cpaHandler (auxiliary D P) pub b) (k y) h >>= fun v => pure (post v)) =
          (liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
            close c (Games.play (cpaHandler (auxiliary D P) pub b) (k y) h >>= fun v => pure (post v)) :=
        UChallenge.close_draw c (liftM (query (spec:=unifSpec) n x)) _
      have h2 : close (∅ : Cache Unit Unit) ((OracleComp.lift (query (spec:=PublicOracles Trivial) (.inl n) x)) >>=
          fun y => Games.play (cpaHandler (plain P) pub b) (cacheAt (k y) c) h >>= fun v => pure (post v)) =
          (liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
            close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (cacheAt (k y) c) h >>= fun v => pure (post v)) :=
        UChallenge.close_draw (∅ : Cache Unit Unit) (liftM (query (spec:=unifSpec) n x)) _
      rw [h1, h2]
      congr 1; funext y
      exact ih y h c
    · change close c (Games.play _ (OracleComp.lift (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C)
        (.inl (.inr ())) x) >>= k) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _
        (cacheAt (OracleComp.lift (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C)
          (.inl (.inr ())) x) >>= k) c) h >>= _)
      rw [play_public,bind_assoc,at_get]
      cases e : c () x with
      | some r =>
        change close c (read x >>= _) = _
        rw [close_hit c x r e]
        exact ih r h c
      | none =>
        change close c (read x >>= _) = _
        rw [close_miss c x e,play_sample,bind_assoc,close_draw]
        congr 1; funext r
        exact ih r h _
    · obtain ⟨j,m₀,m₁⟩ := x
      change close c (Games.play _ (OracleComp.lift (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C)
        (.inr ()) (j,m₀,m₁)) >>= k) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁)) >>= _) h >>= _)
      by_cases room : (h.entries j).length < cap
      · rw [play_challenge _ _ _ _ _ _ _ room,play_challenge _ _ _ _ _ _ _ room]
        simp only [auxiliary,plain,PKE.enc,bind_assoc,pure_bind,close_draw]
        congr 1; funext r
        exact ih _ _ c
      · rw [SaltPostprocess.play_full _ _ _ _ _ _ _ room,SaltPostprocess.play_full _ _ _ _ _ _ _ room]
        simp [close,StateT.run'_eq]

private theorem keys_congr (d : ProbComp (PK × SK)) (n : ℕ)
    (f : (Fin n → PK × SK) → PublicComp (D →ₒ R) α)
    (g : (Fin n → PK × SK) → PublicComp Trivial α)
    (eq : ∀ ks, close ∅ (f ks) = close (∅ : Cache Unit Unit) (g ks)) :
    close ∅ (drawKeys (liftM d) n >>= f) = close (∅ : Cache Unit Unit) (drawKeys (liftM d) n >>= g) := by
  induction n with
  | zero => simpa only [drawKeys,pure_bind] using eq Fin.elim0
  | succ n ih =>
    simp only [drawKeys,bind_assoc,pure_bind,close_draw]
    congr 1; funext k
    exact ih _ _ (fun ks => eq (Fin.cases k ks))

/-- Exact equality of closed IND programs, including every win, loss and abort. -/
theorem internalize_auxiliary (P : STU.Base PK SK C M R) (u cap : ℕ)
    (B : (Fin u → PK) → INDComp (D →ₒ R) u M C Bool) :
    runROM (Games.indCPA (auxiliary D P) u cap B) =
      runROM (Games.indCPA (plain P) u cap (internalize B)) := by
  change close ∅ (Games.indCPA _ u cap B) = close (∅ : Cache Unit Unit) (Games.indCPA _ u cap _)
  simp only [Games.indCPA,close_draw]
  congr 1; funext b
  apply keys_congr P.keygen
  intro ks
  exact cache_play P (fun j => (ks j).1) b Hist.empty ∅ (B fun j => (ks j).1) _

end
end Frodo.Security.STBaseIND
