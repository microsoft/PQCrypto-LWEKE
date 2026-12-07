import SecurityProofs.AppendixC.STBaseIND
import SecurityProofs.AppendixC.USimulation

/-! The auxiliary random oracle is independent of every operation of the
unsalted base scheme. An ordinary IND attacker can implement it using only
private randomness, sampling once per new address and reusing cached answers. -/
namespace Frodo.Security.STBaseIND
open Games OracleComp OracleSpec STChallenge UChallenge
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R α β : Type} [DecidableEq D] [SelectableType R]

/-- The cache belongs to the attacker. Only a left-or-right query is forwarded
to the base challenger. A fresh G address consumes one private uniform R. -/
def cacheAt (B : INDComp (D →ₒ R) u M C α) : Cache D R → INDComp Trivial u M C α :=
  B.construct' (fun z _ => pure z) (fun i x _ next c => match i,x,next with
    | .inl (.inl n),t,k =>
        OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inl (.inl n)) t) >>= fun y => k y c
    | .inl (.inr ()),a,k => match c () a with
      | some r => k r c
      | none => do
        let r ← (liftM ($ᵗ R) : PublicComp Trivial R).liftComp (PublicOracles Trivial ++ₒ cpaSpec u M C)
        k r (c.cacheQuery () a r)
    | .inr (),x,k =>
        OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inr ()) x) >>= fun y => k y c)
    (fun _ => failure)

private theorem at_get (x : D) (k : R → INDComp (D →ₒ R) u M C α) (c : Cache D R) :
    cacheAt (OracleComp.lift (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C)
      (.inl (.inr ())) x) >>= k) c = (match c () x with
      | some r => cacheAt (k r) c
      | none => (liftM ($ᵗ R) : PublicComp Trivial R).liftComp (PublicOracles Trivial ++ₒ cpaSpec u M C) >>=
          fun r => cacheAt (k r) (c.cacheQuery () x r)) := rfl

def internalize (B : (Fin u → PK) → INDComp (D →ₒ R) u M C Bool) (pub : Fin u → PK) :
    INDComp Trivial u M C Bool := cacheAt (B pub) ∅

/-- Charge separate costs for auxiliary reads and left-or-right queries.
Private coins have zero cost. -/
def queryCost (aux challenge : ℕ) : ((ℕ ⊕ Unit) ⊕ Unit) → ℕ
  | .inl (.inl _) => 0
  | .inl (.inr _) => aux
  | .inr _ => challenge

private theorem private_cost (p : ProbComp α) (a b : ℕ) :
    USimulation.Within (queryCost a b)
      ((liftM p : PublicComp Trivial α).liftComp (PublicOracles Trivial ++ₒ cpaSpec u M C)) 0 := by
  induction p using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind n x k ih => exact ⟨Nat.zero_le _, fun y => ih y⟩

/-- The caller retains its challenge budget under internalization. Any
weight can be assigned to the ordinary game's dummy public interface. -/
theorem cache_budget (B : INDComp (D →ₒ R) u M C α) (c : Cache D R) (a b q : ℕ)
    (h : USimulation.Within (queryCost 0 b) B q) :
    USimulation.Within (queryCost a b) (cacheAt B c) q := by
  induction B using OracleComp.inductionOn generalizing q c with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hw,hk⟩ := h
    rcases i with (n|⟨⟩)|⟨⟩
    · exact ⟨hw,fun y => ih y c q (hk y)⟩
    · change USimulation.Within _ (cacheAt (OracleComp.lift
        (query (spec:=PublicOracles (D →ₒ R) ++ₒ cpaSpec u M C) (.inl (.inr ())) x) >>= k) c) q
      rw [at_get]
      cases e : c () x with
      | some r => exact ih r c q (hk r)
      | none =>
        apply USimulation.Within.mono (USimulation.Within.bind (private_cost ($ᵗ R) a b) (fun r => ih r _ q (hk r)))
        omega
    · exact ⟨hw,fun y => ih y c _ (hk y)⟩

theorem internalize_no_aux (B : (Fin u → PK) → INDComp (D →ₒ R) u M C Bool) (pub : Fin u → PK) :
    USimulation.Within (queryCost 1 0) (internalize B pub) 0 := by
  apply cache_budget
  induction (B pub) using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih =>
    rcases i with (n|⟨⟩)|⟨⟩ <;> exact ⟨Nat.zero_le _,ih⟩

variable [DecidableEq M] [DecidableEq S]

private theorem cache_play (P : STU.Base PK SK C M R) (pub : Fin u → PK) (b : Bool)
    (h : Counter u cap) (c : Cache (M × S) R) (B : INDComp (STCoinReplace.H M S R) u M C α)
    (post : α × Counter u cap → β) :
    close c (Games.play (cpaHandler (STCoinReplace.basePKE P) pub b) B h >>= fun v => pure (post v)) =
      close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (cacheAt B c) h >>= fun v => pure (post v)) := by
  induction B using OracleComp.inductionOn generalizing h c with
  | pure z =>
    change close c (Games.play _ (pure z) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ (pure z) h >>= _)
    simp [Games.play,close,StateT.run'_eq]
  | failure =>
    change close c (Games.play _ failure h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ failure h >>= _)
    simp [Games.play,close,StateT.run'_eq,StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with (n|⟨⟩)|⟨⟩
    · change close c (Games.play (cpaHandler (STCoinReplace.basePKE P) pub b) (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R) ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= k) h >>= fun v => pure (post v)) =
        close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (OracleComp.lift (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C)
        (.inl (.inl n)) x) >>= fun y => cacheAt (k y) c) h >>= fun v => pure (post v))
      rw [play_public, play_public, bind_assoc, bind_assoc]
      have h1 : close c ((OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) (.inl n) x)) >>=
          fun y => Games.play (cpaHandler (STCoinReplace.basePKE P) pub b) (k y) h >>= fun v => pure (post v)) =
          (liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
            close c (Games.play (cpaHandler (STCoinReplace.basePKE P) pub b) (k y) h >>= fun v => pure (post v)) :=
        UChallenge.close_draw c (liftM (query (spec:=unifSpec) n x)) _
      have h2 : close (∅ : Cache Unit Unit) ((OracleComp.lift (query (spec:=PublicOracles Trivial) (.inl n) x)) >>=
          fun y => Games.play (cpaHandler (plain P) pub b) (cacheAt (k y) c) h >>= fun v => pure (post v)) =
          (liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
            close (∅ : Cache Unit Unit) (Games.play (cpaHandler (plain P) pub b) (cacheAt (k y) c) h >>= fun v => pure (post v)) :=
        UChallenge.close_draw (∅ : Cache Unit Unit) (liftM (query (spec:=unifSpec) n x)) _
      rw [h1, h2]
      congr 1; funext y
      exact ih y h c
    · change close c (Games.play _ (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R) ++ₒ cpaSpec u M C)
        (.inl (.inr ())) x) >>= k) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _
        (cacheAt (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R) ++ₒ cpaSpec u M C)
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
      change close c (Games.play _ (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R) ++ₒ cpaSpec u M C)
        (.inr ()) (j,m₀,m₁)) >>= k) h >>= _) = close (∅ : Cache Unit Unit) (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁)) >>= _) h >>= _)
      by_cases room : (h.entries j).length < cap
      · rw [play_challenge _ _ _ _ _ _ _ room,play_challenge _ _ _ _ _ _ _ room]
        simp only [STCoinReplace.basePKE,plain,PKE.enc,bind_assoc,pure_bind,close_draw]
        congr 1; funext r
        exact ih _ _ c
      · rw [SaltPostprocess.play_full _ _ _ _ _ _ _ room,SaltPostprocess.play_full _ _ _ _ _ _ _ room]
        simp [close,StateT.run'_eq,StateT.run_failure']

private theorem keys_congr (d : ProbComp (PK × SK)) (n : ℕ)
    (f : (Fin n → PK × SK) → PublicComp (STCoinReplace.H M S R) α)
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
theorem internalize_indCPA (P : STU.Base PK SK C M R) (u cap : ℕ)
    (B : (Fin u → PK) → INDComp (STCoinReplace.H M S R) u M C Bool) :
    runROM (Games.indCPA (STCoinReplace.basePKE P) u cap B) =
      runROM (Games.indCPA (plain P) u cap (internalize B)) := by
  change close ∅ (Games.indCPA _ u cap B) = close (∅ : Cache Unit Unit) (Games.indCPA _ u cap _)
  simp only [Games.indCPA,close_draw]
  congr 1; funext b
  apply keys_congr P.keygen
  intro ks
  exact cache_play P (fun j => (ks j).1) b Hist.empty ∅ (B fun j => (ks j).1) _

end
end Frodo.Security.STBaseIND
