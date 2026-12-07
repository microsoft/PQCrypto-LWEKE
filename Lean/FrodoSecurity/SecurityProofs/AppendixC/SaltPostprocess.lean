import SecurityProofs.AppendixC.STChallenge

/-! In the fresh-coin experiment each ciphertext is accompanied by a visible
independent salt. The IND adversary can generate that salt and forward its
underlying left-or-right challenge. A synchronized count preserves the exact
order of oracle calls and aborts, including over-budget inputs. -/
namespace Frodo.Security.SaltPostprocess
open Games STChallenge OracleComp OracleSpec SimOracle
noncomputable section

variable {ι : Type} {H : OracleSpec ι} {PK SK C M Salt : Type} {u cap : ℕ}

/-- Sample the visible auxiliary value before calling base encryption. -/
def prepend (P : Games.PKE H PK SK C M) (salt : PublicComp H Salt) : Games.PKE H PK SK (C × Salt) M where
  keygen := P.keygen
  encrypt pk m := do
    let s ← salt
    let c ← P.enc pk m
    return (c,s)
  decrypt sk ct := P.dec sk ct.1

private def compile (salt : PublicComp H Salt) (A : INDComp H u M (C × Salt) α) :
    Counter u cap → INDComp H u M C α :=
  A.construct' (fun v _ => pure v)
    (fun i t _ next st => match i, t, next with
      | .inl i, x, k => OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M C) (.inl i) x) >>= fun y => k y st
      | .inr (), (j,m₀,m₁), k => if room : (st.entries j).length < cap then do
          let s ← salt.liftComp (PublicOracles H ++ₒ cpaSpec u M C)
          let c ← OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁))
          k (c,s) (st.record j () room)
        else failure)
    (fun _ => failure)

def reduce (cap : ℕ) (salt : PublicComp H Salt) (A : (Fin u → PK) → INDComp H u M (C × Salt) Bool)
    (pub : Fin u → PK) : INDComp H u M C Bool := compile salt (A pub) (Hist.empty : Counter u cap)

theorem play_full (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (b : Bool)
    (st : Counter u cap) (j : Fin u) (m₀ m₁ : M) (full : ¬ (st.entries j).length < cap)
    (k : C → INDComp H u M C α) :
    play (cpaHandler P pub b) (OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M C)
      (.inr ()) (j,m₀,m₁)) >>= k) st = failure := by
  unfold play
  change (simulateQ (idOracle ++ₛₒ cpaHandler P pub b : QueryImpl _ (Handler H (Counter u cap))) ((liftM (query (spec:=PublicOracles H ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁))) >>= k)).run st = _
  rw [simulateQ_query_bind,StateT.run_bind]
  change (challenge j _ st >>= _) = _
  simp [challenge,full]

private theorem play_compile (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (b : Bool)
    (salt : PublicComp H Salt) (A : INDComp H u M (C × Salt) α) (st : Counter u cap) :
    play (cpaHandler P pub b) (compile salt A st) st = play (cpaHandler (prepend P salt) pub b) A st := by
  induction A using OracleComp.inductionOn generalizing st with
  | pure => rfl
  | failure => rfl
  | query_bind i t k ih =>
    cases i with
    | inl i =>
      change play _ (OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M C) (.inl i) t) >>= _) st =
        play _ (OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M (C × Salt)) (.inl i) t) >>= _) st
      rw [play_public,play_public]
      congr 1
      funext y
      exact ih y st
    | inr j =>
      cases j
      obtain ⟨j,m₀,m₁⟩ := t
      change play _ (if room : _ then _ else _) st = play _
        (OracleComp.lift (query (spec:=PublicOracles H ++ₒ cpaSpec u M (C × Salt)) (.inr ()) (j,m₀,m₁)) >>= k) st
      by_cases h : (st.entries j).length < cap
      · rw [dif_pos h,play_sample,play_challenge _ _ _ _ _ _ _ h]
        simp only [prepend,PKE.enc,bind_assoc,pure_bind]
        congr 1
        funext s
        rw [play_challenge _ _ _ _ _ _ _ h]
        congr 1
        funext c
        exact ih (c,s) _
      · rw [dif_neg h,play_full _ _ _ _ _ _ _ h]
        simp [play]

/-- Equality of the complete adaptive Figure 3 computations, with the same
public-key tuple and the same challenge bit for all users and challenges. -/
theorem indCPA_eq (P : Games.PKE H PK SK C M) (salt : PublicComp H Salt) (cap : ℕ)
    (A : (Fin u → PK) → INDComp H u M (C × Salt) Bool) :
    Games.indCPA (prepend P salt) u cap A = Games.indCPA P u cap (reduce cap salt A) := by
  simp only [Games.indCPA,reduce,play_compile,prepend]

end
end Frodo.Security.SaltPostprocess
