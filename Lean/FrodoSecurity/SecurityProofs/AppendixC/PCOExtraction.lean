import SecurityProofs.AppendixC.AdaptivePCO
import SecurityProofs.AppendixC.STFigure6

/-! An actual Figure 6 participant can answer the public ST plaintext check
using one coin-oracle call. The simulator below forwards public and challenge
queries and removes its PCO interface completely. -/
namespace Frodo.Security.PCOExtraction
open Games STU STChallenge OracleComp OracleSpec SimOracle
noncomputable section
variable {PK SK C M R Salt K : Type} {u cap : ℕ}
abbrev H (M Salt C R K : Type) := Oracles M Salt C R K
abbrev Full (u : ℕ) (M Salt C R K : Type) :=
  PublicOracles (H M Salt C R K) ++ₒ pcaSpec u M (C × Salt)
abbrev Short (u : ℕ) (M Salt C R K : Type) :=
  PublicOracles (H M Salt C R K) ++ₒ OWSpec u (C × Salt)

/-- Eliminate the plaintext-checking interface using G(m,salt) and public
re-encryption. All original challenge and public queries pass through. -/
def compile [DecidableEq C] (P : Base PK SK C M R) (pub : Fin u → PK)
    (p : OracleComp (Full u M Salt C R K) α) : OracleComp (Short u M Salt C R K) α :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .inl i,x,k => OracleComp.lift (query (spec := Short u M Salt C R K) (.inl i) x) >>= k
    | .inr (.inl ()),j,k => OracleComp.lift (query (spec := Short u M Salt C R K) (.inr ()) j) >>= k
    | .inr (.inr ()),(j,m,c,s),k => do
      let r ← OracleComp.lift (query (spec := Short u M Salt C R K) (.inl (.inr (.inl ()))) (m,s))
      k (decide (c = P.enc (pub j) m r))) failure

variable [Fintype M] [Nonempty M] [DecidableEq M] [Fintype Salt] [Nonempty Salt] [DecidableEq C]
abbrev Stored (PK SK : Type) (u : Nat) := Fin u → PK × (SK × PK)

def stepAt (P : Base PK SK C M R) (keys : Stored PK SK u)
    (q : OracleQuery (Full u M Salt C R K) β) (h : Hist u cap M) : PublicComp (H M Salt C R K) (β × Hist u cap M) :=
  ((idOracle ++ₛₒ pcaHandler (limit:=cap) (st (Salt:=Salt) (K:=K) P) keys : QueryImpl _ (Handler (H M Salt C R K) (Hist u cap M))).impl q).run h

private theorem lift_eq_coe {ι α : Type} {E : OracleSpec ι} (q : OracleQuery E α) : OracleComp.lift q = (liftM q : OracleComp E α) := rfl

theorem play_step (P : Base PK SK C M R) (keys : Stored PK SK u)
    (G : M → Salt → R) (F : M → (C × Salt) → K) (i : _) (x : (Full u M Salt C R K).domain i)
    (k : (Full u M Salt C R K).range i → OracleComp (Full u M Salt C R K) α) (h : Hist u cap M) :
    evaluate G F (play (pcaHandler (st P) keys) (OracleComp.lift (query i x) >>= k) h) =
    (do let z ← evaluate G F (stepAt P keys (query i x) h)
        evaluate G F (play (pcaHandler (st P) keys) (k z.1) z.2)) := by
  simp only [play, lift_eq_coe, simulateQ_query_bind, StateT.run_bind, Function.comp_apply,eval_bind]
  rfl

theorem eval_check (P : Base PK SK C M R) (keys : Stored PK SK u)
    (G : M → Salt → R) (F : M → (C × Salt) → K) (j : Fin u) (m : M) (c : C) (s : Salt)
    (h : Hist u cap M) :
    evaluate G F (stepAt P keys (query (spec:=Full u M Salt C R K) (.inr (.inr ())) (j,m,c,s)) h) =
      pure (decide (checked P G (keys j).2.2 (keys j).2.1 (c,s) = some m),h) := by
  change evaluate G F ((stDec P ((keys j).2.1,(keys j).2.2) (c,s)) >>= _) = _
  rw [eval_bind,st_dec_evaluates,pure_bind]
  rfl

private theorem eval_g_at (P : Base PK SK C M R) (keys : Stored PK SK u)
    (G : M → Salt → R) (F : M → (C × Salt) → K) (m : M) (s : Salt) (h : Hist u cap M) :
    evaluate G F (stepAt P keys (query (spec:=Full u M Salt C R K) (.inl (.inr (.inl ()))) (m,s)) h) = pure (G m s,h) := by
  let op := (OracleComp.lift (query (spec:=PublicOracles (H M Salt C R K)) (.inr (.inl ())) (m,s)))
  change evaluate G F ((StateT.lift op : Handler _ (Hist u cap M) R).run h) = _
  have ev : evaluate G F op = pure (G m s) := eval_g G F m s
  simp [StateT.run_lift,ev]

/-- Equality of the full attacker answer and the private challenge history,
conditional on the generated keys and a fixed G table where all the
re-encryptions in scope decrypt correctly. The F table is arbitrary. -/
theorem fixed_table_play (P : Base PK SK C M R) (keys : Stored PK SK u)
    (G : M → Salt → R) (F : M → (C × Salt) → K)
    (coherent : ∀ j, (keys j).2.2 = (keys j).1)
    (ok : ∀ j m s, P.dec (keys j).2.1 (P.enc (keys j).1 m (G m s)) = some m)
    (A : OracleComp (Full u M Salt C R K) α) (h : Hist u cap M) :
    evaluate G F (play (pcaHandler (st P) keys) A h) =
    evaluate G F (play (pcaHandler (st P) keys) (STFigure6.embed (compile P (fun j => (keys j).1) A)) h) := by
  classical
  induction A using OracleComp.inductionOn generalizing h with
  | pure z => rfl
  | failure => rfl
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      change evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inl i) x) >>= k) h) =
        evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inl i) x) >>= _) h)
      rw [play_step,play_step]
      congr 1; funext z; exact ih _ _
    | inr i => cases i with
      | inl un =>
        cases un
        change evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inr (.inl ())) x) >>= k) h) =
          evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inr (.inl ())) x) >>= _) h)
        rw [play_step,play_step]
        congr 1; funext z; exact ih _ _
      | inr un =>
        cases un
        rcases x with ⟨j,m,c,s⟩
        change evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inr (.inr ())) (j,m,c,s)) >>= k) h) =
          evaluate G F (play (pcaHandler (st (Salt:=Salt) (K:=K) P) keys) (OracleComp.lift (query (spec := Full u M Salt C R K) (.inl (.inr (.inl ()))) (m,s)) >>= _) h)
        rw [play_step,play_step,eval_check,eval_g_at,pure_bind,pure_bind]
        have pick : (checked P G (keys j).2.2 (keys j).2.1 (c,s) = some m) ↔ c = P.enc (keys j).1 m (G m s) := by
          rw [coherent, AdaptivePCO.checked_iff]
          exact ⟨And.left, fun e => ⟨e,e ▸ ok j m s⟩⟩
        simp only [pick]
        exact ih _ _

end
end Frodo.Security.PCOExtraction
