import SecurityProofs.AppendixC.STEventProgram

/-! Real encryption reads the coins at a single public-key-addressed
point. The fresh game draws independent coins and publishes the same salt. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec STChallenge UChallenge STCoinReplace STEventIND
noncomputable section
open scoped Classical
set_option linter.unusedSectionVars false

variable {PK SK C M S R α : Type} [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [SelectableType R]

def freshScheme (P : STU.Base PK SK C M R) (Salt : Type) [Fintype Salt] [Nonempty Salt] :
    Games.PKE (H (PK × M) Salt R) PK SK (C × Salt) M where
  keygen := liftM P.keygen
  encrypt pk m := do
    let s ← liftM (Games.uniform Salt)
    let r ← liftM ($ᵗ R)
    return (P.enc pk m r,s)
  decrypt sk ct := pure (P.dec sk ct.1)

theorem embed_public (P : Games.PKE (H (PK × M) S R) PK SK (C × S) M) (keys : Fin u → PK × SK)
    (i : ℕ ⊕ Unit) (x : (PublicOracles (H (PK × M) S R)).domain i)
    (k : (PublicOracles (H (PK × M) S R)).range i → Body u (PK × M) S R C α)
    (h : Seen u cap M) :
    Games.play (pcaHandler P keys) (STFigure6.embed (liftM (query (spec:=PublicOracles (H (PK × M) S R) ++ₒ OWSpec u (C × S)) (.inl i) x) >>= k)) h =
      (liftM (query (spec:=PublicOracles (H (PK × M) S R)) i x) >>= fun y => Games.play (pcaHandler P keys) (STFigure6.embed (k y)) h) := by
  change Games.play _ (liftM (query (spec:=(PublicOracles (H (PK × M) S R) ++ₒ pcaSpec u M (C × S))) (.inl i) x) >>= _) h = _
  simp only [Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change (((StateT.lift (OracleComp.lift (query i x))).run h) >>= _) = _
  simp only [StateT.run_lift,bind_assoc,pure_bind]
  rfl

theorem embed_challenge (P : Games.PKE (H (PK × M) S R) PK SK (C × S) M) (keys : Fin u → PK × SK)
    (j : Fin u) (k : C × S → Body u (PK × M) S R C α)
    (h : Seen u cap M) :
    Games.play (pcaHandler P keys) (STFigure6.embed (liftM (query (spec:=PublicOracles (H (PK × M) S R) ++ₒ OWSpec u (C × S)) (.inr ()) j) >>= k)) h =
      (if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let ct ← P.enc (keys j).1 m
        Games.play (pcaHandler P keys) (STFigure6.embed (k ct)) (h.record j m room)
       else failure) := by
  change Games.play _ (liftM (query (spec:=(PublicOracles (H (PK × M) S R) ++ₒ pcaSpec u M (C × S))) (.inr (.inl ())) j) >>= _) h = _
  simp only [Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change ((challenge j _ h) >>= _) = _
  by_cases room : (h.entries j).length < cap
  · simp only [challenge,dite_eq_left room,bind_assoc,pure_bind]; rfl
  · simp [challenge,room]

end
end Frodo.Security.GHS.Theorem7
