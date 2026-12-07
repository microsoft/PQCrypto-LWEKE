import SecurityProofs.Figure5.FreshAcceptGame

namespace Frodo.Security.Figure5FreshAccept
open Games OracleComp OracleSpec Figure5SimDec
open Figure5Public (addr)
open Figure5DecapGuess (Full)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]

theorem markedRows (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i) (v : (Pub D R K SS).range i)
    (rows : Rows R K) : mark (D:=D) (R:=R) (K:=K) (SS:=SS) i x (visibleRows rows) =
      visibleRows (extend i x v rows) := by
  ext a
  rcases i with n | (⟨⟩|⟨⟩|⟨⟩) <;> simp [mark,extend,visibleRows]

theorem score_pub (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i) (k : (Pub D R K SS).range i → OracleComp (Full D R K SS C S) X)
    (rows : Rows R K) :
    score P w decode pk sk d fb h (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) rows =
      (OracleComp.lift (query (spec:=Pub D R K SS) i x) >>= fun y =>
        score P w decode pk sk d fb h (k y) (extend i x y rows)) := by
  change (OracleComp.lift (query (spec:=Pub D R K SS) i x) >>= fun y =>
    watch (derived P w sk d) (accepts P pk sk h) (compile P w decode pk d fb h (k y) (extend i x y rows))
      (mark (D:=D) (R:=R) (K:=K) (SS:=SS) i x (visibleRows rows))) = _
  congr 1; funext y; rw [markedRows i x y]; rfl

theorem score_decap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (j : Fin 1) (ct : C×S) (k : Option SS → OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    let a := addr w (P.decrypt sk ct.1) ct.2 d
    let rest := hquery .F (endAddress P w decode pk d fb ct rows) >>= fun z =>
      score P w decode pk sk d fb h (k (some z)) rows
    score P w decode pk sk d fb h (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (j,ct)) >>= k) rows =
      if ct ∈ h.entries j then score P w decode pk sk d fb h (k none) rows else
        if a ∈ rows.map Prod.fst then rest else
        hquery .G₂ a >>= fun v => if ct.1 = P.encrypt pk (P.decrypt sk ct.1) v.1 then pure true else rest := by
  intro a rest
  change watch (derived P w sk d) (accepts P pk sk h)
    (if ct ∈ h.entries j then compile P w decode pk d fb h (k none) rows else _) (visibleRows rows) = _
  by_cases ban : ct ∈ h.entries j
  · rw [if_pos ban,if_pos ban]; rfl
  · rw [if_neg ban,if_neg ban]
    change (if a ∈ (visibleRows rows) then rest else
      hquery .G₂ a >>= fun v => if accepts P pk sk h (j,ct,rows) v.1 then pure true else rest) = _
    simp only [visibleRows,List.mem_toFinset,accepts,ban,not_false_eq_true,true_and,decide_eq_true_eq]

end
end Frodo.Security.Figure5FreshAccept
