import SecurityProofs.Figure5.SimDecGames

/-! Couple the G₂ reveal in the true decapsulation game to the public
re-encryption simulator, charging each of the two first-error monitors on
the simulated transcript. The two sides may abort and use private coins. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1500000
variable {PK SK C M S D R K Z SS X Y : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]

abbrev mass (p : ProbComp Bool) := probOutput p true
theorem draw_three (q : ProbComp X) (l r b c : X → ProbComp Bool)
    (h : ∀ x, mass (l x) ≤ mass (r x) + mass (b x) + mass (c x)) :
    mass (q >>= l) ≤ mass (q >>= r) + mass (q >>= b) + mass (q >>= c) := by
  simp only [mass,probOutput_bind_eq_tsum,← ENNReal.tsum_add]
  exact ENNReal.tsum_le_tsum fun x => (mul_le_mul_left' (h x) _).trans_eq (by simp [mul_add])

theorem run_public (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i)
    (k : (Pub D R K SS).range i → OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    run P w decode pk d fb h (liftM (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) rows =
      (OracleComp.lift (query i x) >>= fun v => run P w decode pk d fb h (k v) (extend i x v rows)) := rfl

theorem compile_public (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i)
    (k : (Pub D R K SS).range i → OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    compile P w decode pk d fb h (liftM (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) rows =
      (OracleComp.lift (query (spec:=Audit D R K SS C S) (.inl i) x) >>= fun v => compile P w decode pk d fb h (k v) (extend i x v rows)) := rfl

theorem detect_pub (test : Ghost C S R K → Open D R K SS Bool) (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i)
    (k : (Pub D R K SS).range i → OracleComp (Audit D R K SS C S) X) :
    detect test (OracleComp.lift (query (spec:=Audit D R K SS C S) (.inl i) x) >>= k) =
      (OracleComp.lift (query i x) >>= fun v => detect test (k v)) := rfl

theorem detect_ghost (test : Ghost C S R K → Open D R K SS Bool) (v : Ghost C S R K)
    (k : Unit → OracleComp (Audit D R K SS C S) X) :
    detect test (OracleComp.lift (query (spec:=Audit D R K SS C S) (.inr ()) v) >>= k) =
      (test v >>= fun b => if b then pure true else detect test (k ())) := rfl

private theorem watch_q (a : List Bool) (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i)
    (k : (Pub D R K SS).range i → Open D R K SS X) :
    Figure5SimReveal.watch a (OracleComp.lift (query i x) >>= k) =
      (if Figure5SimReveal.mark a i x then pure true else OracleComp.lift (query i x) >>= fun v => Figure5SimReveal.watch a (k v)) := rfl

private theorem real_q (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (a : List Bool)
    (i) (x : (Full D R K SS C S).domain i) (k : (Full D R K SS C S).range i → OracleComp (Full D R K SS C S) X) :
    reveal P w T pk sk d fb h a (liftM (query i x) >>= k) =
      (if gmark a i x then pure true else (reply P w T pk sk d fb h).impl (query i x) >>= fun v => reveal P w T pk sk d fb h a (k v)) := rfl

private theorem fixed_raw (T : Tables D R K SS) (i : ℕ ⊕ HashIndex) (x : (Pub D R K SS).domain i) :
    fixedTable T (OracleComp.lift (query (spec:=Pub D R K SS) i x)) =
      (idOracle ++ₛₒ Games.tableHandler T : QueryImpl (Pub D R K SS) ProbComp).impl (query i x) :=
  simulateQ_query _ _

private theorem run_decap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (j : Fin 1) (ct : C×S)
    (k : Option SS → OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    run P w decode pk d fb h (liftM (query (spec:=Full D R K SS C S) (.inr (.inr ())) (j,ct)) >>= k) rows =
    (if ct ∈ h.entries j then run P w decode pk d fb h (k none) rows else
      hquery .F (endAddress P w decode pk d fb ct rows) >>= fun z => run P w decode pk d fb h (k (some z)) rows) := rfl

private theorem compile_decap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (j : Fin 1) (ct : C×S)
    (k : Option SS → OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    compile P w decode pk d fb h (liftM (query (spec:=Full D R K SS C S) (.inr (.inr ())) (j,ct)) >>= k) rows =
    (if ct ∈ h.entries j then compile P w decode pk d fb h (k none) rows else
      OracleComp.lift (query (spec:=Audit D R K SS C S) (.inr ()) (j,ct,rows)) >>= fun _ =>
      OracleComp.lift (query (spec:=Audit D R K SS C S) (.inl (.inr .F)) (endAddress P w decode pk d fb ct rows)) >>= fun z =>
        compile P w decode pk d fb h (k (some z)) rows) := rfl

theorem fixed_hop (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (T : Tables D R K SS) (pk : PK) (sk : SK)
    (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (a : List Bool) (A : OracleComp (Full D R K SS C S) X)
    (rows : Rows R K) (ok : Aligned T rows) :
    mass (reveal P w T pk sk d fb h a A) ≤
      mass (fixedTable T (Figure5SimReveal.watch a (run P w decode pk d fb h A rows))) +
      mass (fixedTable T (detect (listedTest P w pk sk d) (compile P w decode pk d fb h A rows))) +
      mass (fixedTable T (detect (unlistedTest P w pk sk d) (compile P w decode pk d fb h A rows))) := by
  induction A using OracleComp.inductionOn generalizing rows with
  | pure | failure => change mass (pure false) ≤ _; simp [mass]
  | query_bind i x k ih =>
    rw [real_q P w T pk sk d fb h a i x k]
    rcases i with i | (⟨⟩ | ⟨⟩)
    · rw [run_public P w decode pk d fb h i x k rows,compile_public P w decode pk d fb h i x k rows,watch_q,detect_pub,detect_pub]
      rcases i with n | (⟨⟩ | ⟨⟩ | ⟨⟩)
      · simp only [gmark,Figure5SimReveal.mark,Bool.false_eq_true,if_false,fixed_bind,fixed_raw]
        exact draw_three _ _ _ _ _ (fun v => ih v rows ok)
      · simp only [gmark,Figure5SimReveal.mark,Bool.false_eq_true,if_false,fixed_bind,fixed_raw]
        exact ih (T.G₁ x) rows ok
      · by_cases eq : x = a
        · simp [gmark,Figure5SimReveal.mark,eq,mass,fixed_pure]
          exact (le_self_add).trans le_self_add
        · simp only [gmark,Figure5SimReveal.mark,decide_eq_true_eq,eq,if_false,fixed_bind,fixed_raw]
          exact ih (T.G₂ x) _ (push T rows ok x)
      · simp only [gmark,Figure5SimReveal.mark,Bool.false_eq_true,if_false,fixed_bind,fixed_raw]
        exact ih (T.F x) rows ok
    · change mass (failure : ProbComp Bool) ≤ _; simp [mass]
    · obtain ⟨j,ct⟩ := x
      rw [run_decap P w decode pk d fb h j ct k rows,compile_decap P w decode pk d fb h j ct k rows]
      simp only [gmark,Bool.false_eq_true,if_false,reply]
      by_cases banned : ct ∈ h.entries j
      · simpa only [banned,if_true,allowedDecaps,fixed_pure,pure_bind] using ih none rows ok
      · simp only [banned,if_false]
        erw [detect_ghost, detect_ghost]
        simp only [fixed_bind,listedTest,fixed_pure,pure_bind,fixed_unlisted,decide_eq_true_eq]
        by_cases wrong : ListedWrong P w pk sk d ct rows
        · simp only [wrong,if_true,fixed_pure,probOutput_pure_self,mass]
          exact probOutput_le_one.trans ((le_add_self).trans le_self_add)
        by_cases unseen : Unlisted P w T pk sk d ct rows
        · simp only [unseen,if_true,fixed_pure,probOutput_pure_self,mass]
          exact probOutput_le_one.trans le_add_self
        have same := fixed_eq P w decode left T pk sk d fb h j ct rows ok (fun e => e.2.elim wrong unseen)
        simp only [sim,banned,if_false,fixed_bind] at same
        rw [fixed_f,pure_bind,fixed_pure] at same
        rw [same,pure_bind]
        simp only [wrong,unseen,if_false,detect_pub,hquery,watch_q,Figure5SimReveal.mark,Bool.false_eq_true,fixed_bind,fixed_raw]
        exact ih (some (T.F (endAddress P w decode pk d fb ct rows))) rows ok

end
end Frodo.Security.Figure5SimDec
