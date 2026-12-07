import SecurityProofs.Figure5.DecapGuess
import SecurityProofs.Figure5.DecapGuessROMGap

/-! The public-oracle experiment immediately after a single challenge.
The observer may next issue raw G₁, G₂, F and same-user decapsulation
queries in arbitrary order. -/
namespace Frodo.Security.Figure5DecapGuessROMGame
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapPatch Figure5DecapExclusion
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {PK SK C M S D R K Z SS X : Type}
  [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
private abbrev H (D R K SS : Type) := hashSpec D R K SS

def logged (ct : C×S) : Hist 1 1 (C×S) := Hist.empty.record 0 ct (by exact Nat.zero_lt_succ 0)

private def service (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK)
    (d : D) (fb : Z) (h : Hist 1 cap (C×S)) : QueryImpl (Full D R K SS C S) (PublicComp (H D R K SS)) where
  impl | query i x => match i,x with
    | .inl i,x => OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) i x)
    | .inr (.inl ()),_ => failure
    | .inr (.inr ()),(j,ct) => allowedDecaps (saltedFO P w) (fun _ : Fin 1 => (sk,pk,fb,d)) h j ct

def post (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK)
    (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (A : OracleComp (Full D R K SS C S) X) :
    PublicComp (H D R K SS) X := simulateQ (service P w pk sk d fb h) A

private def postHit (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK)
    (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (a : List Bool) (A : OracleComp (Full D R K SS C S) X) :
    PublicComp (H D R K SS) Bool :=
  A.construct' (fun _ => pure false) (fun i x _ k => if gmark a i x then pure true else
    (service P w pk sk d fb h).impl (query i x) >>= k) (pure false)

private theorem fix_service (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (i) (x : (Full D R K SS C S).domain i) :
    fixedTable T ((service P w pk sk d fb h).impl (query i x)) = (reply P w T pk sk d fb h).impl (query i x) := by
  rcases i with (n | (⟨⟩ | ⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
  · exact simulateQ_query _ (query (spec:=PublicOracles (H D R K SS)) (.inl n) x)
  · exact fixed_g1 T x
  · exact fixed_g2 T x
  · exact fixed_f T x
  · rfl
  · obtain ⟨j,ct⟩ := x; rfl

theorem fixed_post (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) :
    fixedTable T (post P w pk sk d fb h A) = eval P w T pk sk d fb h A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    simp only [post,eval,simulateQ_query_bind,fixed_bind,fix_service]
    congr 1; exact funext ih

private theorem fixed_hit (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (a : List Bool) (A : OracleComp (Full D R K SS C S) X) :
    fixedTable T (postHit P w pk sk d fb h a A) = reveal P w T pk sk d fb h a A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    change fixedTable T (if gmark a i x then _ else _) = (if gmark a i x then _ else _)
    split
    · rfl
    · rw [fixed_bind,fix_service]; congr 1; exact funext ih

variable [Fintype SS] [Nonempty SS]
abbrev After (D R K SS C S : Type) := C×S → SS → OracleComp (Full D R K SS C S) Bool

/-- Supply the honest or independent challenge word, then run all subsequent
queries against the common public table and blacklist the issued ciphertext. -/
def round (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (A : After D R K SS C S) (b : Bool) :
    PublicComp (H D R K SS) Bool := do
  let d ← hquery .G₁ (w.pk pk)
  let (r,k) ← hquery .G₂ (addr w m s d)
  let ct := (P.encrypt pk m r,s)
  let z ← if b then liftM (uniform SS) else hquery .F (finish w ct (.inl k))
  post P w pk sk d fb (logged ct) (A ct z)

/-- Observe the first explicit G₂ query at the honest digest/message/salt
address in the independent-key branch. -/
def exposed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (A : After D R K SS C S) :
    PublicComp (H D R K SS) Bool := do
  let d ← hquery .G₁ (w.pk pk)
  let (r,_) ← hquery .G₂ (addr w m s d)
  let ct := (P.encrypt pk m r,s)
  let z ← liftM (uniform SS)
  postHit P w pk sk d fb (logged ct) (addr w m s d) (A ct z)

private def readout (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (A : After D R K SS C S)
    (T : Tables D R K SS) (z : SS) :=
  let d := T.G₁ (w.pk pk)
  let ct := challengeCT P w T pk d m s
  Pr (eval P w T pk sk d fb (logged ct) (A ct z))

theorem fixed_draw (T : Tables D R K SS) (p : ProbComp X) : fixedTable T (liftM p) = p :=
  UChallengeGame.unif_forward _ _

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

/-- Honest keypair, fallback, message and salt fixed independently of
the public tables. The digest is computed from those tables in both runs. -/
theorem round_gap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (inj : Function.Injective w.key)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (A : After D R K SS C S)
    (qF : ℕ) (bound : ∀ ct z, USimulation.Within fCost (A ct z) qF) :
    |Pr (runROM (round P w pk sk fb m s A false)) - Pr (runROM (round P w pk sk fb m s A true))| ≤
      Pr (runROM (exposed P w pk sk fb m s A)) + (qF:ℝ)/Fintype.card K := by
  apply Figure5DecapGuessROM.conditional_gap (w.pk pk) (addr w m s)
    (fun r k => finish w (P.encrypt pk m r,s) (.inl k)) _ _ _ (readout P w pk sk fb m s A)
  · intro T
    simp only [round, fixed_bind, fixed_g1, fixed_g2, pure_bind, Bool.false_eq_true, if_false,
      fixed_f, fixed_post, readout, challengeCT, bind_assoc]
    rfl
  · intro T
    simp only [round, fixed_bind, fixed_g1, fixed_g2, pure_bind, if_true, fixed_draw, fixed_post,
      readout, challengeCT, bind_assoc]
    exact UCCAAverage.uniform_mass _ _
  · intro T
    let d := T.G₁ (w.pk pk)
    let a := addr w m s d
    let ct := challengeCT P w T pk d m s
    have h := fixed_gap P w bd bf inj T pk sk d fb m s (logged ct) (by simp [logged, Hist.record, ct])
      (A ct) qF (bound ct)
    dsimp only at h ⊢
    simp only [exposed, fixed_bind, fixed_g1, fixed_g2, pure_bind, fixed_draw, fixed_hit, Pr,
      UCCAAverage.uniform_mass]
    simp only [readout, challengeCT, patchF, patchG, Function.update_self, d, a, ct, Pr] at h ⊢
    convert h using 2
    rw [fixed_g1, pure_bind, fixed_g2, pure_bind]
    exact UCCAAverage.uniform_mass _ true

end
end Frodo.Security.Figure5DecapGuessROMGame
