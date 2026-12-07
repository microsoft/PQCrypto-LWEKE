import SecurityProofs.Figure5.FreshAcceptSteps
import SecurityProofs.Figure5.FreshAcceptAverage
import SecurityProofs.Figure5.SimDecGames

namespace Frodo.Security.Figure5FreshAccept
open Games OracleComp OracleSpec Figure5SimDec JointROM USimulation UCCAAverage
open Figure5Public (addr initial)
open Figure5DecapGuess (Full)
open Figure5DecapGuessCCA (Observer setup)
open Figure5DecapGuessROMGame (logged)
open Figure5DecapPatch (bindsDerivation)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]

/-- The private detector in the public-decapsulation comparison and the
bounded silent-probe monitor are the same program on the compiler output.
The entire public G₂ transcript is kept, including repeated queries. -/
theorem detect_unlisted (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) (rows : Rows R K) :
    detect (unlistedTest P w pk sk d) (compile P w decode pk d fb h A rows) =
      score P w decode pk sk d fb h A rows := by
  induction A using OracleComp.inductionOn generalizing rows with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with i | (⟨⟩|⟨⟩)
    · erw [score_pub P w decode pk sk d fb h i x k rows]
      change (OracleComp.lift (query (spec:=Pub D R K SS) i x) >>= fun v =>
        detect _ (compile P w decode pk d fb h (k v) (extend i x v rows))) = _
      congr 1; funext v; exact ih v _
    · rfl
    · obtain ⟨j,ct⟩ := x
      erw [score_decap P w decode pk sk d fb h j ct k rows]
      change detect _ (if ct ∈ h.entries j then compile P w decode pk d fb h (k none) rows else _) = _
      by_cases ban : ct ∈ h.entries j
      · rw [if_pos ban,if_pos ban]; exact ih none rows
      · rw [if_neg ban,if_neg ban]
        let a := addr w (P.decrypt sk ct.1) ct.2 d
        let eat := fun z : SS => detect (unlistedTest P w pk sk d) (compile P w decode pk d fb h (k (some z)) rows)
        change (unlistedTest P w pk sk d (j,ct,rows) >>= fun y =>
          if y then pure true else hquery .F (endAddress P w decode pk d fb ct rows) >>= eat) = _
        have recur : eat = fun z => score P w decode pk sk d fb h (k (some z)) rows := funext fun z => ih (some z) rows
        rw [recur]
        unfold unlistedTest
        by_cases old : a ∈ rows.map Prod.fst
        · simp only [a] at old; simp [old]
        · simp only [a] at old; simp [old,bind_assoc]

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS]

theorem round_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (A : Observer PK D R K SS C S) (keys : PK×SK) (fb : Z) (m : M) (s : S) :
    auditRound P w decode A (unlistedTest P w) keys.1 keys.2 fb m s =
      round P w decode A keys fb m s := by
  unfold auditRound round
  congr 1; funext d
  congr 1; funext v; rcases v with ⟨r,k⟩
  dsimp only
  exact congrArg (fun f : SS → PublicComp (Raw D R K SS) Bool => (liftM (uniform SS) : PublicComp (Raw D R K SS) SS) >>= f) (funext fun z => detect_unlisted P w decode keys.1 keys.2 d fb _ (A keys.1 _ z) []) 

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R]
  [Fintype K] [Nonempty K] [SelectableType (R×K)] [SelectableType SS]
  [Fintype PK] [Fintype SK]

/-- This probability is the actual unlisted term in the public-decapsulation
hop, averaged over its key generation and genuine encryption. -/
theorem audit_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (binds : bindsDerivation w)
    (decode : Bits → Option M) (A : Observer PK D R K SS C S) (q : ℕ)
    (budget : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) q)
    (ε : PK → ℝ) (nn : ∀ pk, 0 ≤ ε pk)
    (risk : ∀ pk t c, Figure5CipherAtom.atom P pk t c ≤ ε pk) :
    (probOutput (auditGame P w decode A (unlistedTest P w)) true).toReal ≤
      (q:ℝ)*expect P.keygen (fun ks => ε ks.1) := by
  have eq : auditGame P w decode A (unlistedTest P w) = game P w decode A := by
    unfold auditGame game; congr 1
    funext v; rcases v with ⟨keys,fb,m,s⟩
    exact congrArg (fun f : PublicComp (Raw D R K SS) Bool => runROM f) (round_eq P w decode A keys fb m s)
  rw [eq]
  exact average P w binds decode A q budget ε nn risk

end
end Frodo.Security.Figure5FreshAccept
