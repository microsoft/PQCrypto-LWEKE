import SecurityProofs.Figure5.Algebraic
import SecurityProofs.Figure5.GameROM
import SecurityProofs.Figure5.GameSyntax

/-! Figure 5 first obtains the accept and reject hashes and then selects the
key. For the classical ROM experiment, selecting the address first and
looking up that one hash gives the same distribution under every adaptive
Figure 4 adversary, including when addresses coincide across queries. -/
namespace Frodo.Security.Figure5GameSelected
open Games OracleSpec OracleComp Figure5Game
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS Salt S α : Type} [DecidableEq C]

/-- The one final-hash address that determines the decapsulation reply. -/
def selectedDec (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (sk : SK × PK × S × D) (ct : C × Salt) : PublicComp (hashSpec D R K SS) SS := do
  let (sk,pk,fb,pkh) := sk
  let (c,salt) := ct
  let m := P.decrypt sk c
  let (r,k) ← originalQuery .G₂ (w.digest pkh ++ w.msg m ++ w.salt salt)
  let tail := if c = P.encrypt pk m r then w.key k else w.fallback fb
  originalQuery .F (w.ct c ++ w.salt salt ++ tail)

private theorem fixed_query (T : JointROM.Tables (hashSpec D R K SS))
    (i : HashIndex) (a : List Bool) :
    JointROM.fixed T (originalQuery (D:=D) (R:=R) (K:=K) (SS:=SS) i a) =
      pure (T i (show (hashSpec D R K SS).domain i from by cases i <;> exact a)) := by
  cases i with
  | G₁ => exact simulateQ_query _ (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .G₁) a)
  | G₂ => exact simulateQ_query _ (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .G₂) a)
  | F => exact simulateQ_query _ (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr .F) a)

theorem fixed_selectedDec (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (T : JointROM.Tables (hashSpec D R K SS)) (sk : SK × PK × S × D) (ct : C × Salt) :
    JointROM.fixed T (sfoDecAt P w sk ct) = JointROM.fixed T (selectedDec P w sk ct) := by
  obtain ⟨sk,pk,fb,pkh⟩ := sk
  obtain ⟨c,salt⟩ := ct
  let m := P.decrypt sk c
  let addr := w.digest pkh ++ w.msg m ++ w.salt salt
  let pre := w.ct c ++ w.salt salt
  change JointROM.fixed T (do let (r,k) ← originalQuery .G₂ addr
                              let yes ← originalQuery .F (pre ++ w.key k)
                              let no ← originalQuery .F (pre ++ w.fallback fb)
                              pure (if c = P.encrypt pk m r then yes else no)) =
    JointROM.fixed T (do let (r,k) ← originalQuery .G₂ addr
                         originalQuery .F (pre ++ (if c = P.encrypt pk m r then w.key k else w.fallback fb)))
  have b {X Y : Type} (p : PublicComp (hashSpec D R K SS) X) (f : X → PublicComp (hashSpec D R K SS) Y) :
      JointROM.fixed T (p >>= f) = JointROM.fixed T p >>= fun v => JointROM.fixed T (f v) := simulateQ_bind ..
  have fg2 : JointROM.fixed T (originalQuery (D:=D) (R:=R) (K:=K) (SS:=SS) .G₂ addr) = pure (T .G₂ addr) :=
    fixed_query T .G₂ addr
  have ff (x : List Bool) :
      simulateQ (idOracle ++ₛₒ JointROM.fixedHandler T) (originalQuery (D:=D) (R:=R) (K:=K) (SS:=SS) .F x) =
        pure (T .F x) :=
    fixed_query T .F x
  simp only [b, fg2, pure_bind]
  rcases hget : T .G₂ addr with ⟨r, k⟩
  by_cases ok : c = P.encrypt pk m r <;> simp [ok, JointROM.fixed, ff, pure_bind, map_pure]

variable [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [Fintype S] [Nonempty S]

def scheme (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) :
    KEM (hashSpec D R K SS) PK (SK × PK × S × D) (C × Salt) SS :=
  { saltedFO P w with decaps := selectedDec P w }

variable [DecidableEq Salt] [Fintype SS] [Nonempty SS] [Fintype D] [Fintype (R × K)]
  [Nonempty D] [Nonempty (R × K)] [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

private instance finiteOutput (i : HashIndex) : Fintype ((hashSpec D R K SS).range i) := by
  cases i <;> dsimp [hashSpec,OracleSpec.range] <;> infer_instance
private instance nonemptyOutput (i : HashIndex) : Nonempty ((hashSpec D R K SS).range i) := by
  cases i <;> dsimp [hashSpec,OracleSpec.range] <;> infer_instance

/-- Full output law of the literal and selected-address experiments. This
includes failures and requires no bound on the bitstring query domain. -/
theorem indCCA_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) :
    (evalDist (runROM (indCCA (saltedFO P w) u cap A))).run =
      (evalDist (runROM (indCCA (scheme P w) u cap A))).run := by
  apply ROMExt.runROM_congr; intro T
  exact congrArg OptionT.run (Figure5Algebraic.fixed_indCCA_congr T (saltedFO P w) (scheme P w)
    rfl (fun _ => rfl) (fixed_selectedDec P w T) u cap A)

end
end Frodo.Security.Figure5GameSelected
