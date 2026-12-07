import SecurityProofs.Figure5.Mask

/-! Pass an adaptive, genuinely public prefix into a challenge-first
adversary. The suffix can use the true decapsulation oracle. Equality of the
whole game, including its failure probability, lets a single base
distinguisher cover public reads on either side of the challenge. -/
namespace Frodo.Security.Figure5MaskPublicPrefix
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA USimulation
open Figure5Mask (Oracles)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}

abbrev Pre (PK D R K SS X : Type) := PK → PublicComp (Oracles D R K SS) X
abbrev Post (PK D R K SS C S X : Type) := X → Observer PK D R K SS C S

def original (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X) : Attack 1 PK D R K SS C S :=
  fun pub => do
    let x ← Figure5Public.forward (ccaSpec 1 (C×S) SS) (pre (pub 0))
    Figure5DecapOnly.first (post x) pub

def joined (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X) : Observer PK D R K SS C S :=
  fun pk ct z => do
    let x ← Figure5Public.forward (ccaSpec 1 (C×S) SS) (pre pk)
    post x pk ct z

private theorem forward_cost (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ)
    (pre : PublicComp (Oracles D R K SS) X) (q : ℕ) (hp : Within (fun i => cost (.inl i)) pre q) :
    Within cost (Figure5Public.forward (ccaSpec 1 (C×S) SS) pre) q := by
  induction pre using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    exact ⟨hp.1, fun v => ih v _ (hp.2 v)⟩

theorem budget (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ)
    (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X) (u v : ℕ)
    (hp : ∀ pk, Within (fun i => cost (.inl i)) (pre pk) u)
    (hs : ∀ x pk ct z, Within cost (post x pk ct z) v) :
    ∀ pk ct z, Within cost (joined pre post pk ct z) (u+v) :=
  fun pk ct z => Within.bind (forward_cost cost (pre pk) u (hp pk)) (fun x => hs x pk ct z)

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
open private first_play from SecurityProofs.Figure5.DecapGuessCCA
open private play_then stages from SecurityProofs.Figure5.Prefix

private def issue (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (b : Bool) :
    PublicComp (Oracles D R K SS) ((C×S)×SS) := do
  let v ← (saltedFO P w).encaps pk
  let z ← liftM (uniform SS)
  return (v.1,if b then z else v.2)

private theorem score (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (ks : Keys 1 PK SK Z D) (b : Bool) (A : Observer PK D R K SS C S) :
    (Games.play (ccaHandler (saltedFO P w) ks b) (Figure5DecapOnly.first A (fun i => (ks i).1))
      (Hist.empty : Hist 1 1 (C×S)) >>= fun v => pure (v.1 == b)) =
    (issue P w (ks 0).1 b >>= fun e => Games.play (ccaHandler (saltedFO P w) ks b) (A (ks 0).1 e.1 e.2)
      (logged e.1) >>= fun v => pure (v.1 == b)) := by
  have hh := congrArg (fun q : PublicComp (Oracles D R K SS) Bool => q >>= fun v => pure (v == b)) (first_play b P w ks A)
  simpa only [issue,bind_assoc,pure_bind] using hh

theorem fixed_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X) (T : JointROM.Tables (Oracles D R K SS)) (v : Bool) :
    probOutput (JointROM.fixed T (indCCA (saltedFO P w) 1 1 (original pre post))) v =
      probOutput (JointROM.fixed T (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first (joined pre post)))) v := by
  rw [stages,stages]
  apply ProbCompLaws.output_bind_congr; intro b
  apply ProbCompLaws.output_bind_congr; intro ks
  simp only [original,play_then,bind_assoc,score,joined]
  let pk := (ks 0).1
  let pref := JointROM.fixed T (pre pk)
  let e := JointROM.fixed T (issue (SS:=SS) P w pk b)
  let rest := fun (x : X) (t : (C×S)×SS) =>
    JointROM.fixed T (Games.play (ccaHandler (saltedFO P w) ks b) (post x pk t.1 t.2) (logged t.1) >>= fun z => pure (z.1 == b))
  have comm := STChance.output_comm pref e rest v
  simpa only [pref,e,rest,pk,JointROM.fixed,simulateQ_bind,simulateQ_pure,Function.comp_def,bind_assoc] using comm

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
local instance directFin (i : HashIndex) : Fintype ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance
local instance directNe (i : HashIndex) : Nonempty ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance

theorem game_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X) :
    (evalDist (runROM (indCCA (saltedFO P w) 1 1 (original pre post)))).run =
      (evalDist (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first (joined pre post))))).run := by
  apply evalDist_ext_probEvent; intro v
  apply ROMExt.probOutput_congr
  exact fun T => fixed_law P w pre post T v

theorem legal (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) = 0) :
    probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first (joined pre post)))) = 0 :=
  (congrArg (fun d : PMF (Option Bool) => d none) (game_law P w pre post)).symm.trans ok

theorem advantage (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK D R K SS C S X)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) ok =
      indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5DecapOnly.first (joined pre post))))
        (legal P w pre post ok) := by
  have yes := congrArg (fun d : PMF (Option Bool) => (d (some true)).toReal) (game_law P w pre post)
  simp only [Games.indAdvantage_eq]
  change 2 * |(probOutput _ true).toReal - 1/2| = 2 * |(probOutput _ true).toReal - 1/2|
  rw [show (probOutput _ true).toReal = _ from yes]; rfl

end
end Frodo.Security.Figure5MaskPublicPrefix
