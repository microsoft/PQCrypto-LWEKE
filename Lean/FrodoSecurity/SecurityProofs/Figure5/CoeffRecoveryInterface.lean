import SecurityProofs.Figure5.MixtureList
import SecurityProofs.AppendixC.NoiseINDGame

/-! The ordinary one-challenge left-or-right tester for an adaptive list
program with access to the common Frodo noise oracle. -/
namespace Frodo.Security.Figure5CoeffRecovery
open Frodo Frodo.Ietf Games OracleComp OracleSpec Figure5Profile AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
variable {p : Profile} {X Y : Type}

abbrev ListProg (p : Profile) :=
  Pub p → Body p → OracleComp (profileOracle p) (List (Field p))

private abbrev IND (p : Profile) := NoiseINDGame.Calls p 1 (Field p) (Body p)

private def coinsIND (p : Profile) (q : ProbComp X) : OracleComp (IND p) X :=
  simulateQ ⟨fun | query n t => OracleComp.lift (query (spec:=IND p) (.inl (.inl (.inl n))) t)⟩ q

private def runList (p : Profile) (dummy : X) (q : OracleComp (profileOracle p) X) : OracleComp (IND p) X :=
  q.construct' pure (fun i x _ k => match i,x,k with
    | .inl d,s,f => OracleComp.lift (query (spec:=IND p) (.inr d) s) >>= f
    | .inr n,t,f => OracleComp.lift (query (spec:=IND p) (.inl (.inl (.inl n))) t) >>= f) (pure dummy)

/-- Exactly one challenge (zero message, fresh uniform target). A failed list
program returns the empty list before the membership test. -/
def tester (p : Profile) (g : ℕ) (B : ListProg p) (pub : Fin 1 → Pub p) : OracleComp (IND p) Bool := do
  let m ← coinsIND p (Games.uniform (Field p))
  let c ← OracleComp.lift (query (spec:=IND p) (.inl (.inr ())) ((0 : Fin 1),Vector.replicate p.secBytes 0,m))
  let xs ← runList p [] (B (pub 0) c)
  return decide (m ∈ xs.take g)

private theorem freeze_bind (T : NoiseTape.Tables p) (q : OracleComp (IND p) X)
    (f : X → OracleComp (IND p) Y) :
    NoiseINDGame.freeze T (q >>= f) = NoiseINDGame.freeze T q >>= fun x => NoiseINDGame.freeze T (f x) :=
  simulateQ_bind ..

private theorem freeze_coins (T : NoiseTape.Tables p) (q : ProbComp X) :
    NoiseINDGame.freeze T (coinsIND p q) = Figure5RevealIND.privateDraw q := by
  induction q using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n t f ih =>
    cases t
    change (OracleComp.lift (query (spec:=Figure5RevealIND.Env (Field p) (Body p)) (.inl (.inl n)) ()) >>= fun v => NoiseINDGame.freeze T (coinsIND p (f v))) =
      (OracleComp.lift (query (spec:=Figure5RevealIND.Env (Field p) (Body p)) (.inl (.inl n)) ()) >>= fun v => Figure5RevealIND.privateDraw (f v))
    congr 1
    exact funext ih

private theorem freeze_list (T : NoiseTape.Tables p) (dummy : X) (q : OracleComp (profileOracle p) X) :
    NoiseINDGame.freeze T (runList p dummy q) =
      Figure5RevealIND.privateDraw (Figure5RevealIND.repair dummy (NoiseTape.fixed T q)) := by
  induction q using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i t f ih =>
    rcases i with d|n
    · exact ih (T d t)
    · cases t
      change (OracleComp.lift (query (spec:=Figure5RevealIND.Env (Field p) (Body p)) (.inl (.inl n)) ()) >>= fun v => NoiseINDGame.freeze T (runList p dummy (f v))) =
        (OracleComp.lift (query (spec:=Figure5RevealIND.Env (Field p) (Body p)) (.inl (.inl n)) ()) >>= fun v =>
          Figure5RevealIND.privateDraw (Figure5RevealIND.repair dummy (NoiseTape.fixed T (f v))))
      congr 1
      exact funext ih

theorem fixed_tester (p : Profile) (T : NoiseTape.Tables p) (g : ℕ) (B : ListProg p) (pub : Fin 1 → Pub p) :
    NoiseINDGame.freeze T (tester p g B pub) =
      Figure5RevealListIND.adversary (Vector.replicate p.secBytes 0) g
        (fun pk c => NoiseTape.fixed T (B pk c)) pub := by
  unfold tester Figure5RevealListIND.adversary
  rw [freeze_bind,freeze_coins]
  congr 1
  funext m
  rw [freeze_bind]
  congr 1
  funext c
  rw [freeze_bind,freeze_list]
  congr 1
  funext xs
  simp only [NoiseINDGame.freeze,simulateQ_pure]
  congr 1
  by_cases h : m ∈ xs.take g <;> simp [h]

/-- Average signed scores for a possibly infinite hidden setup and take
the absolute advantage once, after the setup has been sampled. -/
theorem average_signed {T : Type} (π : PMF T) (event ind : T → ProbComp Bool) (z : ℝ)
    (point : ∀ t, NoiseMixture.atom (event t) ≤ NoiseSigned.signed (ind t) + z) :
    ((NoiseMixture.mixture π event) (some true)).toReal ≤ NoiseSignedAverage.mixedAdv π ind + z := by
  open NoiseMixture in
    have norm := AdaptiveNoise.mass_sum π
    have ev := NoiseMixture.sum_bounded π _ (fun t => NoiseMixture.atom_range (event t))
    have test := (NoiseMixture.sum_bounded π _ (fun t => NoiseMixture.atom_range (ind t))).mul_left 2
    have rhs := (test.sub norm).add (norm.mul_left z)
    simp only [mul_one] at rhs
    have bound : avg π (fun t => atom (event t)) ≤ 2*avg π (fun t => atom (ind t))-1+z := by
      rw [← ev.tsum_eq, ← rhs.tsum_eq]
      apply ev.summable.tsum_le_tsum _ rhs.summable
      intro t
      have term := mul_le_mul_of_nonneg_left (point t) (ENNReal.toReal_nonneg (a:=π t))
      change _ ≤ 2*((π t).toReal*atom (ind t)) - (π t).toReal + z*(π t).toReal
      convert term using 1
      unfold NoiseSigned.signed NoiseMixture.atom
      ring
    simp only [NoiseSignedAverage.mixedAdv,mixed_win]
    linarith [le_abs_self (avg π (fun t => atom (ind t))-1/2)]

end
end Frodo.Security.Figure5CoeffRecovery
