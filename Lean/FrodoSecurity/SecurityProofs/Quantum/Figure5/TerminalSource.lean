import SecurityProofs.Quantum.Figure5.MeasuredChallengeCPA
import SecurityProofs.Quantum.Figure5.ExtractTerminalTransport
import SecurityProofs.Quantum.Figure5.ExtractTerminalZero
import SecurityProofs.Quantum.Figure5.ChallengeAverage

/-! A single legal terminal request chosen from the public key, challenge
ciphertext and displayed session key. The decision tests the returned key
together with the adversary's untouched quantum workspace. -/
namespace Frodo.Security.Figure5MeasuredCCA.TerminalSource
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QROM
open Figure5ExtractSchedule (ResponseTest ResponseFamily measuredExperiment finalSchedule)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
local instance (priority := 2000) deriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
set_option maxRecDepth 6500
set_option maxHeartbeats 240000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Policy (p : Profile) (Z : Type) [Fintype Z] :=
  Pub p → (c : Body p) → (s : Salt p) → Field p → ResponseTest p Z (c,s)

def family (A : Policy p Z) : ResponseFamily p Z := fun pk c s z _ => A pk c s z

def tail (A : Policy p Z) : ChallengeCPA.Tail p Z := fun pk ch z =>
  let t := A pk ch.1 ch.2 z
  .decap t.ct (fun k => .done (k.elim ∅ t.visible))

theorem bounded (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : Policy p Z)
    (b : Budget) (one : 1≤b.qD) : boundedStrategy (ChallengeCPA.strategy ψ unit (tail A)) b := by
  intro pk
  change ∀ c k, 0 < b.qD ∧ ∀ _ : Option (Field p), True
  exact fun _ _ => ⟨one,fun _ => trivial⟩

open private Figure5MeasuredCCA.dummySecret from SecurityProofs.Quantum.Figure5.MeasuredPublic

theorem conditional (pr : Ietf.Primitives) (fb : Field p) (ψ : Pub p → State Z) (A : Policy p Z) (w : Z)
    (pk : Pub p) (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p) (a : Derive p) (y : Pair p) :
    ChallengeCPA.score pr fb ψ (tail A) w pk c s z g f a y =
      let t := A pk c s z
      Measured.run .sim pr (Figure5ExtractSchedule.terminal
        (wireRequest p pk (Figure5MeasuredCCA.dummySecret p) (g pk) fb t.ct (rawFinal p f)) t.visible)
        (Figure5ExtractReply.pinned a y (ψ pk)) := by
  let t := A pk c s z
  have legal : ¬some (c,s)=some (A pk c s z).ct := fun e => t.legal (Option.some.inj e).symm
  simp only [ChallengeCPA.score,tail,lower,legal,if_false,Option.elim_some]
  exact Figure5ExtractSchedule.terminal_tag pr _ t.visible y _

theorem experiment_eq (pr : Ietf.Primitives) (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (w : Z) :
    ChallengeCPA.experiment pr fb ψ unit (tail A) w =
      measuredExperiment pr (fun _ => Figure5MeasuredCCA.dummySecret p) fb ψ unit (family A) := by
  funext pk c s z g f a y
  unfold ChallengeCPA.experiment measuredExperiment
  congr 1
  exact congrArg ENNReal.ofReal (conditional pr fb ψ A w pk c s z g f a y)

def issued (pr : Ietf.Primitives) (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (bit : Bool) : ℝ := Hybrid.win
      (Figure5ExtractGame.game pr (seededKeys p pr)
        (measuredExperiment pr (fun _ => Figure5MeasuredCCA.dummySecret p) fb ψ unit (family A)) bit)

theorem simulated (base : Ietf.Primitives) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (w : Z) (bit : Bool) :
    simulatedGame base (ChallengeCPA.strategy ψ unit (tail A)) bit w =
      mean (tableLaw p) (fun T => mean (flat (Field p)) (fun fb => issued (primitives p base T) fb ψ unit A bit)) := by
  rw [ChallengeCPA.simulated_game]
  simp only [experiment_eq,issued]

theorem simulated_zero (base : Ietf.Primitives) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (w : Z) :
    simulatedGame base (ChallengeCPA.strategy ψ unit (tail A)) true w =
      simulatedGame base (ChallengeCPA.strategy ψ unit (tail A)) false w := by
  rw [simulated,simulated]
  apply congrArg (mean (tableLaw p)); funext T
  apply congrArg (mean (flat (Field p))); funext fb
  exact congrArg Hybrid.win (Figure5ExtractSchedule.terminal_zero (primitives p base T) (seededKeys p _) _ fb ψ unit (family A))

/-- A challenge-first source program with a single legal decapsulation and
no external F call. The simulated game contributes exactly zero. -/
theorem source_loss (base : Ietf.Primitives) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (w : Z) (b : Budget) (one : 1≤b.qD) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (delta : table4 p ≤ b.delta) :
    let P := ChallengeCPA.strategy ψ unit (tail A)
    |sourceGame base P true-sourceGame base P false| ≤ simulationLoss b+correctnessLoss b := by
  have h := cca_eq5 base _ b (bounded ψ unit A b one) w spread delta
  rwa [simulated_zero base ψ unit A w,sub_self,abs_zero,zero_add] at h

/-- The reduction's seeded-PKE tester for each frozen expansion and fallback
key. Its three internal oracle calls implement the single decapsulation. -/
def tester (pr : Ietf.Primitives) (fb : Field p) (ψ : Pub p → State Z)
    (unit : ∀ pk, ‖ψ pk‖=1) (A : Policy p Z) :=
  Figure5ExtractCPA.WithAccess.tester (Figure5ExtractFlag.access Figure5ExtractReply.mode) pr
    (Figure5ExtractSchedule.attack pr fb (finalSchedule ψ unit (family A)))

theorem to_pke (base : Ietf.Primitives) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) (w : Z) (b : Budget) (one : 1≤b.qD)
    (depth : 3≤b.depth) (queries : 3≤b.totalQueries) (messages : (b.messages:ℕ) = Fintype.card (Field p))
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta) :
    let P := ChallengeCPA.strategy ψ unit (tail A)
    |sourceGame base P true-sourceGame base P false| ≤ theorem2Bound b
      (mean (tableLaw p) (fun T => let pr := primitives p base T
        mean (flat (Field p)) (fun fb => seededAdv pr (seededKeys p pr) (tester pr fb ψ unit A)))) := by
  apply ChallengeCPA.source_bound base ψ unit (tail A) w b (bounded ψ unit A b one) spread delta
    (fun T fb => let pr := primitives p base T; seededAdv pr (seededKeys p pr) (tester pr fb ψ unit A))
  · intro T fb; unfold seededAdv; positivity
  · intro T fb
    dsimp only
    rw [experiment_eq]
    exact Figure5ExtractSchedule.terminal_amended _ _ _ fb ψ unit (family A) b depth queries messages

open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

private theorem mean_program {S M : Type} [Fintype S] [DecidableEq S] [Fintype M] [Nonempty M]
    (x : S) (K : (S → M) → M → ℝ) :
    mean (flat (S→M)) (fun f => K f (f x)) =
      mean (flat M) (fun z => mean (flat (S→M)) (fun f => K (Function.update f x z) z)) := by
  have h := congrArg (fun D : PMF ((S→M) × M) => mean D (fun t => K t.1 t.2))
    (Figure5FreshMatrixOracle.program x (fun f z => PMF.pure (f,z)))
  simpa only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure] using h

private def decision (pr : Ietf.Primitives) (ks : Figure5ChallengeFirstNoF.Keypair p) (A : Policy p Z)
    (ψ : Pub p → State Z) (g : G₁ p) (h : G₂ p) (c : Body p) (s : Salt p) (f : F p) (z : Field p) : ℝ :=
  let t := A ks.1 c s z
  let o := Figure5ChallengeFirstNoF.allowed pr ks g h f (c,s) t.ct
  acceptMass (o.elim ∅ t.visible) (ψ ks.1)

private theorem fixed_draw (pr : Ietf.Primitives) (r : Seed p) (seed : Ietf.Bytes 16)
    (fb m : Field p) (s : Salt p) (g : G₁ p) (h : G₂ p) (ψ : Pub p → State Z) (A : Policy p Z) :
    let u := fun d f => setup pr (r,seed,fb,m,s,d) g f
    let R := fun bit d f => direct pr (u d f) bit h (.challenge (tail A (u d f).pk)) none (ψ (u d f).pk)
    mean (flat (Field p)) (fun d => mean (flat (F p)) (R true d)) =
      mean (flat (Field p)) (fun d => mean (flat (F p)) (R false d)) := by
  intro u R
  let o := AlgebraicIetf.ops p pr
  let keys := Algebraic.pkeKeygen o (o.matrixSeed seed) r
  let ks : Figure5ChallengeFirstNoF.Keypair p := (keys.1,keys.2,fb)
  let y := h (g ks.1,m,s)
  let c := (pke p pr).encrypt ks.1 m y.1
  let x : Final p := (c,s,y.2)
  let K := decision pr ks A ψ g h c s
  have score (bit : Bool) (d : Field p) (f : F p) : R bit d f = K f (if bit then f x else d) := by
    let z := if bit then f x else d
    let t := A ks.1 c s z
    change acceptMass ((if some (c,s)=some t.ct then none else
      some (Figure5ChallengeFirstNoF.dec pr ks g h f t.ct)).elim ∅ t.visible) (ψ ks.1) =
      acceptMass ((Figure5ChallengeFirstNoF.allowed pr ks g h f (c,s) t.ct).elim ∅ t.visible) (ψ ks.1)
    have off : ¬some (c,s)=some t.ct := fun e => t.legal (Option.some.inj e).symm
    rw [if_neg off,Figure5ChallengeFirstNoF.allowed,if_neg t.legal]
  change mean (flat (Field p)) (fun d => mean (flat (F p)) (fun f => R true d f)) =
    mean (flat (Field p)) (fun d => mean (flat (F p)) (fun f => R false d f))
  simp only [score,if_true,Bool.false_eq_true,if_false,const_mean]
  rw [mean_program x K]
  apply congrArg (mean (flat (Field p))); funext z
  apply congrArg (mean (flat (F p))); funext f
  unfold K decision
  rw [Figure5ChallengeFirstNoF.allowed_update pr ks g h f c s y.2 z]

set_option maxHeartbeats 600000 in
/-- For this source program the genuine challenge-key branches are exactly
equal, including the real decryption and fallback calculation. Their sole
decapsulation targets a different ciphertext and salt pair, so its F value
is unchanged when the challenge F entry is resampled. -/
theorem source_zero (base : Ietf.Primitives) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1)
    (A : Policy p Z) :
    let P := ChallengeCPA.strategy ψ unit (tail A)
    sourceGame base P true = sourceGame base P false := by
  intro P
  rw [source_law,source_law]
  simp only [Coins,Figure5MeasuredCCA.avg_pair,ordinary]
  apply congrArg (mean (flat (Seed p))); funext r
  apply congrArg (mean (flat (Ietf.Bytes 16))); funext seed
  apply congrArg (mean (flat (Field p))); funext fb
  apply congrArg (mean (flat (Field p))); funext m
  apply congrArg (mean (flat (Salt p))); funext s
  simp_rw [mean_switch (flat (Field p)) (flat (G₁ p))]
  apply congrArg (mean (flat (G₁ p))); funext g
  simp_rw [mean_switch (flat (F p)) (tableLaw p),mean_switch (flat (Field p)) (tableLaw p)]
  apply congrArg (mean (tableLaw p)); funext T
  simp_rw [mean_switch (flat (F p)) _,mean_switch (flat (Field p)) _]
  congr 1
  funext h
  simp_rw [mean_switch (flat (F p)) (flat (Field p))]
  exact fixed_draw (primitives p base T) r seed fb m s g h ψ A

end
end Frodo.Security.Figure5MeasuredCCA.TerminalSource
