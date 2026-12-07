import SecurityProofs.Figure5.PublicRandomized
import SecurityProofs.Figure5.AllPublicProfile

/-! One internally randomized base FrodoPKE distinguisher for each
profile, including finite private randomness of the source observer. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Wire
open Figure5AllPublic Figure5G1Observer
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

theorem real_keys (p : Profile) (h : Primitives) : probFailure (pke p h).keygen = 0 := by
  have heq : (pke p h).keygen =
      (fun x : Seed p × Bytes 16 =>
        Algebraic.pkeKeygen (AlgebraicIetf.ops p h) ((AlgebraicIetf.ops p h).matrixSeed x.2) x.1) <$> coins p := by
    simp only [pke, Games.Aligned.pke, map_eq_bind_pure_comp, Function.comp_def]; rfl
  rw [heq, probFailure_map, coins, probFailure_bind_eq_tsum]
  simp only [Games.uniform, probFailure_bind_eq_tsum, probFailure_uniformSelectFinset,
    Finset.univ_nonempty, ↓reduceIte, zero_add, probFailure_pure, mul_zero, tsum_zero]

def reducedList {X : Type} (p : Profile) (h : Primitives) (pre : AllPre p X) (post : AllPost p X) :=
  Figure5PublicRandomized.recovery (pke p h) (wire p) (decodeField p.secBytes) pre post

/-- Actual normalized advantage of the ordinary base IND participant. Its
input list-recovery program holds the private digest and table sampler. -/
def listTestAdv (p : Profile) (h : Primitives) (qG : ℕ)
    (B : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) : ℝ :=
  let d : Field p := Vector.replicate p.secBytes 0
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p h))) 1 1
    (Figure5RevealListIND.adversary d qG B))) (Figure5RevealListIND.complete _ (real_keys p h) d qG B)

theorem concrete_loss (p : Profile) (qG qF : ℕ) (base : ℝ) :
    base + (qG:ℝ)/Fintype.card (Field p) + (qF:ℝ)/Fintype.card (Field p) =
      base + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat]; ring

/-- For all profile fields, the actual reduction itself samples its hash
fixtures and issues one ordinary base IND challenge. -/
theorem public_to_sampled_list {X : Type} (p : Profile) (h : Primitives) (pre : AllPre p X) (post : AllPost p X)
    (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) ok ≤
      listTestAdv p h qG (reducedList p h pre post) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  exact (Figure5PublicRandomized.to_indCPA (pke p h) (real_keys p h) (wire p) (field_inj p.secBytes)
    (decodeField p.secBytes) (fun m => decode_field m) (Vector.replicate p.secBytes 0)
    pre post qG qF hg hf ok).trans_eq (concrete_loss p qG qF _)

private abbrev model (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
local instance frange (p : Profile) (i : HashIndex) : Fintype ((model p).range i) := by
  cases i <;> dsimp [model,hashSpec,OracleSpec.range] <;> infer_instance
local instance nrange (p : Profile) (i : HashIndex) : Nonempty ((model p).range i) := by
  cases i <;> dsimp [model,hashSpec,OracleSpec.range] <;> infer_instance

/-- For a source that samples a private strategy before its public queries,
the one base tester also samples this strategy, its digest, and its table.
Only strategies of positive probability must obey the query bounds. -/
theorem private_to_sampled_list {Θ X : Type} [Fintype Θ] (p : Profile) (h : Primitives)
    (tape : ProbComp Θ) (total : probFailure tape = 0)
    (pre : Θ → AllPre p X) (post : Θ → AllPost p X) (qG qF : ℕ)
    (hg : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined (pre t) (post t) pk ct z) qG)
    (hf : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined (pre t) (post t) pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) = 0) :
    let B := Figure5PublicRandomized.mix tape (fun t => reducedList p h (pre t) (post t))
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) ok ≤
        listTestAdv p h qG B + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  intro B
  let P := saltedFO (SS:=Field p) (pke p h) (wire p)
  let family := fun t => participant (D:=Field p) (pre t) (post t)
  have hs := Figure5PublicRandomized.average_recover_supported (pke p h) qG tape total
    (fun t => reducedList p h (pre t) (post t)) _ ok _ (Figure5Mixture.game_law P 1 1 tape family)
    ((qF:ℝ)/Fintype.card (Field p)) (fun t ht leg =>
      Figure5PublicRandomized.to_recover (pke p h) (wire p) (field_inj p.secBytes) (decodeField p.secBytes)
        (fun m => decode_field m) (pre t) (post t) qG qF (hg t ht) (hf t ht) leg)
  apply (hs.trans (add_le_add_left (Figure5RevealListIND.to_indCPA (pke p h) (real_keys p h)
    (Vector.replicate p.secBytes 0) qG B) _)).trans_eq
  exact concrete_loss p qG qF _

end
end Frodo.Security.Figure5Profile
