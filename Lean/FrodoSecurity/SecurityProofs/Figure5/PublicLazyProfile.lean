import SecurityProofs.Figure5.PublicLazyBound
import SecurityProofs.Figure5.PublicRandomizedProfile

/-! Concrete all-profile endpoint for the lazy off-key G₁ simulator. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Wire
open Figure5AllPublic Figure5G1Observer
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

def lazyList {X : Type} (p : Profile) (pre : AllPre p X) (post : AllPost p X) :=
  Figure5PublicLazy.recovery (wire p) (decodeField p.secBytes) pre post

/-- For all profile fields, the actual reduction itself samples hashes on demand and issues one ordinary base IND challenge. -/
theorem public_to_lazy_list {X : Type} (p : Profile) (h : Primitives) (pre : AllPre p X) (post : AllPost p X)
    (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) ok ≤
      listTestAdv p h qG (lazyList p pre post) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  exact (Figure5PublicLazy.to_indCPA (pke p h) (real_keys p h) (wire p) (field_inj p.secBytes)
    (decodeField p.secBytes) (fun m => decode_field m) (Vector.replicate p.secBytes 0)
    pre post qG qF hg hf ok).trans_eq (concrete_loss p qG qF _)

private abbrev lazyModel (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
local instance lazyFin (p : Profile) (i : HashIndex) : Fintype ((lazyModel p).range i) := by
  cases i <;> dsimp [lazyModel,hashSpec,OracleSpec.range] <;> infer_instance
local instance lazyNe (p : Profile) (i : HashIndex) : Nonempty ((lazyModel p).range i) := by
  cases i <;> dsimp [lazyModel,hashSpec,OracleSpec.range] <;> infer_instance

/-- For a source that samples a private strategy before its public queries,
the one base tester also samples this strategy and digest, then caches each queried off-key G₁ value.
Only strategies of positive probability must obey the query bounds. -/
theorem private_to_lazy_list {Θ X : Type} [Fintype Θ] (p : Profile) (h : Primitives)
    (tape : ProbComp Θ) (total : probFailure tape = 0)
    (pre : Θ → AllPre p X) (post : Θ → AllPost p X) (qG qF : ℕ)
    (hg : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined (pre t) (post t) pk ct z) qG)
    (hf : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined (pre t) (post t) pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) = 0) :
    let B := Figure5PublicRandomized.mix tape (fun t => lazyList p (pre t) (post t))
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) ok ≤
        listTestAdv p h qG B + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  intro B
  let P := saltedFO (SS:=Field p) (pke p h) (wire p)
  let family := fun t => participant (D:=Field p) (pre t) (post t)
  have hs := Figure5PublicRandomized.average_recover_supported (pke p h) qG tape total
    (fun t => lazyList p (pre t) (post t)) _ ok _ (Figure5Mixture.game_law P 1 1 tape family)
    ((qF:ℝ)/Fintype.card (Field p)) (fun t ht leg =>
      Figure5PublicLazy.to_recover (pke p h) (wire p) (field_inj p.secBytes) (decodeField p.secBytes)
        (fun m => decode_field m) (pre t) (post t) qG qF (hg t ht) (hf t ht) leg)
  apply (hs.trans (add_le_add_left (Figure5RevealListIND.to_indCPA (pke p h) (real_keys p h)
    (Vector.replicate p.secBytes 0) qG B) _)).trans_eq
  exact concrete_loss p qG qF _

end
end Frodo.Security.Figure5Profile
