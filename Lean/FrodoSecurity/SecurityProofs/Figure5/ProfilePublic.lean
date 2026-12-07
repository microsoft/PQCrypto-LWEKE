import SecurityProofs.Figure5.Profile
import SecurityProofs.Figure5.RevealZero
import SecurityProofs.Figure5.RevealListBound

/-! Single-user, challenge-first Figure 5 reduction on the real profile's
byte fields. The observer has raw G₂ and F access after encapsulation. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Wire
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

attribute [local instance] bytesSampler
set_option maxHeartbeats 1200000

abbrev PublicObserver (p : Profile) :=
  Figure5Public.ChallengeObserver (Pub p) (Body p) (Salt p) (Seed p) (Field p) (Field p)

private theorem key_total (p : Profile) (h : Primitives) : probFailure (pke p h).keygen = 0 := by
  have heq : (pke p h).keygen =
      (fun x : Seed p × Bytes 16 =>
        Algebraic.pkeKeygen (AlgebraicIetf.ops p h) ((AlgebraicIetf.ops p h).matrixSeed x.2) x.1) <$> coins p := by
    simp only [pke, Games.Aligned.pke, map_eq_bind_pure_comp, Function.comp_def]; rfl
  rw [heq, probFailure_map, coins, probFailure_bind_eq_tsum]
  simp only [Games.uniform, probFailure_bind_eq_tsum, probFailure_uniformSelectFinset,
    Finset.univ_nonempty, ↓reduceIte, zero_add, probFailure_pure, mul_zero, tsum_zero]

theorem keyspace (p : Profile) : Fintype.card (Field p) = 2^(8*p.secBytes) := by
  rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.secBytes),Fintype.card_fun,Fintype.card_fin]
  simp only [Fintype.card_fin,pow_mul]
  rfl

def recovered (qG : ℕ) (p : Profile) (A : PublicObserver p) :=
  Figure5Reveal.attackBudget qG (wire p) (decodeField p.secBytes) (Vector.replicate p.secBytes 0) A

def baseAdv (qG : ℕ) (p : Profile) (h : Primitives) (A : PublicObserver p) : ℝ :=
  let b := recovered qG p A
  let d : Field p := Vector.replicate p.secBytes 0
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p h))) 1 1
    (Figure5RevealIND.adversary d b))) (Figure5RevealIND.complete _ (key_total p h) d b)

/-- The message and intermediate key both have the profile's security length.
The explicit base distinguisher needs one ordinary IND-CPA challenge. -/
theorem challenge_public_to_base {qG : ℕ} (p : Profile) (h : Primitives)
    (A : PublicObserver p) (qF : ℕ)
    (hg : ∀ pk ct z, Within Figure5Reveal.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5Split.cost (A pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant A))) ok ≤
      (qG:ℝ)*baseAdv qG p h A + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  let d : Field p := Vector.replicate p.secBytes 0
  have b := Figure5Reveal.indCCA_to_indCPA_all (pke p h) (key_total p h) (wire p)
    (field_inj p.secBytes) (decodeField p.secBytes) (fun m => decode_field m) d A qG qF hg hf ok
  dsimp only at b
  change _ ≤ (qG:ℝ)*(baseAdv qG p h A + 1/(Fintype.card (Field p):ℝ)) + qF/(Fintype.card (Field p):ℝ) at b
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at b
  exact b.trans_eq (by ring)

/-- The ordinary base PKE participant accepts if its random target is among
the decoded G₂ messages from the public transcript. -/
def listBaseAdv (qG : ℕ) (p : Profile) (h : Primitives) (A : PublicObserver p) : ℝ :=
  let b := Figure5RevealList.attack (wire p) (decodeField p.secBytes) A
  let d : Field p := Vector.replicate p.secBytes 0
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p h))) 1 1
    (Figure5RevealListIND.adversary d qG b))) (Figure5RevealListIND.complete _ (key_total p h) d qG b)

/-- At every IETF profile, the list test gives coefficient one on the
base IND advantage. The digest, message, prekey and shared secret have
`p.secBytes` octets, and the salt has the profile's prescribed length. -/
theorem challenge_public_to_list_base (p : Profile) (h : Primitives)
    (A : PublicObserver p) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within Figure5Reveal.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5Split.cost (A pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant A))) ok ≤
      listBaseAdv qG p h A + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  let d : Field p := Vector.replicate p.secBytes 0
  have b := Figure5RevealList.indCCA_to_indCPA (pke p h) (key_total p h) (wire p)
    (field_inj p.secBytes) (decodeField p.secBytes) (fun m => decode_field m) d A qG qF hg hf ok
  change _ ≤ listBaseAdv qG p h A + qG/(Fintype.card (Field p):ℝ) + qF/(Fintype.card (Field p):ℝ) at b
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at b
  exact b.trans_eq (by ring)

end
end Frodo.Security.Figure5Profile
