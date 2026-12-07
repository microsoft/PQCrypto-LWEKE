import SecurityProofs.Figure5.AllPublic

/-! One user and one honest challenge with public access to all three Figure 5
random oracles, before and after the challenge, for each IETF profile. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Wire
open Figure5AllPublic Figure5G1Observer
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
set_option maxHeartbeats 650000

abbrev AllPre (p : Profile) (X : Type) := Figure5AllPublic.Pre (Pub p) (Field p) (Seed p) (Field p) (Field p) X
abbrev AllPost (p : Profile) (X : Type) :=
  Figure5AllPublic.Post (Pub p) (Body p) (Salt p) (Field p) (Seed p) (Field p) (Field p) X

private theorem base_total (p : Profile) (h : Primitives) : probFailure (pke p h).keygen = 0 := by
  have heq : (pke p h).keygen =
      (fun x : Seed p × Bytes 16 =>
        Algebraic.pkeKeygen (AlgebraicIetf.ops p h) ((AlgebraicIetf.ops p h).matrixSeed x.2) x.1) <$> coins p := by
    simp only [pke, Games.Aligned.pke, map_eq_bind_pure_comp, Function.comp_def]; rfl
  rw [heq, probFailure_map, coins, probFailure_bind_eq_tsum]
  simp only [Games.uniform, probFailure_bind_eq_tsum, probFailure_uniformSelectFinset,
    Finset.univ_nonempty, ↓reduceIte, zero_add, probFailure_pure, mul_zero, tsum_zero]

/-- Ordinary one-user, one-challenge FrodoPKE IND game for the explicit
message-list tester with a fixed digest and a fixed off-key G₁ function. -/
def allBaseAdv {X : Type} (p : Profile) (h : Primitives) (pre : AllPre p X) (post : AllPost p X)
    (qG : ℕ) (d : Field p) (H : List Bool → Field p) : ℝ :=
  let w := wire p
  let B := Figure5RevealList.attack (Figure5Digest.frozen w d) (decodeField p.secBytes)
    (Figure5Prefix.delayed (prepared w H d pre) (continued w H d post))
  let dummy := Vector.replicate p.secBytes (0:UInt8)
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p h))) 1 1
    (Figure5RevealListIND.adversary dummy qG B))) (Figure5RevealListIND.complete _ (base_total p h) dummy qG B)

/-- Across all twelve profiles, every public G₁ query is allowed and the
same G₂/F budgets apply to the before- and after-challenge program. -/
theorem all_public_to_base {X : Type} (p : Profile) (h : Primitives) (pre : AllPre p X) (post : AllPost p X)
    (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) = 0) :
    ∃ (d : Field p) (H : List Bool → Field p),
      indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (participant pre post))) ok ≤
        allBaseAdv p h pre post qG d H + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  obtain ⟨d,H,b⟩ := Figure5AllPublic.to_indCPA (pke p h) (base_total p h) (wire p)
    (field_inj p.secBytes) (decodeField p.secBytes) (fun m => decode_field m)
    (Vector.replicate p.secBytes 0) pre post qG qF hg hf ok
  refine ⟨d,H,?_⟩
  change _ ≤ allBaseAdv p h pre post qG d H + (qG:ℝ) / Fintype.card (Field p) + (qF:ℝ)/Fintype.card (Field p) at b
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at b
  exact b.trans_eq (by ring)

/-- Some reachable strategy of a privately sampled finite family has at
least the normalized advantage of the mixture. Totality is required only
of the sampler and the originally observed mixture. -/
private theorem supported_choice {Θ : Type} [Fintype Θ] [Nonempty Θ] (d : ProbComp Θ) (hd : probFailure d = 0)
    (actual : ProbComp Bool) (g : Θ → ProbComp Bool) (same : (evalDist actual).run = (evalDist (d >>= g)).run)
    (ok : probFailure actual = 0) :
    ∃ t ∈ d.support, ∃ legal : probFailure (g t) = 0, indAdvantage actual ok ≤ indAdvantage (g t) legal := by
  classical
  have normal : probFailure (d >>= g) = 0 := (congrArg (fun law => law none) same).symm.trans ok
  rw [probFailure_bind_eq_tsum] at normal
  have legal (i) (mem : i ∈ d.support) : probFailure (g i) = 0 :=
    (mul_eq_zero.mp (ENNReal.tsum_eq_zero.mp (add_eq_zero.mp normal).2 i)).resolve_left
      (fun zero => ((not_mem_support_iff_probOutput_eq_zero ..).mpr zero) mem)
  have ex : ∃ i, i ∈ d.support := by
    by_contra! none
    have zero : ∀ i, probOutput d i = 0 := fun i => (not_mem_support_iff_probOutput_eq_zero ..).mp (none i)
    simpa only [zero,tsum_zero,zero_ne_one] using tsum_probOutput_eq_one d hd
  obtain ⟨w,hw⟩ := ex
  let pick := fun i : Θ => if i ∈ d.support then i else w
  have member (i : Θ) : pick i ∈ d.support := by unfold pick; split <;> assumption
  have each (i : Θ) := legal (pick i) (member i)
  have out : probOutput actual true = probOutput (d >>= fun i => g (pick i)) true := by
    have orig : probOutput actual true = probOutput (d >>= g) true := congrArg (fun law => law (some true)) same
    rw [orig]; simp only [probOutput_bind_eq_tsum]; apply tsum_congr; intro i
    by_cases h : i ∈ d.support
    · simp [pick,h]
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp h]
  obtain ⟨t,ht⟩ := AdvantageMixture.exists_ge_expect d hd (fun i => indAdvantage (g (pick i)) (each i))
  refine ⟨pick t,member t,each t,?_⟩
  apply le_trans _ ((AdvantageMixture.bound d hd (fun i => g (pick i)) each).trans ht)
  simp only [Games.indAdvantage_eq]; rw [out]

private abbrev allRaw (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
local instance allRF (p : Profile) (i : HashIndex) : Fintype ((allRaw p).range i) := by
  cases i <;> dsimp [allRaw,hashSpec,OracleSpec.range] <;> infer_instance
local instance allRN (p : Profile) (i : HashIndex) : Nonempty ((allRaw p).range i) := by
  cases i <;> dsimp [allRaw,hashSpec,OracleSpec.range] <;> infer_instance

/-- The participant privately chooses its two-phase strategy before making
any public calls. Only supported strategies need obey the query budgets,
and totality of the actual Figure 4 game suffices for legality. -/
theorem all_private_to_base {Θ X : Type} [Fintype Θ] [Nonempty Θ] (p : Profile) (h : Primitives)
    (tape : ProbComp Θ) (total : probFailure tape = 0) (pre : Θ → AllPre p X) (post : Θ → AllPost p X)
    (qG qF : ℕ)
    (hg : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined (pre t) (post t) pk ct z) qG)
    (hf : ∀ t ∈ tape.support, ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined (pre t) (post t) pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) = 0) :
    ∃ t ∈ tape.support, ∃ (d : Field p) (H : List Bool → Field p),
      indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
        (Figure5Mixture.mix tape (fun t => participant (pre t) (post t))))) ok ≤
          allBaseAdv p h (pre t) (post t) qG d H + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  let P := saltedFO (SS:=Field p) (pke p h) (wire p)
  let family := fun t => participant (pre t) (post t)
  obtain ⟨t,mem,leg,b⟩ := supported_choice tape total _ _ (Figure5Mixture.game_law P 1 1 tape family) ok
  obtain ⟨d,H,eq⟩ := all_public_to_base p h (pre t) (post t) qG qF (hg t mem) (hf t mem) leg
  exact ⟨t,mem,d,H,b.trans eq⟩

end
end Frodo.Security.Figure5Profile
