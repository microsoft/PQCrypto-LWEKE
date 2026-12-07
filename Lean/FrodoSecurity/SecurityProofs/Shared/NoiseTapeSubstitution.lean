import SecurityProofs.Shared.NoiseTapeBudget

/-! A common finite coefficient tape for the complete Figure 6 execution,
including adversarial expansions, all users and the secret plaintext check.
G may be sampled independently before the program runs. -/
namespace Frodo.Security.NoiseTape
open Games OracleComp OracleSpec AdaptiveNoise USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
variable {p : Profile} {Z PK SK C M S α : Type}

theorem caps_with_cache (p : Profile) (A : OracleComp (profileOracle p) α) (k e : ℕ)
    (hk : Within (weight 1 0) A k) (he : Within (weight 0 1) A e)
    (c : Cache (profileSeed p) (slots p.n) ℤ) :
    FreshCaps (profileSeed p) (slots p.n) A.run c (frodoCaps k e) := by
  induction A using OracleComp.inductionOn generalizing k e c with
  | pure | failure => trivial
  | query_bind i t f ih =>
    obtain ⟨ak,nk⟩ := hk
    obtain ⟨ae,ne⟩ := he
    rcases i with (⟨⟩ | ⟨⟩) | n
    · change FreshCaps _ _ (.roll (.query (.inl Domain.key) t) (fun y => (f y).run)) c (frodoCaps k e)
      unfold FreshCaps
      whnf
      cases hit : c .key t with
      | some y => exact ih y k e (Within.mono (p:=f y) (n:=k-1) (w:=weight 1 0) (nk y) (Nat.sub_le _ _)) (ne y) c
      | none =>
        refine ⟨ak,?_⟩
        intro y
        convert ih y (k-1) e (nk y) (ne y) _ using 1
        funext d
        cases d <;> simp [Function.update,frodoCaps]
    · change FreshCaps _ _ (.roll (.query (.inl Domain.enc) t) (fun y => (f y).run)) c (frodoCaps k e)
      unfold FreshCaps
      whnf
      cases hit : c .enc t with
      | some y => exact ih y k e (nk y) (Within.mono (p:=f y) (n:=e-1) (w:=weight 0 1) (ne y) (Nat.sub_le _ _)) c
      | none =>
        refine ⟨ae,?_⟩
        intro y
        convert ih y k (e-1) (nk y) (ne y) _ using 1
        funext d
        cases d <;> simp [Function.update,frodoCaps]
    · exact fun y => ih y k e (nk y) (ne y) c

theorem caps_of_within (p : Profile) (A : OracleComp (profileOracle p) α) (k e : ℕ)
    (hk : Within (weight 1 0) A k) (he : Within (weight 0 1) A e) :
    FreshCaps (profileSeed p) (slots p.n) A.run ∅ (frodoCaps k e) :=
  caps_with_cache p A k e hk he ∅

variable [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

/-- Public keys, salted encryptions, and checks share the cache. qK and qE
count direct calls made by the participant, including local simulations. -/
theorem experiment_caps (P : Model p Z PK SK C M) (G : M × S → Seed p) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) :
    FreshCaps (profileSeed p) (slots p.n) (experiment P G u cap A).run ∅
      (frodoCaps (u+qK) (u*cap+qE+qP)) := by
  apply caps_of_within
  · have eq : callWeight 1 0 = publicKeyCost := by
      funext i; rcases i with ((n|⟨⟩)|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩) <;> rfl
    simpa only [Nat.mul_one,Nat.mul_zero,Nat.add_zero] using
      experiment_budget P G u cap A 1 0 qK (fun pk => eq ▸ hk pk)
  · have eq : callWeight 0 1 = fun i => publicEncCost i + checkCost i := by
      funext i; rcases i with ((n|⟨⟩)|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩) <;> rfl
    have b := experiment_budget P G u cap A 0 1 (qE+qP)
      (fun pk => eq ▸ UEmbedSolver.within_add _ _ _ _ _ (he pk) (hp pk))
    convert b using 1
    omega

/-- The coefficient vector contains one complete block per potentially
fresh seed. The conditional program is identical for all coefficient laws. -/
def sampleCount (p : Profile) (u cap qK qE qP : ℕ) :=
  (u+qK)*(16*p.n) + (u*cap+qE+qP)*(16*p.n+64)

theorem experiment_tape (P : Model p Z PK SK C M) (G : M × S → Seed p) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) (μ : PMF ℤ) :
    let prog := experiment P G u cap A
    let n := sampleCount p u cap qK qE qP
    game (profileSeed p) (slots p.n) μ prog =
      (Hybrid.inds n (fun _ => μ)).bind (replay none (expand _ _ prog.run ∅) n) := by
  dsimp only
  apply game_eq_eager
  have c := budget_of_caps _ _ _ _ _ (experiment_caps P G u cap qK qE qP A hk he hp)
  simpa only [frodo_width_budget,sampleCount] using c

theorem experiment_substitution (P : Model p Z PK SK C M) (G : M × S → Seed p) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) (Q : PMF ℤ) (a : ℝ) (ha : 1<a)
    (ac : ∀ x, mass Q x = 0 → mass (signedLaw p) x = 0)
    (moment : Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x)^a)) :
    let prog := experiment P G u cap A
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) Q prog) (some true)).toReal *
        Real.exp ((sampleCount p u cap qK qE qP : ℝ)*Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^
        (1-1/a) :=
  frodo_ideal_bytes_substitution p _ Q _ _ (experiment_caps P G u cap qK qE qP A hk he hp) a ha ac moment

end
end Frodo.Security.NoiseTape
