import SecurityProofs.GHSFrodo.SeedMonitor
import SecurityProofs.GHSFrodo.SeedDetection

/-! GHS25 with a single uniformly sampled, domain-separated expansion table.
The query hypothesis is for one reversible monitor, even in the amplified case. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind GHS5
open DeferredSampling (mean)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 10000
set_option maxHeartbeats 100000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
set_option pp.maxSteps 450

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W I M R S K Z : Type}
  [Fintype W] [Nonempty W] [Fintype I] [Nonempty I] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]
  [Fintype Z] [Nonempty Z] [LinearOrder (Design d n × M × S)]

def seedPrice (sample : W → Residue d) (encode : M → Mat d 8 8)
    (enc : Table W I R n → Public.Encrypt (Design d n) M R (Body d n))
    (E : ∀ T, Online.Adversary Z (Slots u c) S K (enc T))
    (r L : ℕ) (pos : 0 < L) (amp : Bool) (b : ℕ) : ℝ :=
  let mode := method L pos amp
  let q := 2*r
  Online.Adversary.overhead (Slots u c) M S R r +
    coefficient q amp * (seededMarkedCost sample encode enc E mode +
      chance u c q M S mode + seedCost I R u c (Reprogram.budget 0 b mode))

/-- The mean of the absolute per-table biases bounds the absolute bias of
the averaged game. Both the LWE distinguisher and the random-oracle game
draw a single table per execution. -/
theorem seeded_cca_to_lwe (sample : W → Residue d)
    (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (A : Table W I R n → GHS5.Adversary u c (Design d n) M R (Body d n) S K Z)
    (g h D : ℕ) (cap : ∀ T, (A T).Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    let P := fun T : Table W I R n => shortScheme sample encode decode T
    let keys := fun T : Table W I R n => shortKeys sample T u
    let ps := familySchedule A g h D
      let E := fun T => Compile.online (P T).enc (A T).screen.toCPA ps
      ∀ (z : R) (δ ε : Table W I R n → ℝ)
      (_ : ∀ T, Figure5MixtureSecurity.mean (keys T) (worst (P T)) ≤ δ T)
      (_ : ∀ T, 0 ≤ ε T) (_ : ∀ T, ε T ≤ 1) (_ : ∀ T, SpreadOn (P T) (keys T) (ε T))
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2)
      (b : ℕ) (_ : onePass (fun T => (P T).enc) E b) (amp : Bool),
      mean (fun T => cca (P T) (keys T) z (A T) false) ≤
        seedPrice sample encode (fun T => (P T).enc) E (g+h+D) L pos amp b +
        mean (fun T => failurePrice g D (δ T) (ε T) (tau u c S) +
          jointPrice (ε T) g D (tau u c S) + collision (keys T) / 2) := by
  intro P keys
  have all := common_event P A g h D cap fit large
  intro ps E z δ ε avg lo hi spread L pos size b access amp
  let m := method L pos amp
  let enc := fun T => (P T).enc
  have det := seed_detect sample encode enc E m (2*(g+h+D))
    (fun T pk => ((all T).1 pk).le) (Reprogram.budget 0 b m) (onePass.mixed enc E b access m)
  exact mean_event _ _ _ _ _ _ _ _ _ amp
    (fun T => (all T).2 (keys T) z (δ T) (ε T) (avg T) (lo T) (hi T) (spread T) L pos size)
    (fun T => event_le (enc T) ((keys T).map pub) (A T).screen.toCPA ps
      (g+h+D) L pos amp) det

end
end Frodo.Security.GHSFrodo
