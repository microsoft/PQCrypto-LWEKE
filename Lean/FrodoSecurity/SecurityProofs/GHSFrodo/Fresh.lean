import SecurityProofs.GHSFrodo.Detection
import SecurityProofs.GHSFrodo.Monitor

/-! End-to-end GHS25 (explicit rejection) to two normal-form decision
LWE tests per choice of monitor. All units are GHS win bias. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE QuantumPuncture.Rewind GHS5
open scoped Classical
noncomputable section
set_option maxHeartbeats 300000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 8000
set_option linter.unusedSectionVars false

variable {d n u c : ℕ} [NeZero u] [NeZero c] {W M R S K Z : Type}
  [Fintype W] [Nonempty W] [Fintype M] [Nonempty M] [Fintype R] [Nonempty R]
  [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [Fintype Z] [Nonempty Z]
  [LinearOrder (Design d n × M × S)]

def freshPrice (sample : W → Residue d) (encode : M → Mat d 8 8)
    (B : CPA.Adversary u c (Design d n) M (Coins W n) (Body d n) S K Z)
    (ps : List CPA.Phase) (r L : ℕ) (pos : 0 < L) : ℝ :=
  let E := Compile.online (encrypt sample encode) B ps
  let q := 2*r
  let term := fun m => markedCost sample encode E m + chance u c q M S m
  Online.Adversary.overhead (Slots u c) M S (Coins W n) r +
    min ((q:ℝ) * term .once) (2 * term (.amplified L pos))

theorem fresh_event (sample : W → Residue d) (encode : M → Mat d 8 8)
    (B : CPA.Adversary u c (Design d n) M (Coins W n) (Body d n) S K Z)
    (ps : List CPA.Phase) (r L : ℕ) (pos : 0 < L)
    (cnt : ∀ pk, ((Compile.online (encrypt sample encode) B ps).circuit pk).queries = 2*r) :
    eventCost (encrypt sample encode) ((setup sample n u).map pub) B ps r L pos ≤
    freshPrice sample encode B ps r L pos := by
  let E := Compile.online (encrypt sample encode) B ps
  have h (m : Public.Mode) :
      Hybrid.win (Public.branch (Public.slotKeys c ((setup sample n u).map pub))
        (encrypt sample encode) (E.reduction E.serial m) true) ≤
        markedCost sample encode E m + chance u c (2*r) M S m := by
    have ep : (setup sample n u).map pub =
        publicBatch ((PMF.uniformOfFintype W).map sample) n u := setup_public sample n u
    rw [public_branch, ep]
    exact detect sample encode E m (2*r) (fun pk => (cnt pk).le)
  exact add_le_add le_rfl (min_le_min
    (mul_le_mul_of_nonneg_left (h .once) (Nat.cast_nonneg _))
    (mul_le_mul_of_nonneg_left (h (.amplified L pos)) (by norm_num : (0:ℝ) ≤ 2)))

/-- Quantum CCA security of explicit rejection, for arbitrary positive user
and challenge counts. No PKE advantage, simulation gap, or generic
reduction appears among the hypotheses. The public design matrices are
uniform. The decryption and spread parameters remain explicit. -/
theorem fresh_cca_to_lwe (sample : W → Residue d)
    (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (A : GHS5.Adversary u c (Design d n) M (Coins W n) (Body d n) S K Z)
    (g h D : ℕ) (cap : A.Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card (Coins W n)) :
    let P := scheme n sample encode decode
    let keys := setup sample n u
    ∃ ps : List CPA.Phase, ∀ (z : Coins W n) (δ ε : ℝ)
      (_ : Figure5MixtureSecurity.mean keys (worst P) ≤ δ) (_ : 0 ≤ ε)
      (_ : ε ≤ 1) (_ : SpreadOn P keys ε) (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2),
      cca P keys z A false ≤ freshPrice sample encode A.screen.toCPA ps (g+h+D) L pos +
        failurePrice g D δ ε (tau u c S) + jointPrice ε g D (tau u c S) + collision keys / 2 := by
  intro P keys
  obtain ⟨ps,count,result⟩ := event_correctness_user_counted P A g h D cap fit large
  refine ⟨ps,?_⟩
  intro z δ ε avg lo hi spread L pos size
  exact (result keys z δ ε avg lo hi spread L pos size).trans
    (add_le_add (add_le_add (add_le_add
      (fresh_event sample encode A.screen.toCPA ps (g+h+D) L pos count)
      le_rfl) le_rfl) le_rfl)

end
end Frodo.Security.GHSFrodo
