import SecurityProofs.GHSFrodo.Amplification
import SecurityProofs.GHSFrodo.Transcript
import SecurityProofs.Quantum.RewindIND

/-! # Cost of the GHS monitor with a fixed public transcript

The only circuit hypothesis concerns a fixed choice of iteration count,
salt, candidate message, ciphertext and auxiliary randomness. The proof
accounts for all subsequent averaging, including randomized amplification
and the rejection of duplicate addresses.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open QuantumPuncture Rewind Public SHAKEMatrix
open private Public.measure Public.measure_win from SecurityProofs.Quantum.RewindIND
open scoped Classical
noncomputable section
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000

variable {X V I J M PK S C W : Type} [Fintype I]

/-- Fixed readout: j=0 is the plain monitor, j>0 adds j iterations
of the same amplification procedure as Public.readout. -/
def iteration (P : Plan I J M) (m : J → M) (j : ℕ) : ℝ :=
  let qs := P.steps m
  let E := Flag.hits (Fin qs.length) I
  let U := Flag.monitorU qs P.U
  QROM.acceptMass E (RewindAmplify.amplified U (none,P.initial) E j)

theorem plain_eq (P : Plan I J M) (m : J → M) :
    Hybrid.win (readout P m .once) = iteration P m 0 := by
  simp only [readout, Public.measure_win, iteration, RewindAmplify.amplified]

theorem amplified_eq (P : Plan I J M) (m : J → M) (L : ℕ) (pos : 0 < L) :
    Hybrid.win (readout P m (.amplified L pos)) =
      (∑ j : Fin L, iteration P m j.val) / L := by
  let : NeZero L := ⟨pos.ne'⟩
  simp only [readout, Hybrid.win]
  rw [PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp only [flat, PMF.uniformOfFintype_apply, Fintype.card_fin, ENNReal.toReal_mul,
      ENNReal.toReal_inv, ENNReal.toReal_natCast, ← Finset.mul_sum, div_eq_inv_mul]
    apply congrArg (fun z : ℝ => (L:ℝ)⁻¹ * z)
    apply Finset.sum_congr rfl
    intro j _
    exact Public.measure_win _ _ _
  · exact fun j _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- A table-independent decision to ignore the measurement and reject
can replace the accepting set by the empty set. -/
private theorem reject {f : (X → V) → ℝ} {Q2 : ℝ} (hf : Mixed f Q2) :
    Mixed (fun _ : X → V => Hybrid.win (PMF.pure false)) Q2 := by
  obtain ⟨_,D,inst,r,q,g,hr,mass,cost,each,_⟩ := hf
  refine Mixed.of_weighted r q (fun _ _ => 0) hr mass cost ?_ ?_
  · intro i
    obtain ⟨H,instH,A,_⟩ := each i
    exact ⟨H,instH,{A with accept := ∅},fun T => by simp [Circuit.prob,QROM.acceptMass]⟩
  · intro T
    simp [Hybrid.win]

def iterations : Mode → ℕ
  | .once => 1
  | .amplified L _ => L

def budget (a b : ℕ) : Mode → ℝ
  | .once => ((a+b : ℕ) : ℝ)^2
  | .amplified L _ => moment L a b

/-- a is charged once, b per monitor call (forward or inverse). -/
theorem readout_cost (P : (X → V) → Plan I J M) (m : J → M) (a b : ℕ) (mode : Mode)
    (cost : ∀ j : Fin (iterations mode),
       Mixed (fun T => iteration (P T) m j.val) (((a + (2*j.val+1)*b : ℕ):ℝ)^2)) :
    Mixed (fun T => Hybrid.win (readout (P T) m mode)) (budget a b mode) := by
  cases mode with
  | once =>
    simp_rw [plain_eq]
    simpa only [budget, Fin.val_mk, Nat.mul_zero, Nat.zero_add, Nat.one_mul]
      using cost ⟨0,by decide⟩
  | amplified L pos =>
    exact Mixed.amplified L a b pos (fun j T => iteration (P T) m j.val) cost
      (fun T => amplified_eq _ _ _ _)

variable [Fintype J] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype W]

/-- A family of GHS simulations receives the table only via a fixed-count
circuit for each fixed classical transcript. Both PKE adversaries are
covered. The key and plaintext inputs are the stored right-side vector. -/
theorem guess_cost (P : (X → V) → Simulation I J PK M S C W) (ν : PMF W)
    (a b : ℕ) (mode : Mode) (st : (J → PK) × (J → M)) (ct : J → C)
    (cost : ∀ s w (j : Fin (iterations mode)),
      Mixed (fun T => iteration (P T st.1 s w ct) st.2 j.val)
        (((a + (2*j.val+1)*b : ℕ):ℝ)^2)) :
    Mixed (fun T => Hybrid.win ((adversary (P T) ν mode).guess st ct))
      (budget a b mode) := by
  refine mixed_win_bind (flat (J → S)) (fun T s => ν.bind fun w =>
    if eligible st.1 s st.2 then readout (P T st.1 s w ct) st.2 mode else PMF.pure false)
    (budget a b mode) ?_
  intro s
  refine mixed_win_bind ν (fun T w =>
    if eligible st.1 s st.2 then readout (P T st.1 s w ct) st.2 mode else PMF.pure false)
    (budget a b mode) ?_
  intro w
  have h := readout_cost (fun T => P T st.1 s w ct) st.2 a b mode (cost s w)
  by_cases ok : eligible st.1 s st.2 = true
  · simp only [ite_eq_left ok]
    exact h
  · simp only [ite_eq_right ok]
    exact reject h

end
end Frodo.Security.GHSFrodo.Reprogram
