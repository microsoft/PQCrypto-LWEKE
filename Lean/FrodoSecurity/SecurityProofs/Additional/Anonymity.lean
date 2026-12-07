import Mathlib.Data.List.Find
import SecurityProofs.PKE.Theorem3MultiUser
import SecurityProofs.Additional.RobustnessBinding

/-! # Section 7.3: Anonymity (`ANO-CPA` for FrodoPKE and `ANO-CCA` for eFrodoKEM / FrodoKEM)

Formalizes and proves both anonymity claims from Section 7.3 (p. 27) of
Glabush et al. (ePrint 2025/1861), citing Grubbs et al. `[GMP22]`:

1. **FrodoPKE `ANO-CPA` → Decision-LWE** (`frodoPKE_ano_cpa_matrix`,
   `frodoPKE_ano_cpa_single_secret`, `frodoPKE_ano_cpa_uniform_secret`):
   Two-stage key-privacy game where `A` receives two independent FrodoPKE public
   keys `(pk₀, pk₁)`, chooses a message `m`, receives an encryption of `m` under
   `pk_b` for uniform `b ← Bool`, and guesses `b`. Reduces directly to:
   - Multi-instance 2-user matrix decision-LWE with factor `2 + 2` (zero `nb, mb` loss);
   - Single-secret normal-form decision-LWE (`4 nb · ε_col + 4 mb · ε_row`,
     i.e., `32 · ε_col + 32 · ε_row` for Frodo);
   - Uniform-secret decision-LWE via Theorem 4 (`32 · ε_col^u + 32 · ε_row^u + 64 / 2^t`)
     across all twelve profiles.

2. **`saltedFO` / `eFrodoKEM` & `FrodoKEM` `ANO-CCA` → Base PKE `ANO-CPA` + `IND-CPA`**
   (`saltedFO_ano_cca`, and composed end-to-end with LWE in `frodoKEM_ano_cca_to_lwe`):
   Full adaptive `ANO-CCA` game in the ROM for `(G₁, G₂, F)` giving `(pk₀, pk₁, ct*, ss*)`
   and adaptive decapsulation oracles `Decaps(0, ·)` and `Decaps(1, ·)` (refusing `ct = ct*`
   for both keys, per `[GMP22]` Fig. 1). Uses the key-free `G₂`-list decapsulation simulator
   with explicit lazy-ROM coupling (handling ciphertext malleability, γ-spreadness,
   worst-message decryption failure `δ₁`, and fallback-key hiding) to reduce to base-PKE
   `ANO-CPA` + `IND-CPA` and hence to Decision-LWE.
-/
namespace Frodo.Security.Section73.Anonymity
open Frodo Ietf OracleSpec OracleComp SimOracle
open Frodo.Security.PKE.Rectangular Frodo.Security.Hybrid Frodo.Security.SHAKEMatrix
open Frodo.Security.Theorem3MultiUser
open Frodo.KEM (Profile)
open scoped Classical ENNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000

private theorem ennreal_tsum_finset_sum {ι α : Type*} (s : Finset ι) (f : ι → α → ℝ≥0∞) :
    (∑' a, ∑ i ∈ s, f i a) = ∑ i ∈ s, ∑' a, f i a := by
  induction s using Finset.induction_on with
  | empty => simp
  | insert i s hi ih =>
    simp_rw [Finset.sum_insert hi, ENNReal.tsum_add, ih]

/-! ### Part 1: FrodoPKE `ANO-CPA` → Multi-Instance Matrix LWE & Uniform-Secret LWE -/

section PKEAnoCPA

variable {q n nb mb : ℕ} [NeZero q] {Msg St : Type}

/-- Two-stage `ANO-CPA` (key-privacy) adversary against FrodoPKE.
Stage 1 receives `(pk₀, pk₁)` and outputs a message `m` and state `st`.
Stage 2 receives `(st, ct)` where `ct` encrypts `m` under `pk_b`, and guesses `b`. -/
structure AnoAdversary (q n nb mb : ℕ) (Msg St : Type) where
  choose : Design q n nb → Design q n nb → PMF (Msg × St)
  guess : St → Body q n nb mb → PMF Bool

/-- Single-branch `ANO-CPA` execution on `u = 2, c = 1` designs `X` and row blocks `rs`. -/
def anoBranch (A : AnoAdversary q n nb mb Msg St) (encode : Msg → Mat q mb nb)
    (b : Bool) (X : Fin 2 → Design q n nb) (rs : Fin 2 → UserRows q n nb mb 1) : PMF Bool :=
  (A.choose (X 0) (X 1)).bind fun ⟨m, st⟩ =>
    A.guess st (body (rs (if b then 1 else 0) 0) (encode m))

/-- `ANO-CPA` winning judge for `u = 2, c = 1` (`b ← Bool`, return `guess == b`). -/
def anoJudge (A : AnoAdversary q n nb mb Msg St) (encode : Msg → Mat q mb nb)
    (X : Fin 2 → Design q n nb) (rs : Fin 2 → UserRows q n nb mb 1) : PMF Bool :=
  PKE.coin.bind fun b => (anoBranch A encode b X rs).map (fun g => g == b)

/-- Real `ANO-CPA` advantage `2 |Pr[win] - 1/2|` for FrodoPKE with error law `χ`. -/
def pkeAnoAdvantage (χ : PMF (ZMod q)) (A : AnoAdversary q n nb mb Msg St)
    (encode : Msg → Mat q mb nb) : ℝ :=
  2 * |win (realMulti (u := 2) (c := 1) χ (anoJudge A encode)) - 1 / 2|

private theorem flatUserRows_shift_inv (x : Design q n nb) (M : Mat q mb nb) :
    (inds mb (fun _ => flatRow q n nb x)).map (fun slot => body slot M) =
      (inds mb (fun _ => flatRow q n nb x)).map (fun slot => body slot 0) := by
  have h1 : (inds mb (fun _ => flatRow q n nb x)).map
      (fun slot : Fin mb → Row q n nb => fun i => ((slot i).1, fun l => (slot i).2 l + M i l)) =
      inds mb (fun _ => flatRow q n nb x) := by
    ext slot
    simp only [PMF.map_apply, inds_apply]
    let invSlot : Fin mb → Row q n nb := fun i => ((slot i).1, fun l => (slot i).2 l - M i l)
    rw [tsum_eq_single invSlot]
    · have heq : (fun i : Fin mb => ((invSlot i).1, fun l => (invSlot i).2 l + M i l)) = slot := by
        funext i; apply Prod.ext; rfl; funext l; simp [invSlot]
      rw [if_pos heq.symm]
      apply Finset.prod_congr rfl; intro i _
      simp [flatRow, flat, PMF.uniformOfFintype_apply]
    · intro r hr
      rw [if_neg]; intro heq; apply hr
      funext i
      have hi := congrFun heq i
      apply Prod.ext
      · exact (congrArg Prod.fst hi).symm
      · funext l
        have hl := congrFun (congrArg Prod.snd hi) l
        dsimp only [invSlot]
        rw [hl]; ring
  calc
    (inds mb (fun _ => flatRow q n nb x)).map (fun slot => body slot M)
        = ((inds mb (fun _ => flatRow q n nb x)).map
            (fun slot : Fin mb → Row q n nb => fun i => ((slot i).1, fun l => (slot i).2 l + M i l))).map
            (fun slot => body slot 0) := by
          rw [PMF.map_comp]; apply congrArg (PMF.map · _); funext slot
          apply Prod.ext
          · rfl
          · funext i l; change (slot i).2 l + M i l = ((slot i).2 l + M i l) + 0; ring
    _ = (inds mb (fun _ => flatRow q n nb x)).map (fun slot => body slot 0) := by rw [h1]

/-- In the ideal world (`idealMulti`), the ciphertext distribution is uniform and
independent of both `b` and `m`, so `win = 1 / 2` identically! -/
theorem idealAno_win (A : AnoAdversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    win (idealMulti (u := 2) (c := 1) (anoJudge A encode)) = 1 / 2 := by
  have hcoin : idealMulti (u := 2) (c := 1) (anoJudge A encode) = PKE.coin := by
    unfold idealMulti anoJudge
    conv_rhs => rw [← PMF.bind_const (inds 2 (fun _ => drawDesign q n nb)) PKE.coin]
    apply congrArg (inds 2 _).bind; funext X
    rw [PMF.bind_comm]
    let flatSlot : PMF (Fin mb → Row q n nb) := inds mb (fun _ => flatRow q n nb (X 0))
    let base : PMF Bool :=
      (A.choose (X 0) (X 1)).bind fun ⟨_, st⟩ =>
        flatSlot.bind fun slot => A.guess st (body slot 0)
    have hbranch (b : Bool) :
        (inds 2 (fun j => flatUserRows q n nb mb 1 (X j))).bind (fun rs => anoBranch A encode b X rs) = base := by
      unfold anoBranch
      rw [PMF.bind_comm]
      apply congrArg (A.choose (X 0) (X 1)).bind; funext ⟨m, st⟩
      let idx : Fin 2 := if b then 1 else 0
      -- Marginalize `rs : Fin 2 → Fin 1 → Fin mb → Row q n nb` to just the single slot `rs idx 0`!
      have hmarg :
          (inds 2 (fun j => flatUserRows q n nb mb 1 (X j))).map (fun rs => rs idx 0) = flatSlot := by
        ext slot
        have h1 : ∀ (j : Fin 2), flatUserRows q n nb mb 1 (X j) =
            inds 1 (fun _ => flatSlot) := fun j => rfl
        simp_rw [h1]
        have h2 : (inds 2 (fun _ : Fin 2 => inds 1 (fun _ : Fin 1 => flatSlot))).map (fun rs => rs idx 0) =
            (inds 2 (fun _ : Fin 2 => inds 1 (fun _ : Fin 1 => flatSlot))).map
              ((fun u : Fin 1 → Fin mb → Row q n nb => u 0) ∘ (fun rs => rs idx)) := rfl
        rw [h2, ← PMF.map_comp]
        have heval : ∀ {α : Type} [Fintype α] (k : ℕ) (μ : PMF α) (i : Fin k),
            (inds k (fun _ : Fin k => μ)).map (fun f => f i) = μ := by
          intro α _ k μ i
          ext a
          rw [PMF.map_apply, tsum_fintype]
          let e : {f : Fin k → α // f i = a} ≃ ({j : Fin k // j ≠ i} → α) :=
            { toFun := fun f j => f.1 j.1
              invFun := fun g => ⟨fun j => if hj : j = i then a else g ⟨j, hj⟩, by simp⟩
              left_inv := fun ⟨f, hf⟩ => Subtype.ext (funext fun j => by
                by_cases hj : j = i
                · subst hj; simpa using hf.symm
                · simp [hj])
              right_inv := fun g => funext fun ⟨j, hj⟩ => by simp [hj] }
          have hsum : ∑ f : Fin k → α, (if a = f i then inds k (fun _ => μ) f else 0) =
              ∑ f : {f : Fin k → α // f i = a}, inds k (fun _ => μ) f.1 := by
            rw [← Finset.sum_filter]
            refine Finset.sum_bij (fun f hf => ⟨f, (Finset.mem_filter.mp hf).2.symm⟩)
              (fun _ _ => Finset.mem_univ _) (fun _ _ _ _ h => congrArg Subtype.val h)
              (fun ⟨f, hf⟩ _ => ⟨f, Finset.mem_filter.mpr ⟨Finset.mem_univ _, hf.symm⟩, rfl⟩)
              (fun _ _ => rfl)
          rw [hsum, ← Equiv.sum_comp e.symm]
          have hprod : ∀ g : {j : Fin k // j ≠ i} → α,
              inds k (fun _ => μ) (e.symm g).1 = μ a * ∏ j : {j : Fin k // j ≠ i}, μ (g j) := fun g => by
            rw [inds_apply, ← Finset.mul_prod_erase Finset.univ (fun j => μ ((e.symm g).1 j)) (Finset.mem_univ i)]
            have hi0 : (e.symm g).1 i = a := by simp [e]
            rw [hi0]; congr 1
            refine Finset.prod_bij (fun j hj => ⟨j, (Finset.mem_erase.mp hj).1⟩)
              (fun _ _ => Finset.mem_univ _) (fun _ _ _ _ h => congrArg Subtype.val h)
              (fun ⟨j, hj⟩ _ => ⟨j, Finset.mem_erase.mpr ⟨hj, Finset.mem_univ _⟩, rfl⟩)
              (fun j hj => by simp [e, (Finset.mem_erase.mp hj).1])
          simp_rw [hprod, ← Finset.mul_sum]
          have htot : (∑ g : {j : Fin k // j ≠ i} → α, ∏ j : {j : Fin k // j ≠ i}, μ (g j)) = 1 := by
            have hps : (∏ _ : {j : Fin k // j ≠ i}, ∑ x : α, μ x) =
                ∑ g : {j : Fin k // j ≠ i} → α, ∏ j : {j : Fin k // j ≠ i}, μ (g j) :=
              Fintype.prod_sum (fun (_ : {j : Fin k // j ≠ i}) (x : α) => μ x)
            rw [← hps]
            exact Finset.prod_eq_one fun _ _ => by rw [← tsum_fintype (L := SummationFilter.unconditional _)]; exact μ.tsum_coe
          rw [htot, mul_one]
        rw [heval 2 _ idx, heval 1 flatSlot 0]
      have hbody : (inds 2 (fun j => flatUserRows q n nb mb 1 (X j))).bind
          (fun rs => A.guess st (body (rs idx 0) (encode m))) =
          ((inds 2 (fun j => flatUserRows q n nb mb 1 (X j))).map (fun rs => rs idx 0)).bind
            (fun slot => A.guess st (body slot (encode m))) :=
        (PMF.bind_map (inds 2 (fun j => flatUserRows q n nb mb 1 (X j)))
          (fun rs => rs idx 0) (fun slot => A.guess st (body slot (encode m)))).symm
      rw [hbody, hmarg]
      have hshift : flatSlot.bind (fun slot => A.guess st (body slot (encode m))) =
          (flatSlot.map (fun slot => body slot (encode m))).bind (A.guess st) :=
        (PMF.bind_map flatSlot (fun slot => body slot (encode m)) (A.guess st)).symm
      have hshift0 : flatSlot.bind (fun slot => A.guess st (body slot 0)) =
          (flatSlot.map (fun slot => body slot 0)).bind (A.guess st) :=
        (PMF.bind_map flatSlot (fun slot => body slot 0) (A.guess st)).symm
      rw [hshift, flatUserRows_shift_inv (X 0) (encode m), ← hshift0]
    have heq (b : Bool) :
        (inds 2 (fun j => flatUserRows q n nb mb 1 (X j))).bind
          (fun rs => (anoBranch A encode b X rs).map (fun g => g == b)) =
        base.map (fun g => g == b) := by
      rw [← PMF.map_bind, hbranch b]
    conv_lhs => arg 2; ext b; rw [heq]
    change PKE.coin.bind (fun b => base.bind (fun g => PMF.pure (g == b))) = PKE.coin
    rw [PMF.bind_comm]
    change base.bind (fun g => PKE.coin.map (fun b => g == b)) = PKE.coin
    have hgc : ∀ g : Bool, PKE.coin.map (fun b => g == b) = PKE.coin := fun g => by
      ext b; simp only [PKE.coin, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype, Fintype.sum_bool]
      cases g <;> cases b <;> simp
    simp only [hgc, PMF.bind_const]
  rw [hcoin, win, PKE.coin, PMF.uniformOfFintype_apply]; norm_num

/-- **FrodoPKE `ANO-CPA` → Tight Multi-Instance 2-User Matrix Decision-LWE**
(exact factor `2 + 2`, ZERO `nb` or `mb` loss). -/
theorem frodoPKE_ano_cpa_matrix (χ : PMF (ZMod q))
    (A : AnoAdversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    pkeAnoAdvantage χ A encode ≤
      2 * multiMatrixColAdv 2 nb χ (matrixColTest (u := 2) (c := 1) χ (anoJudge A encode)) +
      2 * multiMatrixRowAdv 2 1 mb χ (anoJudge A encode) := by
  unfold pkeAnoAdvantage
  rw [← idealAno_win A encode]
  linarith [event_gap_matrix (u := 2) (c := 1) χ (anoJudge A encode)]

/-- **FrodoPKE `ANO-CPA` → Single-Secret Normal-Form Decision-LWE:**
`Adv^{ANO-CPA} ≤ 4 nb · ε_col + 4 mb · ε_row` (`32 ε_col + 32 ε_row` for Frodo). -/
theorem frodoPKE_ano_cpa_single_secret [NeZero nb] [NeZero mb] (χ : PMF (ZMod q))
    (A : AnoAdversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    pkeAnoAdvantage χ A encode ≤
      ((4 * nb : ℕ) : ℝ) * ordinaryAdv χ (multiColDistinguisher (u := 2) (c := 1) χ (anoJudge A encode)) +
      ((4 * mb : ℕ) : ℝ) * ordinaryAdv χ (rowTester (multiRowDistinguisher (u := 2) (c := 1) χ (anoJudge A encode))) := by
  unfold pkeAnoAdvantage
  rw [← idealAno_win A encode]
  have h := event_gap_single_secret (u := 2) (c := 1) χ (anoJudge A encode)
  have h2 := mul_le_mul_of_nonneg_left h (by norm_num : (0 : ℝ) ≤ 2)
  refine h2.trans_eq ?_
  push_cast; ring

/-- **FrodoPKE `ANO-CPA` → Uniform-Secret Decision-LWE (Theorems 3 + 4, All 12 Profiles):**
`Adv^{ANO-CPA} ≤ 32 · ε_col^unif + 32 · ε_row^unif + 64 / 2^t`. -/
theorem frodoPKE_ano_cpa_uniform_secret (p : Profile) (t : ℕ) (ψ : PMF (LWEBridge.Z p.d))
    (A : AnoAdversary (2 ^ p.d) p.n 8 8 Msg St) (encode : Msg → Mat (2 ^ p.d) 8 8) :
    let sel := Figure5IdealGenUniformSecret.selector p t
    let C := LWEBridge.columnTest p.d p.n
      (frodoColTest p (multiColDistinguisher (u := 2) (c := 1) ψ (anoJudge A encode)))
    let R := LWEBridge.rowTest p.d p.n
      (frodoRowTest p (multiRowDistinguisher (u := 2) (c := 1) ψ (anoJudge A encode)))
    pkeAnoAdvantage (q := 2 ^ p.d) ψ A encode ≤
      32 * LWEBridge.uniformSecretAdv ψ sel C +
      32 * LWEBridge.uniformSecretAdv ψ sel R +
      64 / (2 : ℝ) ^ t := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  unfold pkeAnoAdvantage
  rw [← idealAno_win A encode]
  have h := frodo_multiuser_uniform_secret_event (u := 2) (c := 1) p t ψ (anoJudge A encode)
  have h2 := mul_le_mul_of_nonneg_left h (by norm_num : (0 : ℝ) ≤ 2)
  refine h2.trans_eq ?_
  push_cast; ring

end PKEAnoCPA

/-! ### Part 2: `saltedFO` (`eFrodoKEM` & `FrodoKEM`) `ANO-CCA` → Base PKE `ANO-CPA` + `IND-CPA` -/

section KEMAnoCCA
open Games (ExplicitPKE PublicOracles)

variable {PK SK C M Salt D R K SS : Type}
  [Fintype PK] [Nonempty PK] [DecidableEq PK]
  [Fintype SK] [Nonempty SK]
  [Fintype C] [Nonempty C] [DecidableEq C]
  [Fintype M] [Nonempty M] [DecidableEq M]
  [Fintype Salt] [Nonempty Salt] [DecidableEq Salt]
  [Fintype D] [Nonempty D] [DecidableEq D]
  [Fintype R] [Nonempty R] [DecidableEq R]
  [Fintype K] [Nonempty K] [DecidableEq K]
  [Fintype SS] [Nonempty SS] [DecidableEq SS]

/-- Typed random oracles `(G₁, G₂, F)` for `saltedFO` (equivalent to raw bitstrings
whenever the `Wire` field encodings are injective, as proved for all 12 Frodo profiles). -/
inductive FOIdx where | g1 | g2 | f deriving DecidableEq

@[reducible] def foSpec (PK C M Salt D R K SS : Type) : OracleSpec FOIdx
  | .g1 => (PK, D)
  | .g2 => (D × M × Salt, R × K)
  | .f  => (C × Salt × K, SS)

/-- Decapsulation oracle for two keys `Fin 2`, refusing `ct*` (`Option SS`). -/
abbrev anoDecSpec (C Salt SS : Type) : OracleSpec Unit := (Fin 2 × (C × Salt)) →ₒ Option SS

/-- Full adaptive `ANO-CCA` adversary oracle interface: coins + `(G₁, G₂, F)` + `Decaps(0/1, ·)`. -/
abbrev AnoCCASpec (PK C M Salt D R K SS : Type) :=
  PublicOracles (foSpec PK C M Salt D R K SS) ++ₒ anoDecSpec C Salt SS

/-- An adaptive `ANO-CCA` adversary receives `(pk₀, pk₁, ct*, ss*)` and outputs guess `b' : Bool`. -/
abbrev AnoCCAAdv (PK C M Salt D R K SS : Type) :=
  PK → PK → (C × Salt) → SS → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool

/-- Query-counting weight functions for `AnoCCASpec`. -/
def anoWG1 : (ℕ ⊕ FOIdx) ⊕ Unit → ℕ | .inl (.inr .g1) => 1 | _ => 0
def anoWG2 : (ℕ ⊕ FOIdx) ⊕ Unit → ℕ | .inl (.inr .g2) => 1 | _ => 0
def anoWF  : (ℕ ⊕ FOIdx) ⊕ Unit → ℕ | .inl (.inr .f)  => 1 | _ => 0
def anoWD  : (ℕ ⊕ FOIdx) ⊕ Unit → ℕ | .inr ()         => 1 | _ => 0

/-- Real `saltedFO` `ANO-CCA` game with explicit fixed ROM tables `(G₁, G₂, F)`
(`Fintype` on all typed domains gives exact uniform ROM averaging with zero
infinite-domain overhead, and matches `JointROM` by `ROMExt`!). -/
def realAnoExec (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (pk₀ : PK) (sk₀ : SK) (s₀ : K) (pk₁ : PK) (sk₁ : SK) (s₁ : K)
    (ctStar : C × Salt) (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) : PMF Bool :=
  prog.construct' (C := fun _ => PMF Bool) PMF.pure
    (fun i => match i with
      | .inl (.inl n) => fun _ _ k => (flat (Fin (n + 1))).bind k
      | .inl (.inr .g1) => fun x _ k => k (G₁ x)
      | .inl (.inr .g2) => fun x _ k => k (G₂ x)
      | .inl (.inr .f)  => fun x _ k => k (F x)
      | .inr () => fun ⟨j, ct⟩ _ k =>
          if ct = ctStar then k none
          else
            let pk := if j = 0 then pk₀ else pk₁
            let sk := if j = 0 then sk₀ else sk₁
            let s  := if j = 0 then s₀ else s₁
            let m := P.decrypt sk ct.1
            let rk := G₂ (G₁ pk, m, ct.2)
            let ss := if ct.1 = P.encrypt pk m rk.1 then F (ct.1, ct.2, rk.2) else F (ct.1, ct.2, s)
            k (some ss))
    (PMF.pure false)

/-- **Key-Free Decapsulation Simulator (`Game 1`, `[GMP22]`):**
NEVER receives `sk₀, sk₁, s₀, s₁`! Tracks `A`'s `G₂` queries in a list `log : List (D × M × Salt)`,
answers `Decaps(j, ct)` (`ct ≠ ct*`) by checking whether any `(G₁ pk_j, m, ct.2) ∈ log`
re-encrypts to `ct.1` (returning `F(ct.1, ct.2, k)` on hit, or `H_rej(j, ct)` on miss),
and simultaneously tracks the `bad` flag for exact coupling! -/
def simAnoExec (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    List (D × M × Salt) → PMF Bool :=
  prog.construct' (C := fun _ => List (D × M × Salt) → PMF Bool) (fun b _ => PMF.pure b)
    (fun i => match i with
      | .inl (.inl n) => fun _ _ k log => (flat (Fin (n + 1))).bind fun y => k y log
      | .inl (.inr .g1) => fun x _ k log => k (G₁ x) log
      | .inl (.inr .g2) => fun x _ k log => k (G₂ x) (x :: log)
      | .inl (.inr .f)  => fun x _ k log => k (F x) log
      | .inr () => fun ⟨j, ct⟩ _ k log =>
          if ct = ctStar then k none log
          else
            let pk := if j = 0 then pk₀ else pk₁
            let pkh := G₁ pk
            match log.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) with
            | some e => k (some (F (ct.1, ct.2, (G₂ e).2))) log
            | none => k (some (Hrej (j, ct))) log)
    (fun _ => PMF.pure false)

/-- **Exact Simulation-Trace Execution (`simTrace`):**
Runs the key-free simulator `simAnoExec` on `(G₁, G₂, F, Hrej)` while simply
recording the list of `(g2Log, fLog, decLog)` queries made by `A`!
Notice `simTrace` NEVER looks at `sk₀, sk₁, s₀, s₁, μ*, r*, k*`, ONLY at
`(pk₀, pk₁, ct*, ss*)` and `(G₁, G₂, F, Hrej)`! -/
def simTrace (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    List (D × M × Salt) → List (C × Salt × K) → List (Fin 2 × (C × Salt) × List (D × M × Salt)) →
    PMF (Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt))) :=
  prog.construct'
    (C := fun _ => List (D × M × Salt) → List (C × Salt × K) → List (Fin 2 × (C × Salt) × List (D × M × Salt)) →
      PMF (Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt))))
    (fun b g2l fl dl => PMF.pure (b, g2l, fl, dl))
    (fun i => match i with
      | .inl (.inl n) => fun _ _ k g2l fl dl => (flat (Fin (n + 1))).bind fun y => k y g2l fl dl
      | .inl (.inr .g1) => fun x _ k g2l fl dl => k (G₁ x) g2l fl dl
      | .inl (.inr .g2) => fun x _ k g2l fl dl => k (G₂ x) (x :: g2l) fl dl
      | .inl (.inr .f)  => fun x _ k g2l fl dl => k (F x) g2l (x :: fl) dl
      | .inr () => fun ⟨j, ct⟩ _ k g2l fl dl =>
          if ct = ctStar then k none g2l fl dl
          else
            let pk := if j = 0 then pk₀ else pk₁
            let pkh := G₁ pk
            match g2l.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) with
            | some e => k (some (F (ct.1, ct.2, (G₂ e).2))) g2l fl ((j, ct, g2l) :: dl)
            | none => k (some (Hrej (j, ct))) g2l fl ((j, ct, g2l) :: dl))
    (fun g2l fl dl => PMF.pure (false, g2l, fl, dl))

private theorem realAnoExec_g2 (P : ExplicitPKE PK SK C M R) G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (x : D × M × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .g2)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) =
      realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k (G₂ x)) := rfl
private theorem realAnoExec_f (P : ExplicitPKE PK SK C M R) G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (x : C × Salt × K)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .f)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .f)) x) >>= k) =
      realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k (F x)) := rfl
private theorem realAnoExec_dec (P : ExplicitPKE PK SK C M R) G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (j : Fin 2) (ct : C × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inr ()) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) :
    realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) =
      if ct = ctStar then realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k none)
      else
        let pk := if j = 0 then pk₀ else pk₁
        let sk := if j = 0 then sk₀ else sk₁
        let s  := if j = 0 then s₀ else s₁
        let m := P.decrypt sk ct.1
        let rk := G₂ (G₁ pk, m, ct.2)
        let ss := if ct.1 = P.encrypt pk m rk.1 then F (ct.1, ct.2, rk.2) else F (ct.1, ct.2, s)
        realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k (some ss)) := rfl

private theorem simAnoExec_g2 (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (x : D × M × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .g2)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl :
    simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl =
      simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x)) (x :: gl) := rfl
private theorem simAnoExec_f (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (x : C × Salt × K)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .f)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl :
    simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .f)) x) >>= k) gl =
      simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x)) gl := rfl
private theorem simAnoExec_dec (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (j : Fin 2) (ct : C × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inr ()) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl :
    simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl =
      if ct = ctStar then simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k none) gl
      else
        let pk := if j = 0 then pk₀ else pk₁
        let pkh := G₁ pk
        match gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) with
        | some e => simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (F (ct.1, ct.2, (G₂ e).2)))) gl
        | none => simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl := rfl

private theorem simTrace_pure (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (b : Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (pure b : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl = PMF.pure (b, gl, fl, dl) := rfl
private theorem simTrace_failure (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (failure : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl = PMF.pure (false, gl, fl, dl) := rfl
private theorem simTrace_coin (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar n u
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inl n)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inl n)) u) >>= k) gl fl dl =
      (flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl dl := rfl
private theorem simTrace_g1 (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (x : PK)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .g1)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g1)) x) >>= k) gl fl dl =
      simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₁ x)) gl fl dl := rfl
private theorem simTrace_g2 (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (x : D × M × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .g2)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl =
      simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x)) (x :: gl) fl dl := rfl
private theorem simTrace_f (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (x : C × Salt × K)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inl (.inr .f)) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .f)) x) >>= k) gl fl dl =
      simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x)) gl (x :: fl) dl := rfl
private theorem simTrace_dec (P : ExplicitPKE PK SK C M R) G₁ G₂ F Hrej pk₀ pk₁ ctStar (j : Fin 2) (ct : C × Salt)
    (k : (AnoCCASpec PK C M Salt D R K SS).range (.inr ()) → OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) gl fl dl :
    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar
      (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
      if ct = ctStar then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k none) gl fl dl
      else
        let pk := if j = 0 then pk₀ else pk₁
        let pkh := G₁ pk
        match gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) with
        | some e => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (F (ct.1, ct.2, (G₂ e).2)))) gl fl ((j, ct, gl) :: dl)
        | none => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl ((j, ct, gl) :: dl) := rfl

private theorem simTrace_mon (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (Hrej : Fin 2 × (C × Salt) → SS) (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (q : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
    (g0 : List (D × M × Salt)) (f0 : List (C × Salt × K))
    (d0 : List (Fin 2 × (C × Salt) × List (D × M × Salt)))
    (r) (hr : r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar q g0 f0 d0).support) :
    (∀ e ∈ g0, e ∈ r.2.1) ∧ (∀ e ∈ f0, e ∈ r.2.2.1) ∧ (∀ e ∈ d0, e ∈ r.2.2.2) := by
  induction q using OracleComp.inductionOn generalizing g0 f0 d0 with
  | pure b =>
    rw [simTrace_pure] at hr; simp at hr; subst hr
    exact ⟨fun _ h => h, fun _ h => h, fun _ h => h⟩
  | failure =>
    rw [simTrace_failure] at hr; simp at hr; subst hr
    exact ⟨fun _ h => h, fun _ h => h, fun _ h => h⟩
  | query_bind i x k ih =>
    rcases i with (n | oi) | ⟨⟩
    · rw [simTrace_coin] at hr
      obtain ⟨y, _, hy⟩ := (PMF.mem_support_bind_iff ..).mp hr
      exact ih y g0 f0 d0 hy
    · cases oi with
      | g1 => rw [simTrace_g1] at hr; exact ih (G₁ x) g0 f0 d0 hr
      | g2 =>
        rw [simTrace_g2] at hr
        have ⟨h1, h2, h3⟩ := ih (G₂ x) (x :: g0) f0 d0 hr
        exact ⟨fun e he => h1 e (List.mem_cons_of_mem _ he), h2, h3⟩
      | f =>
        rw [simTrace_f] at hr
        have ⟨h1, h2, h3⟩ := ih (F x) g0 (x :: f0) d0 hr
        exact ⟨h1, fun e he => h2 e (List.mem_cons_of_mem _ he), h3⟩
    · rcases x with ⟨j, ct⟩
      rw [simTrace_dec] at hr
      by_cases hct : ct = ctStar
      · rw [if_pos hct] at hr; exact ih none g0 f0 d0 hr
      · rw [if_neg hct] at hr
        change r ∈ (match g0.find? (fun (e : D × M × Salt) => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧
            e.2.2 = ct.2 ∧ P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) with
          | some e => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (F (ct.1, ct.2, (G₂ e).2)))) g0 f0 ((j, ct, g0) :: d0)
          | none => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) g0 f0 ((j, ct, g0) :: d0)).support at hr
        cases hfn : g0.find? (fun (e : D × M × Salt) => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧
            e.2.2 = ct.2 ∧ P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) with
        | none =>
          rw [hfn] at hr
          have ⟨h1, h2, h3⟩ := ih (some (Hrej (j, ct))) g0 f0 ((j, ct, g0) :: d0) hr
          exact ⟨h1, h2, fun e he => h3 e (List.mem_cons_of_mem _ he)⟩
        | some e =>
          rw [hfn] at hr
          have ⟨h1, h2, h3⟩ := ih (some (F (ct.1, ct.2, (G₂ e).2))) g0 f0 ((j, ct, g0) :: d0) hr
          exact ⟨h1, h2, fun e he => h3 e (List.mem_cons_of_mem _ he)⟩

/-- **Deterministic Good-Event Condition on `(G₁, G₂, F, s₀, s₁, r*, k*, ss*)`:**
Suppose `F` agrees with `Hrej` on reject queries (`F (ct.1, ct.2, s_j) = Hrej (j, ct)`
whenever `s₀ ≠ s₁` and `s₀, s₁` are never queried to `F` or output by `G₂`).
This predicate captures the EXACT condition under which `realAnoExec` and
`simAnoExec` are guaranteed to produce the identical distribution! -/
def TraceGood (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K)
    (pk₀ : PK) (sk₀ : SK) (s₀ : K) (pk₁ : PK) (sk₁ : SK) (s₁ : K)
    (ctStar : C × Salt) (addrStar : D × M × Salt) (kStar : K)
    (g2l : List (D × M × Salt)) (fl : List (C × Salt × K))
    (dl : List (Fin 2 × (C × Salt) × List (D × M × Salt))) : Prop :=
  G₁ pk₀ ≠ G₁ pk₁ ∧
  s₀ ≠ s₁ ∧
  addrStar ∉ g2l ∧
  (ctStar.1, ctStar.2, kStar) ∉ fl ∧
  (∀ x ∈ fl, x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁) ∧
  (∀ e ∈ g2l, (G₂ e).2 ≠ s₀ ∧ (G₂ e).2 ≠ s₁) ∧
  (∀ e ∈ g2l, e.1 = G₁ pk₀ → P.decrypt sk₀ (P.encrypt pk₀ e.2.1 (G₂ e).1) = e.2.1) ∧
  (∀ e ∈ g2l, e.1 = G₁ pk₁ → P.decrypt sk₁ (P.encrypt pk₁ e.2.1 (G₂ e).1) = e.2.1) ∧
  (∀ d ∈ dl,
    let pk := if d.1 = 0 then pk₀ else pk₁
    let sk := if d.1 = 0 then sk₀ else sk₁
    let m := P.decrypt sk d.2.1.1
    let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
    addr ∉ d.2.2 → addr ≠ addrStar → P.encrypt pk m (G₂ addr).1 ≠ d.2.1.1)

/-- Reparameterization of `F` on the reject slots `(ct, s₀)` and `(ct, s₁)` plus
the challenge slot `(ct*, k*)`: given `(F_pub, Hrej)` and `s₀ ≠ s₁` and
`k* ∉ {s₀, s₁}`, define the full table `glueF F_pub Hrej s₀ s₁ ctStar kStar ssStar`.
Since `(F_pub, Hrej)` is uniformly distributed iff `glueF` (restricted to distinct
addresses) is uniform, this gives an EXACT bijection on `F` tables! -/
def glueF (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS)
    (s₀ s₁ : K) (ctStar : C × Salt) (kStar : K) (ssStar : SS) : C × Salt × K → SS :=
  fun x =>
    if x = (ctStar.1, ctStar.2, kStar) then ssStar
    else if x.2.2 = s₀ then Hrej (0, (x.1, x.2.1))
    else if x.2.2 = s₁ then Hrej (1, (x.1, x.2.1))
    else F x

/-- **Exact Pointwise Equivalence on Good Traces (`real_sim_diff_le_bad`):**
For ANY fixed `(G₁, G₂, F, Hrej, pk₀, sk₀, s₀, pk₁, sk₁, s₁, b, μ*, salt*, r*, k*, ss*)`
with `G₁ pk₀ ≠ G₁ pk₁`, `s₀ ≠ s₁`, `k* ≠ s₀`, `k* ≠ s₁`, the difference between
`realAnoExec` (on `(G₁, G₂[addr* ↦ (r*, k*)], glueF F Hrej ...)`) and
`simAnoExec` (key-free, on `(G₁, G₂, F, Hrej)`) is bounded by `Pr[¬ TraceGood]` on `simTrace`! -/
theorem real_sim_diff_le_bad (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ : PK) (sk₀ : SK) (s₀ : K) (pk₁ : PK) (sk₁ : SK) (s₁ : K)
    (b : Bool) (μStar : M) (saltStar : Salt) (rStar : R) (kStar : K) (ssStar : SS)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
    (hs01 : s₀ ≠ s₁) (_hk0 : kStar ≠ s₀) (_hk1 : kStar ≠ s₁) (hpkh : G₁ pk₀ ≠ G₁ pk₁) :
    let pkB := if b then pk₁ else pk₀
    let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
    let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
    let G₂R := Function.update G₂ addrStar (rStar, kStar)
    let FR := glueF F Hrej s₀ s₁ ctStar kStar ssStar
    let goodPred := fun r : Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt)) =>
      kStar ≠ s₀ ∧ kStar ≠ s₁ ∧ TraceGood P G₁ G₂ pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2
    |win (realAnoExec P G₁ G₂R FR pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar prog) -
     win (simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar prog [])| ≤
      (∑' r, if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar prog [] [] [] r else 0).toReal := by
  intro pkB ctStar addrStar G₂R FR goodPred
  -- Prove stronger inductive statement: `|win real - win sim| ≤ Pr[¬ goodPred]` on `simTrace`!
  have hbad_sum : ∀ (p0 : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
      (gl : List (D × M × Salt)) (fl' : List (C × Salt × K))
      (dl' : List (Fin 2 × (C × Salt) × List (D × M × Salt))),
      (∀ e ∈ gl, (G₂ e).2 ≠ s₀ ∧ (G₂ e).2 ≠ s₁) →
      (∀ e ∈ gl, e.1 = G₁ pk₀ → P.decrypt sk₀ (P.encrypt pk₀ e.2.1 (G₂ e).1) = e.2.1) →
      (∀ e ∈ gl, e.1 = G₁ pk₁ → P.decrypt sk₁ (P.encrypt pk₁ e.2.1 (G₂ e).1) = e.2.1) →
      addrStar ∉ gl →
      (ctStar.1, ctStar.2, kStar) ∉ fl' →
      (∀ x ∈ fl', x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁) →
      (∀ d ∈ dl',
        let pk := if d.1 = 0 then pk₀ else pk₁
        let sk := if d.1 = 0 then sk₀ else sk₁
        let m := P.decrypt sk d.2.1.1
        let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
        addr ∉ d.2.2 → addr ≠ addrStar → P.encrypt pk m (G₂ addr).1 ≠ d.2.1.1) →
      |win (realAnoExec P G₁ G₂R FR pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar p0) -
       win (simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar p0 gl)| ≤
        (∑' r, if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar p0 gl fl' dl' r else 0).toReal := by
    intro p0
    induction p0 using OracleComp.inductionOn with
    | pure val =>
      intro gl fl' dl' _ _ _ _ _ _ _
      simp [realAnoExec, simAnoExec, OracleComp.construct', ENNReal.toReal_nonneg]
    | failure =>
      intro gl fl' dl' _ _ _ _ _ _ _
      simp [realAnoExec, simAnoExec, OracleComp.construct', ENNReal.toReal_nonneg]
    | query_bind i x k ih =>
      intro gl fl' dl' hg2 hc0 hc1 haddr hflStar hflS hdl
      have hbad_le_one (μ : PMF (Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt))))
          (h1 : ∀ r, ¬ goodPred r) :
          (∑' r, if ¬ goodPred r then μ r else 0).toReal = 1 := by
        simp_rw [if_pos (h1 _)]
        rw [μ.tsum_coe, ENNReal.toReal_one]
      have hwin_diff_le_one (p1 p2 : PMF Bool) : |win p1 - win p2| ≤ 1 := by
        have h01 (p' : PMF Bool) : 0 ≤ win p' ∧ win p' ≤ 1 :=
          ⟨ENNReal.toReal_nonneg, ENNReal.toReal_le_of_le_ofReal zero_le_one (by simpa using PMF.coe_le_one p' true)⟩
        rw [abs_le]; constructor <;> linarith [(h01 p1).1, (h01 p1).2, (h01 p2).1, (h01 p2).2]
      rcases i with (n | oi) | ⟨⟩
      · -- Private coin draw: exact average over `Fin (n + 1)`
        change |win ((flat (Fin (n + 1))).bind fun y => realAnoExec P G₁ G₂R FR pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k y)) -
                win ((flat (Fin (n + 1))).bind fun y => simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl)| ≤ _
        have hwin_bind (f : Fin (n + 1) → PMF Bool) :
            win ((flat (Fin (n + 1))).bind f) = (∑ y : Fin (n + 1), win (f y)) / (n + 1 : ℕ) := by
          unfold win flat
          rw [PMF.bind_apply, tsum_fintype,
            ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _))]
          simp only [PMF.uniformOfFintype_apply, Fintype.card_fin, ENNReal.toReal_mul, ENNReal.toReal_inv,
            ENNReal.toReal_natCast, ← Finset.mul_sum, div_eq_inv_mul]
        have hbad_bind :
            (∑' r, if ¬ goodPred r then
              ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl') r else 0).toReal =
            (∑ y : Fin (n + 1), (∑' r, if ¬ goodPred r then
              simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r else 0).toReal) / (n + 1 : ℕ) := by
          have hts : (∑' r, if ¬ goodPred r then
              ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl') r else 0) =
              ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
                ∑' r, if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r else 0 := by
            calc
              _ = ∑' r, ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
                    (if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r else 0) := by
                  apply tsum_congr; intro r; by_cases h : ¬ goodPred r <;> simp [h, PMF.bind_apply, tsum_fintype]
              _ = ∑ y : Fin (n + 1), ∑' r, (flat (Fin (n + 1)) y) *
                    (if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r else 0) :=
                  ennreal_tsum_finset_sum Finset.univ _
              _ = _ := by apply Finset.sum_congr rfl; intro y _; exact ENNReal.tsum_mul_left
          rw [hts, ENNReal.toReal_sum]
          · simp only [flat, PMF.uniformOfFintype_apply, Fintype.card_fin, ENNReal.toReal_mul,
              ENNReal.toReal_inv, ENNReal.toReal_natCast, ← Finset.mul_sum, div_eq_inv_mul]
          · intro y _
            refine ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (ne_top_of_le_ne_top ENNReal.one_ne_top ?_)
            calc
              (∑' r, if ¬ goodPred r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r else 0)
                  ≤ ∑' r, simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl' r :=
                    ENNReal.tsum_le_tsum fun r => by split_ifs <;> simp
              _ = 1 := PMF.tsum_coe _
        change |win ((flat (Fin (n + 1))).bind fun y => realAnoExec P G₁ G₂R FR pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (k y)) -
                win ((flat (Fin (n + 1))).bind fun y => simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl)| ≤
               (∑' r, if ¬ goodPred r then
                 ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k y) gl fl' dl') r else 0).toReal
        rw [hwin_bind, hwin_bind, hbad_bind, ← sub_div, abs_div, abs_of_pos (by positivity : (0 : ℝ) < (n + 1 : ℕ)),
          ← Finset.sum_sub_distrib]
        apply div_le_div_of_nonneg_right _ (by positivity)
        refine (Finset.abs_sum_le_sum_abs ..).trans (Finset.sum_le_sum fun y _ => ?_)
        exact ih y gl fl' dl' hg2 hc0 hc1 haddr hflStar hflS hdl
      · cases oi with
        | g1 => exact ih (G₁ x) gl fl' dl' hg2 hc0 hc1 haddr hflStar hflS hdl
        | g2 =>
          let x' : D × M × Salt := x
          by_cases hbadStep : x' = addrStar ∨ (G₂ x').2 = s₀ ∨ (G₂ x').2 = s₁ ∨
              (x'.1 = G₁ pk₀ ∧ P.decrypt sk₀ (P.encrypt pk₀ x'.2.1 (G₂ x').1) ≠ x'.2.1) ∨
              (x'.1 = G₁ pk₁ ∧ P.decrypt sk₁ (P.encrypt pk₁ x'.2.1 (G₂ x').1) ≠ x'.2.1)
          · have hall_bad : ∀ r, r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl').support → ¬ goodPred r := by
              intro r hr hgp
              have hx : x' ∈ r.2.1 := (simTrace_mon P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl' r hr).1 x' List.mem_cons_self
              rcases hgp with ⟨_, _, _, _, hna, _, _, hg2s, hgc0, hgc1, _⟩
              rcases hbadStep with rfl | hs0 | hs1 | ⟨he0, hd0⟩ | ⟨he1, hd1⟩
              · exact hna hx
              · exact (hg2s x' hx).1 hs0
              · exact (hg2s x' hx).2 hs1
              · exact hd0 (hgc0 x' hx he0)
              · exact hd1 (hgc1 x' hx he1)
            have hrhs1 : (∑' r, if ¬ goodPred r then
                simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl' r else 0).toReal = 1 := by
              have hts : (∑' r, if ¬ goodPred r then
                  simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl' r else 0) =
                  ∑' r, simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl' r := by
                apply tsum_congr; intro r
                by_cases hmem : r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl').support
                · rw [if_pos (hall_bad r hmem)]
                · have hz : simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (G₂ x')) (x' :: gl) fl' dl' r = 0 :=
                    (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
                  simp [hz]
              rw [hts, PMF.tsum_coe, ENNReal.toReal_one]
            rw [realAnoExec_g2, simAnoExec_g2, simTrace_g2, hrhs1]
            exact hwin_diff_le_one _ _
          · have hneA : x' ≠ addrStar := fun h => hbadStep (Or.inl h)
            have hns0 : (G₂ x').2 ≠ s₀ := fun h => hbadStep (Or.inr (Or.inl h))
            have hns1 : (G₂ x').2 ≠ s₁ := fun h => hbadStep (Or.inr (Or.inr (Or.inl h)))
            have hc0x : x'.1 = G₁ pk₀ → P.decrypt sk₀ (P.encrypt pk₀ x'.2.1 (G₂ x').1) = x'.2.1 := fun h1 =>
              by_contra fun h2 => hbadStep (Or.inr (Or.inr (Or.inr (Or.inl ⟨h1, h2⟩))))
            have hc1x : x'.1 = G₁ pk₁ → P.decrypt sk₁ (P.encrypt pk₁ x'.2.1 (G₂ x').1) = x'.2.1 := fun h1 =>
              by_contra fun h2 => hbadStep (Or.inr (Or.inr (Or.inr (Or.inr ⟨h1, h2⟩))))
            have hupd : G₂R x' = G₂ x' := Function.update_of_ne hneA (rStar, kStar) G₂
            rw [realAnoExec_g2, simAnoExec_g2, simTrace_g2, hupd]
            exact ih (G₂ x') (x' :: gl) fl' dl'
              (fun e he => (List.mem_cons.mp he).elim (fun h => h ▸ ⟨hns0, hns1⟩) (hg2 e))
              (fun e he h1 => (List.mem_cons.mp he).elim (fun h => h ▸ hc0x (h ▸ h1)) (fun ht => hc0 e ht h1))
              (fun e he h1 => (List.mem_cons.mp he).elim (fun h => h ▸ hc1x (h ▸ h1)) (fun ht => hc1 e ht h1))
              (fun hm => (List.mem_cons.mp hm).elim (fun h => hneA h.symm) haddr)
              hflStar hflS hdl
        | f =>
          let x' : C × Salt × K := x
          by_cases hbadStep : x' = (ctStar.1, ctStar.2, kStar) ∨ x'.2.2 = s₀ ∨ x'.2.2 = s₁
          · have hall_bad : ∀ r, r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl').support → ¬ goodPred r := by
              intro r hr hgp
              have hx : x' ∈ r.2.2.1 := (simTrace_mon P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl' r hr).2.1 x' List.mem_cons_self
              rcases hgp with ⟨_, _, _, _, _, hnf, hfs, _, _, _, _⟩
              rcases hbadStep with rfl | hs0 | hs1
              · exact hnf hx
              · exact (hfs x' hx).1 hs0
              · exact (hfs x' hx).2 hs1
            have hrhs1 : (∑' r, if ¬ goodPred r then
                simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl' r else 0).toReal = 1 := by
              have hts : (∑' r, if ¬ goodPred r then
                  simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl' r else 0) =
                  ∑' r, simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl' r := by
                apply tsum_congr; intro r
                by_cases hmem : r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl').support
                · rw [if_pos (hall_bad r hmem)]
                · have hz : simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (F x')) gl (x' :: fl') dl' r = 0 :=
                    (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
                  simp [hz]
              rw [hts, PMF.tsum_coe, ENNReal.toReal_one]
            rw [realAnoExec_f, simAnoExec_f, simTrace_f, hrhs1]
            exact hwin_diff_le_one _ _
          · have hneF' : x' ≠ (ctStar.1, ctStar.2, kStar) := fun h => hbadStep (Or.inl h)
            have hns0 : x'.2.2 ≠ s₀ := fun h => hbadStep (Or.inr (Or.inl h))
            have hns1 : x'.2.2 ≠ s₁ := fun h => hbadStep (Or.inr (Or.inr h))
            have hFR : FR x' = F x' := by dsimp only [FR, glueF]; simp [hneF', hns0, hns1]
            rw [realAnoExec_f, simAnoExec_f, simTrace_f, hFR]
            exact ih (F x') gl (x' :: fl') dl' hg2 hc0 hc1 haddr
              (fun hm => (List.mem_cons.mp hm).elim (fun h => hneF' h.symm) hflStar)
              (fun y hy => (List.mem_cons.mp hy).elim (fun h => h ▸ ⟨hns0, hns1⟩) (hflS y))
              hdl
      · -- Decapsulation query `(j, ct)`:
        rcases x with ⟨j, ct⟩
        by_cases hct : ct = ctStar
        · rw [realAnoExec_dec, simAnoExec_dec, simTrace_dec]
          simp only [hct, ↓reduceIte]
          exact ih none gl fl' dl' hg2 hc0 hc1 haddr hflStar hflS hdl
        · let pk := if j = 0 then pk₀ else pk₁
          let sk := if j = 0 then sk₀ else sk₁
          let s  := if j = 0 then s₀ else s₁
          let pkh := G₁ pk
          let m := P.decrypt sk ct.1
          let addr : D × M × Salt := (pkh, m, ct.2)
          have hFR_rej : FR (ct.1, ct.2, s) = Hrej (j, ct) := by
            have hneC : (ct.1, ct.2, s) ≠ (ctStar.1, ctStar.2, kStar) := fun h => by
              have h1 := (Prod.mk.inj h).1; have h2 := (Prod.mk.inj (Prod.mk.inj h).2).1
              exact hct (Prod.ext h1 h2)
            dsimp only [FR, glueF]
            rw [if_neg hneC]
            rcases ct with ⟨c1, sa1⟩
            fin_cases j
            · dsimp only [s]; simp
            · dsimp only [s]; simp [hs01.symm]
          cases hfind : gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) with
          | some e =>
            have heMem : e ∈ gl := List.mem_of_find?_eq_some hfind
            have hePred := of_decide_eq_true (List.find?_some (p := fun e : D × M × Salt =>
              decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (G₂ e).1 = ct.1)) hfind)
            rcases hePred with ⟨he1, he2, heEnc⟩
            have hmEq : m = e.2.1 := by
              fin_cases j
              · dsimp only [m, sk, pk, pkh] at he1 heEnc ⊢
                rw [← heEnc]; exact hc0 e heMem he1
              · dsimp only [m, sk, pk, pkh] at he1 heEnc ⊢
                rw [← heEnc]; exact hc1 e heMem he1
            have haddrEq : addr = e := Prod.ext he1.symm (Prod.ext hmEq he2.symm)
            have hneA : addr ≠ addrStar := fun h => haddr (h ▸ haddrEq ▸ heMem)
            have hG2R : G₂R addr = G₂ e := by
              dsimp only [G₂R]; rw [Function.update_of_ne hneA, haddrEq]
            have hFR_acc : FR (ct.1, ct.2, (G₂ e).2) = F (ct.1, ct.2, (G₂ e).2) := by
              have hneC : (ct.1, ct.2, (G₂ e).2) ≠ (ctStar.1, ctStar.2, kStar) := fun h => by
                have h1 := (Prod.mk.inj h).1; have h2 := (Prod.mk.inj (Prod.mk.inj h).2).1
                exact hct (Prod.ext h1 h2)
              have ⟨hs0e, hs1e⟩ := hg2 e heMem
              simp [FR, glueF, hneC, hs0e, hs1e]
            rw [realAnoExec_dec, simAnoExec_dec, simTrace_dec]
            have hfind' : gl.find? (fun e => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧ e.2.2 = ct.2 ∧
                P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) = some e := hfind
            simp only [if_neg hct, hfind']
            have hreal_ans :
                (if ct.1 = P.encrypt pk m (G₂R addr).1 then FR (ct.1, ct.2, (G₂R addr).2) else FR (ct.1, ct.2, s)) =
                F (ct.1, ct.2, (G₂ e).2) := by
              rw [hG2R, hmEq, heEnc, if_pos rfl, hFR_acc]
            dsimp only [pk, sk, s, pkh, m, addr] at hreal_ans
            rw [hreal_ans]
            exact ih (some (F (ct.1, ct.2, (G₂ e).2))) gl fl' ((j, ct, gl) :: dl') hg2 hc0 hc1 haddr hflStar hflS
              (fun d hd => by
                rcases List.mem_cons.mp hd with rfl | ht
                · dsimp only; intro hnot _
                  have hmem' : (G₁ (if j = 0 then pk₀ else pk₁), P.decrypt (if j = 0 then sk₀ else sk₁) ct.1, ct.2) ∈ gl := by
                    change addr ∈ gl; rw [haddrEq]; exact heMem
                  exact (hnot hmem').elim
                · exact hdl d ht)
          | none =>
            by_cases hbadDec : addr ∉ gl ∧ addr ≠ addrStar ∧ P.encrypt pk m (G₂ addr).1 = ct.1
            · have hall_bad : ∀ r, r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl')).support → ¬ goodPred r := by
                intro r hr hgp
                have hd : (j, ct, gl) ∈ r.2.2.2 := (simTrace_mon P G₁ G₂ F Hrej pk₀ pk₁ ctStar _ gl fl' ((j, ct, gl) :: dl') r hr).2.2 (j, ct, gl) List.mem_cons_self
                rcases hgp with ⟨_, _, _, _, _, _, _, _, _, _, hdlr⟩
                exact hdlr (j, ct, gl) hd hbadDec.1 hbadDec.2.1 hbadDec.2.2
              have hrhs1 : (∑' r, if ¬ goodPred r then
                  simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl') r else 0).toReal = 1 := by
                have hts : (∑' r, if ¬ goodPred r then
                    simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl') r else 0) =
                    ∑' r, simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl') r := by
                  apply tsum_congr; intro r
                  by_cases hmem : r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl')).support
                  · rw [if_pos (hall_bad r hmem)]
                  · have hz : simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl' ((j, ct, gl) :: dl') r = 0 :=
                      (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
                    simp [hz]
                rw [hts, PMF.tsum_coe, ENNReal.toReal_one]
              rw [realAnoExec_dec, simAnoExec_dec, simTrace_dec]
              have hfind' : gl.find? (fun e => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧ e.2.2 = ct.2 ∧
                  P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) = none := hfind
              simp only [if_neg hct, hfind']
              rw [hrhs1]
              exact hwin_diff_le_one _ _
            · have hrejReal : ct.1 ≠ P.encrypt pk m (G₂R addr).1 := by
                by_cases hA : addr = addrStar
                · have hpkB : pk = pkB := by
                    have h1 : G₁ pk = G₁ pkB := (Prod.mk.inj hA).1
                    fin_cases j
                    · cases b
                      · rfl
                      · exact (hpkh h1).elim
                    · cases b
                      · exact (hpkh h1.symm).elim
                      · rfl
                  have hmB : m = μStar := (Prod.mk.inj (Prod.mk.inj hA).2).1
                  have hsB : ct.2 = saltStar := (Prod.mk.inj (Prod.mk.inj hA).2).2
                  have hupdA : (G₂R addr).1 = rStar := by rw [hA]; simp [G₂R]
                  rw [hupdA, hpkB, hmB]
                  intro heq
                  exact hct (Prod.ext heq hsB)
                · have hupdN : (G₂R addr).1 = (G₂ addr).1 := by
                    dsimp only [G₂R]; rw [Function.update_of_ne hA]
                  rw [hupdN]
                  by_cases hIn : addr ∈ gl
                  · have hnone := List.find?_eq_none.mp hfind addr hIn
                    simp only [decide_eq_true_eq, not_and] at hnone
                    exact fun heq => hnone rfl rfl heq.symm
                  · intro heq; exact hbadDec ⟨hIn, hA, heq.symm⟩
              rw [realAnoExec_dec, simAnoExec_dec, simTrace_dec]
              have hfind' : gl.find? (fun e => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧ e.2.2 = ct.2 ∧
                  P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) = none := hfind
              simp only [if_neg hct, hfind']
              have hreal_ans :
                  (if ct.1 = P.encrypt pk m (G₂R addr).1 then FR (ct.1, ct.2, (G₂R addr).2) else FR (ct.1, ct.2, s)) =
                  Hrej (j, ct) := by
                rw [if_neg hrejReal, hFR_rej]
              dsimp only [pk, sk, s, pkh, m, addr] at hreal_ans
              rw [hreal_ans]
              exact ih (some (Hrej (j, ct))) gl fl' ((j, ct, gl) :: dl') hg2 hc0 hc1 haddr hflStar hflS
                (fun d hd => by
                  rcases List.mem_cons.mp hd with rfl | ht
                  · dsimp only; intro hnot hne heq; exact hbadDec ⟨hnot, hne, heq⟩
                  · exact hdl d ht)
  exact hbad_sum prog [] [] [] (by simp) (by simp) (by simp) (by simp) (by simp) (by simp) (by simp)

/-! ### Part 2b: Exact ROM Averaging & Prefix-Resampling Bounds -/

private theorem glueF_uniform (s₀ s₁ : K) (ctStar : C × Salt) (kStar : K)
    (hs01 : s₀ ≠ s₁) (hk0 : kStar ≠ s₀) (hk1 : kStar ≠ s₁) :
    ((flat (C × Salt × K → SS)).bind fun F =>
      (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
        (flat SS).map fun ssStar => glueF F Hrej s₀ s₁ ctStar kStar ssStar) =
    flat (C × Salt × K → SS) := by
  -- Every coordinate `x : C × Salt × K` reads a distinct independent slot of `(F, Hrej, ssStar)`!
  -- Prove directly via an equivalence `Equiv` splitting `C × Salt × K` into `{x*} ⊕ ({0} × CT) ⊕ ({1} × CT) ⊕ rest`!
  let xStar : C × Salt × K := (ctStar.1, ctStar.2, kStar)
  let Rest := {x : C × Salt × K // x ≠ xStar ∧ x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁}
  let dropF : (C × Salt × K → SS) → (Rest → SS) := fun F x => F x.1
  have hdrop : (flat (C × Salt × K → SS)).map dropF = flat (Rest → SS) := by
    let e : (C × Salt × K → SS) ≃ (Rest → SS) × ({x : C × Salt × K // ¬ (x ≠ xStar ∧ x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁)} → SS) :=
      { toFun := fun F => (fun x => F x.1, fun x => F x.1)
        invFun := fun p x => if h : x ≠ xStar ∧ x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁ then p.1 ⟨x, h⟩ else p.2 ⟨x, h⟩
        left_inv := fun F => funext fun x => by by_cases h : x ≠ xStar ∧ x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁ <;> simp [h]
        right_inv := fun ⟨a, b⟩ => Prod.ext (funext fun ⟨x, hx⟩ => by simp [hx]) (funext fun ⟨x, hx⟩ => by simp [hx]) }
    have h1 : (flat (C × Salt × K → SS)).map e =
        (flat (Rest → SS)).bind fun a => (flat _).map fun b => (a, b) := by
      rw [flat_equiv e]
      ext ⟨a, b⟩
      simp only [flat, PMF.bind_apply, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype,
        Fintype.card_prod, Nat.cast_mul]
      rw [Finset.sum_eq_single a]
      · rw [Finset.sum_eq_single b]
        · simp only [↓reduceIte]
          rw [ENNReal.mul_inv (Or.inl (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')) (Or.inl (ENNReal.natCast_ne_top _))]
        · intro y _ hy; simp [hy.symm]
        · intro h; exact absurd (Finset.mem_univ _) h
      · intro x _ hx; rw [Finset.sum_eq_zero (fun y _ => by simp [hx.symm]), mul_zero]
      · intro h; exact absurd (Finset.mem_univ _) h
    have h2 : dropF = Prod.fst ∘ e := rfl
    rw [h2, ← PMF.map_comp, h1, PMF.map_bind]
    simp only [PMF.map_comp, Function.comp_def]
    have hconst : ∀ a : Rest → SS,
        PMF.map (fun _ : {x : C × Salt × K // ¬ (x ≠ xStar ∧ x.2.2 ≠ s₀ ∧ x.2.2 ≠ s₁)} → SS => a)
          (flat _) = PMF.pure a := fun a => PMF.map_const _ a
    simp_rw [hconst]
    exact PMF.bind_pure _
  let merge : (Rest → SS) × (Fin 2 × (C × Salt) → SS) × SS → (C × Salt × K → SS) :=
    fun ⟨Fr, Hrej, ssStar⟩ x =>
      if h : x = xStar then ssStar
      else if h0 : x.2.2 = s₀ then Hrej (0, (x.1, x.2.1))
      else if h1 : x.2.2 = s₁ then Hrej (1, (x.1, x.2.1))
      else Fr ⟨x, ⟨h, h0, h1⟩⟩
  have hmerge_eq : ∀ F Hrej ssStar, glueF F Hrej s₀ s₁ ctStar kStar ssStar = merge (dropF F, Hrej, ssStar) := by
    intro F Hrej ssStar; funext x
    unfold glueF merge dropF xStar
    by_cases h : x = (ctStar.1, ctStar.2, kStar)
    · simp [h]
    · by_cases h0 : x.2.2 = s₀
      · simp [h, h0]
      · by_cases h1 : x.2.2 = s₁ <;> simp [h, h0, h1]
  have hmerge_bij : Function.Bijective merge := by
    refine ⟨?_, ?_⟩
    · rintro ⟨Fr₁, H₁, ss₁⟩ ⟨Fr₂, H₂, ss₂⟩ heq
      have hss : ss₁ = ss₂ := by
        have := congrFun heq xStar; simp [merge] at this; exact this
      have hH : H₁ = H₂ := by
        funext ⟨j, ct⟩
        fin_cases j
        · have hne : (ct.1, ct.2, s₀) ≠ xStar := fun h => hk0 (congrArg (fun u => u.2.2) h).symm
          have := congrFun heq (ct.1, ct.2, s₀)
          simp [merge, hne] at this; exact this
        · have hne : (ct.1, ct.2, s₁) ≠ xStar := fun h => hk1 (congrArg (fun u => u.2.2) h).symm
          have := congrFun heq (ct.1, ct.2, s₁)
          simp [merge, hne, hs01.symm] at this; exact this
      have hFr : Fr₁ = Fr₂ := by
        funext ⟨x, hx, hx0, hx1⟩
        have := congrFun heq x
        simp [merge, hx, hx0, hx1] at this; exact this
      exact Prod.ext hFr (Prod.ext hH hss)
    · intro G
      refine ⟨(fun x => G x.1, fun ⟨j, ct⟩ => G (ct.1, ct.2, if j = 0 then s₀ else s₁), G xStar), ?_⟩
      funext ⟨c, sa, k⟩; dsimp only [merge]
      by_cases h : (c, sa, k) = xStar
      · rw [dif_pos h, h]
      · rw [dif_neg h]
        by_cases h0 : k = s₀
        · rw [dif_pos h0]; simp [h0]
        · rw [dif_neg h0]
          by_cases h1 : k = s₁
          · rw [dif_pos h1]; simp [h1]
          · rw [dif_neg h1]
  let eMerge : ((Rest → SS) × (Fin 2 × (C × Salt) → SS) × SS) ≃ (C × Salt × K → SS) :=
    Equiv.ofBijective merge hmerge_bij
  have hprod : ((flat (Rest → SS)).bind fun Fr =>
      (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
        (flat SS).map fun ssStar => (Fr, Hrej, ssStar)) =
      flat ((Rest → SS) × (Fin 2 × (C × Salt) → SS) × SS) := by
    ext ⟨Fr, Hrej, ssStar⟩
    simp only [flat, PMF.bind_apply, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype,
      Fintype.card_prod, Nat.cast_mul]
    rw [Finset.sum_eq_single Fr]
    · rw [Finset.sum_eq_single Hrej]
      · rw [Finset.sum_eq_single ssStar]
        · simp only [↓reduceIte]
          rw [ENNReal.mul_inv (Or.inl (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')) (Or.inl (ENNReal.natCast_ne_top _)),
              ENNReal.mul_inv (Or.inl (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')) (Or.inl (ENNReal.natCast_ne_top _))]
        · intro b _ hb; simp [hb.symm]
        · intro h; exact absurd (Finset.mem_univ _) h
      · intro b _ hb; rw [Finset.sum_eq_zero (fun c _ => by simp [hb.symm]), mul_zero]
      · intro h; exact absurd (Finset.mem_univ _) h
    · intro b _ hb; rw [Finset.sum_eq_zero (fun c _ => by rw [Finset.sum_eq_zero (fun d _ => by simp [hb.symm]), mul_zero]), mul_zero]
    · intro h; exact absurd (Finset.mem_univ _) h
  calc
    ((flat (C × Salt × K → SS)).bind fun F =>
      (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
        (flat SS).map fun ssStar => glueF F Hrej s₀ s₁ ctStar kStar ssStar)
        = ((flat (C × Salt × K → SS)).map dropF).bind fun Fr =>
            (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
              (flat SS).map fun ssStar => eMerge (Fr, Hrej, ssStar) := by
          rw [PMF.bind_map]; apply congrArg (flat _).bind; funext F
          apply congrArg (flat _).bind; funext Hrej
          apply congrArg (PMF.map · _); funext ssStar
          exact hmerge_eq F Hrej ssStar
    _ = (((flat (Rest → SS)).bind fun Fr =>
          (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
            (flat SS).map fun ssStar => (Fr, Hrej, ssStar))).map eMerge := by
          rw [hdrop, PMF.map_bind]; apply congrArg (flat _).bind; funext Fr
          rw [PMF.map_bind]; apply congrArg (flat _).bind; funext Hrej
          rw [PMF.map_comp]; rfl
    _ = flat (C × Salt × K → SS) := by rw [hprod, flat_equiv eMerge]

private theorem update_uniform {α β : Type} [Fintype α] [Fintype β] [Nonempty β] [DecidableEq α]
    (x : α) :
    ((flat (α → β)).bind fun f => (flat β).map fun y => Function.update f x y) = flat (α → β) := by
  ext g
  simp only [flat, PMF.bind_apply, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype]
  have h1 : ∀ f : α → β, (∑ y : β, if g = Function.update f x y then (Fintype.card β : ℝ≥0∞)⁻¹ else 0) =
      if ∀ z ≠ x, f z = g z then (Fintype.card β : ℝ≥0∞)⁻¹ else 0 := fun f => by
    by_cases hall : ∀ z ≠ x, f z = g z
    · rw [if_pos hall, Finset.sum_eq_single (g x)]
      · have heq : g = Function.update f x (g x) := funext fun z => by
          by_cases hz : z = x
          · subst hz; simp
          · simp [hz, (hall z hz).symm]
        rw [if_pos heq]
      · intro y _ hy; rw [if_neg]; intro heq
        exact hy (by have := congrFun heq x; simpa using this.symm)
      · intro h; exact absurd (Finset.mem_univ _) h
    · rw [if_neg hall]; apply Finset.sum_eq_zero; intro y _
      rw [if_neg]; intro heq; apply hall; intro z hz
      have := congrFun heq z; simpa [hz] using this.symm
  simp_rw [h1]
  have hcnt : (Finset.univ.filter fun f : α → β => ∀ z ≠ x, f z = g z).card = Fintype.card β := by
    let e : {f : α → β // ∀ z ≠ x, f z = g z} ≃ β :=
      { toFun := fun f => f.1 x
        invFun := fun y => ⟨Function.update g x y, fun z hz => Function.update_of_ne hz _ _⟩
        left_inv := fun ⟨f, hf⟩ => Subtype.ext (funext fun z => by
          by_cases hz : z = x
          · subst hz; simp
          · simp [hz, hf z hz])
        right_inv := fun y => by simp }
    calc
      (Finset.univ.filter fun f : α → β => ∀ z ≠ x, f z = g z).card
          = Fintype.card {f : α → β // ∀ z ≠ x, f z = g z} := (Fintype.card_subtype _).symm
      _ = Fintype.card β := Fintype.card_congr e
  have hsum : (∑ f : α → β, (Fintype.card (α → β) : ℝ≥0∞)⁻¹ *
      (if ∀ z ≠ x, f z = g z then (Fintype.card β : ℝ≥0∞)⁻¹ else 0)) =
      (Fintype.card (α → β) : ℝ≥0∞)⁻¹ := by
    rw [← Finset.mul_sum, ← Finset.sum_filter, Finset.sum_const, nsmul_eq_mul, hcnt]
    have hpos : (Fintype.card β : ℝ≥0∞) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
    rw [ENNReal.mul_inv_cancel hpos (ENNReal.natCast_ne_top _), mul_one]
  exact hsum

private theorem sum_flat_update_avg {α β : Type} [Fintype α] [Fintype β] [Nonempty β] [DecidableEq α]
    (x : α) (Fval : (α → β) → ℝ) :
    (∑ G : α → β, (flat (α → β) G).toReal * Fval G) =
      ∑ y : β, (flat β y).toReal * ∑ G : α → β, (flat (α → β) G).toReal * Fval (Function.update G x y) := by
  have hlaw := update_uniform (α := α) (β := β) x
  have h1 : (∑ G₂ : α → β, (flat (α → β) G₂).toReal * Fval G₂) =
      ∑ G₂ : α → β, (∑ G : α → β, (flat (α → β) G).toReal *
        ∑ y : β, (flat β y).toReal * (if G₂ = Function.update G x y then Fval G₂ else 0)) := by
    apply Finset.sum_congr rfl; intro G₂ _
    have hprob : (flat (α → β) G₂).toReal =
        ∑ G : α → β, (flat (α → β) G).toReal * ∑ y : β, if G₂ = Function.update G x y then (flat β y).toReal else 0 := by
      conv_lhs => rw [← hlaw]
      rw [PMF.bind_apply, tsum_fintype,
        ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _))]
      apply Finset.sum_congr rfl; intro G _
      rw [ENNReal.toReal_mul, PMF.map_apply, tsum_fintype,
        ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
      congr 1; apply Finset.sum_congr rfl; intro y _; split_ifs <;> simp
    rw [hprob, Finset.sum_mul]
    apply Finset.sum_congr rfl; intro G _
    rw [mul_assoc, Finset.sum_mul]
    congr 1; apply Finset.sum_congr rfl; intro y _
    split_ifs <;> simp
  rw [h1, Finset.sum_comm]
  have h2 : (∑ G : α → β, ∑ G₂ : α → β, (flat (α → β) G).toReal *
      ∑ y : β, (flat β y).toReal * (if G₂ = Function.update G x y then Fval G₂ else 0)) =
      ∑ G : α → β, (flat (α → β) G).toReal * ∑ y : β, (flat β y).toReal * Fval (Function.update G x y) := by
    apply Finset.sum_congr rfl; intro G _
    rw [← Finset.mul_sum]; congr 1
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro y _
    rw [← Finset.mul_sum]; congr 1
    rw [Finset.sum_eq_single (Function.update G x y)]
    · simp
    · intro G₂ _ hne; simp [hne]
    · intro h; exact absurd (Finset.mem_univ _) h
  rw [h2]
  simp_rw [Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro y _
  apply Finset.sum_congr rfl; intro G _; ring

private theorem sum_add_const_left {α : Type} [Fintype α] (w : α → ℝ) (hw : (∑ a : α, w a) = 1) (C : ℝ) (f : α → ℝ) :
    (∑ a : α, w a * (C + f a)) = C + ∑ a : α, w a * f a := by
  simp_rw [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, hw, one_mul]

private theorem sum_comm_mul {α β : Type} [Fintype α] [Fintype β]
    (u : α → ℝ) (v : β → ℝ) (f : α → β → ℝ) :
    (∑ a : α, u a * ∑ b : β, v b * f a b) = ∑ b : β, v b * ∑ a : α, u a * f a b := by
  simp_rw [Finset.mul_sum]; rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro b _; apply Finset.sum_congr rfl; intro a _; ring

private theorem sum_flat_toReal_gen {α : Type} [Fintype α] [Nonempty α] :
    (∑ a : α, (flat α a).toReal) = 1 := by
  rw [← ENNReal.toReal_sum (fun _ _ => PMF.apply_ne_top _ _), ← tsum_fintype (L := SummationFilter.unconditional _), PMF.tsum_coe, ENNReal.toReal_one]

/-- Probability that `simTrace` triggers a predicate `E` on its final trace, averaged
over `G₂ ← flat (D × M × Salt → R × K)` with `G₁, F, Hrej` fixed. -/
def simTraceProb (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
    (E : (D × M × Salt → R × K) →
      (Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt))) → Prop) : ℝ :=
  (∑ G₂ : D × M × Salt → R × K,
    (flat (D × M × Salt → R × K) G₂).toReal *
      (∑' r, if E G₂ r then simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar prog [] [] [] r else 0).toReal)

private theorem trace_prob_le_one {α : Type} (μ : PMF α) (E : α → Prop) [DecidablePred E] :
    (∑' r, if E r then μ r else 0).toReal ≤ 1 := by
  refine ENNReal.toReal_le_of_le_ofReal zero_le_one ?_
  rw [ENNReal.ofReal_one]
  exact (ENNReal.tsum_le_tsum fun r => by split_ifs <;> simp).trans_eq (PMF.tsum_coe μ)

private theorem trace_prob_union {α : Type} (μ : PMF α) (E₁ E₂ : α → Prop) :
    (∑' r, if E₁ r ∨ E₂ r then μ r else 0).toReal ≤
      (∑' r, if E₁ r then μ r else 0).toReal + (∑' r, if E₂ r then μ r else 0).toReal := by
  have hne (E : α → Prop) : (∑' r, if E r then μ r else 0) ≠ ⊤ :=
    ne_top_of_le_ne_top ENNReal.one_ne_top ((ENNReal.tsum_le_tsum fun r => by split_ifs <;> simp).trans_eq (PMF.tsum_coe μ))
  rw [← ENNReal.toReal_add (hne E₁) (hne E₂)]
  apply ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨hne E₁, hne E₂⟩)
  rw [← ENNReal.tsum_add]
  apply ENNReal.tsum_le_tsum; intro r
  by_cases h1 : E₁ r <;> by_cases h2 : E₂ r <;> simp [h1, h2]

private theorem trace_prob_mono {α : Type} (μ : PMF α) {E₁ E₂ : α → Prop} (h : ∀ r, E₁ r → E₂ r) :
    (∑' r, if E₁ r then μ r else 0).toReal ≤ (∑' r, if E₂ r then μ r else 0).toReal := by
  have hne : (∑' r, if E₂ r then μ r else 0) ≠ ⊤ :=
    ne_top_of_le_ne_top ENNReal.one_ne_top ((ENNReal.tsum_le_tsum fun r => by split_ifs <;> simp).trans_eq (PMF.tsum_coe μ))
  apply ENNReal.toReal_mono hne
  apply ENNReal.tsum_le_tsum; intro r
  by_cases h1 : E₁ r
  · simp [h1, h r h1]
  · simp [h1]

/-- **Prefix-Resampling Lemma for `G₂` queries (proves both `2 q₂ / |K|` and `2 q₂ · δ₁`):**
For any predicate `B : (D × M × Salt) → (R × K) → Prop` whose probability over a
uniform `rk ← R × K` is at most `pB` for every address `x`, any program making at
most `q₂` queries to `G₂` triggers `∃ e ∈ g2l, B e (G₂ e)` with probability at most
`q₂ · pB` over `G₂ ← flat`! -/
theorem simTrace_g2_bad_bound (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (B : (D × M × Salt) → (R × K) → Prop) {pB : ℝ} (hpB : 0 ≤ pB)
    (hB : ∀ x, (∑ rk : R × K, if B x rk then (flat (R × K) rk).toReal else 0) ≤ pB)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) (q₂ : ℕ)
    (hq₂ : USimulation.Within anoWG2 prog q₂) :
    simTraceProb P G₁ F Hrej pk₀ pk₁ ctStar prog (fun G₂ r => ∃ e ∈ r.2.1, B e (G₂ e)) ≤
      (q₂ : ℝ) * pB := by
  -- Prove by induction on `prog` with explicit `gl`, bounding ONLY NEW entries `e ∈ r.2.1 ∧ e ∉ gl`!
  -- Keeping `G₂` fixed on `gl` and averaging uniformly over `G₂` on `(gl)ᶜ`!
  suffices hgen : ∀ (p0 : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
      (q : ℕ) (hq : USimulation.Within anoWG2 p0 q)
      (gl : List (D × M × Salt)) (fl : List (C × Salt × K))
      (dl : List (Fin 2 × (C × Salt) × List (D × M × Salt)))
      (fix : D × M × Salt → R × K),
      (∑ G₂ : D × M × Salt → R × K,
        (flat (D × M × Salt → R × K) G₂).toReal *
          let G₂' := fun x => if x ∈ gl then fix x else G₂ x
          (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
            simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar p0 gl fl dl r else 0).toReal) ≤
        (q : ℝ) * pB by
    have h0 := hgen prog q₂ hq₂ [] [] [] (fun _ => Classical.choice inferInstance)
    simpa [simTraceProb] using h0
  intro p0
  induction p0 using OracleComp.inductionOn with
  | pure val =>
    intro q _ gl fl dl fix
    have hzero : ∀ G₂ : D × M × Salt → R × K,
        (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          simTrace P G₁ (fun x => if x ∈ gl then fix x else G₂ x) F Hrej pk₀ pk₁ ctStar (pure val) gl fl dl r else 0).toReal = 0 := fun G₂ => by
      have hts : (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          (PMF.pure (val, gl, fl, dl)) r else 0) = 0 := by
        rw [tsum_eq_single (val, gl, fl, dl)]
        · rw [if_neg]; rintro ⟨e, h1, h2, _⟩; exact h2 h1
        · intro r hr; simp [PMF.pure_apply, hr]
      change (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          (PMF.pure (val, gl, fl, dl)) r else 0).toReal = 0
      rw [hts]; simp
    simp_rw [hzero, mul_zero, Finset.sum_const_zero]
    exact mul_nonneg (Nat.cast_nonneg q) hpB
  | failure =>
    intro q _ gl fl dl fix
    have hzero : ∀ G₂ : D × M × Salt → R × K,
        (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          simTrace P G₁ (fun x => if x ∈ gl then fix x else G₂ x) F Hrej pk₀ pk₁ ctStar failure gl fl dl r else 0).toReal = 0 := fun G₂ => by
      have hts : (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          (PMF.pure (false, gl, fl, dl)) r else 0) = 0 := by
        rw [tsum_eq_single (false, gl, fl, dl)]
        · rw [if_neg]; rintro ⟨e, h1, h2, _⟩; exact h2 h1
        · intro r hr; simp [PMF.pure_apply, hr]
      change (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
          (PMF.pure (false, gl, fl, dl)) r else 0).toReal = 0
      rw [hts]; simp
    simp_rw [hzero, mul_zero, Finset.sum_const_zero]
    exact mul_nonneg (Nat.cast_nonneg q) hpB
  | query_bind i x k ih =>
    intro q hq gl fl dl fix
    rcases i with (n | oi) | ⟨⟩
    · -- Coin draw: average over `Fin (n + 1)`
      have hstep (G₂ : D × M × Salt → R × K) :
          let G₂' := fun z => if z ∈ gl then fix z else G₂ z
          (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
            ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl) r else 0).toReal =
          (∑ y : Fin (n + 1), (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
            simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) / (n + 1 : ℕ) := by
        intro G₂'
        have hts : (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
            ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl) r else 0) =
            ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
              ∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
                simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0 := by
          calc
            _ = ∑' r, ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
                  (if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
                    simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0) := by
                apply tsum_congr; intro r; by_cases h : ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) <;>
                  simp [h, PMF.bind_apply, tsum_fintype]
            _ = ∑ y : Fin (n + 1), ∑' r, (flat (Fin (n + 1)) y) *
                  (if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (G₂' e) then
                    simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0) := ennreal_tsum_finset_sum Finset.univ _
            _ = _ := by apply Finset.sum_congr rfl; intro y _; exact ENNReal.tsum_mul_left
        rw [hts, ENNReal.toReal_sum]
        · simp only [flat, PMF.uniformOfFintype_apply, Fintype.card_fin, ENNReal.toReal_mul,
            ENNReal.toReal_inv, ENNReal.toReal_natCast, ← Finset.mul_sum, div_eq_inv_mul]
        · intro y _
          refine ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (ne_top_of_le_ne_top ENNReal.one_ne_top ?_)
          exact (ENNReal.tsum_le_tsum fun r => by split_ifs <;> [exact le_rfl; exact zero_le]).trans_eq (PMF.tsum_coe _)
      have hsum_eq :
          (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inl n)) x) >>= k) gl fl dl r else 0).toReal) =
          (∑ y : Fin (n + 1), ∑ G₂ : D × M × Salt → R × K,
            (flat (D × M × Salt → R × K) G₂).toReal *
              (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) / (n + 1 : ℕ) := by
        rw [Finset.sum_comm, Finset.sum_div]
        apply Finset.sum_congr rfl; intro G₂ _
        rw [← Finset.mul_sum, mul_div_assoc]; congr 1
        rw [simTrace_coin]; exact hstep G₂
      have hle : (∑ y : Fin (n + 1), ∑ G₂ : D × M × Salt → R × K,
          (flat (D × M × Salt → R × K) G₂).toReal *
            (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) ≤
          ∑ _y : Fin (n + 1), (q : ℝ) * pB :=
        Finset.sum_le_sum fun y _ => ih y q (hq.2 y) gl fl dl fix
      change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
      rw [hsum_eq]
      refine (div_le_div_of_nonneg_right hle (by positivity)).trans_eq ?_
      simp only [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
      field_simp
    · cases oi with
      | g1 => exact ih (G₁ x) q (hq.2 (G₁ x)) gl fl dl fix
      | f  => exact ih (F x) q (hq.2 (F x)) gl (x :: fl) dl fix
      | g2 =>
        obtain ⟨q', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hq.1; dsimp [anoWG2] at this; omega : q ≠ 0)
        by_cases hx : (x : D × M × Salt) ∈ gl
        · have heqG (G₂ : D × M × Salt → R × K) :
              (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) = (fun z => if z ∈ gl then fix z else G₂ z) := by
            funext z
            by_cases hz : z = x
            · rw [hz, if_pos List.mem_cons_self, if_pos hx]
            · simp [List.mem_cons, hz]
          have hmem (e : D × M × Salt) : (e ∉ (x : D × M × Salt) :: gl) ↔ (e ∉ gl) := by
            constructor
            · intro h hm; exact h (List.mem_cons_of_mem _ hm)
            · intro h hm; exact (List.mem_cons.mp hm).elim (fun h1 => h (h1 ▸ hx)) h
          have hstep := ih (fix x) q' (hq.2 (fix x)) ((x : D × M × Salt) :: gl) fl dl fix
          have hcongr : ∀ G₂ : D × M × Salt → R × K,
              (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl r else 0).toReal =
              (∑' r, if ∃ e ∈ r.2.1, e ∉ (x : D × M × Salt) :: gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (k (fix x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal := fun G₂ => by
            rw [simTrace_g2, if_pos hx]
            congr 1; apply tsum_congr; intro r
            have hpmf : simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (fix x)) ((x : D × M × Salt) :: gl) fl dl =
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (fix x)) ((x : D × M × Salt) :: gl) fl dl := by
              congr 1; funext z
              by_cases hz : z = x
              · rw [hz]; simp [hx]
              · simp [List.mem_cons, hz]
            have hiff : (∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e)) ↔
                (∃ e ∈ r.2.1, e ∉ (x : D × M × Salt) :: gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then fix e else G₂ e)) := by
              constructor
              · rintro ⟨e, h1, h2, h3⟩
                refine ⟨e, h1, (hmem e).mpr h2, ?_⟩
                rw [if_neg ((hmem e).mpr h2)]; rw [if_neg h2] at h3; exact h3
              · rintro ⟨e, h1, h2, h3⟩
                refine ⟨e, h1, (hmem e).mp h2, ?_⟩
                rw [if_neg ((hmem e).mp h2)]; rw [if_neg h2] at h3; exact h3
            split_ifs with h1 h2 h2
            · exact congrArg (fun p : PMF _ => p r) hpmf
            · exact (h2 (by convert hiff.mp (by convert h1))).elim
            · exact (h1 (by convert hiff.mpr (by convert h2))).elim
            · rfl
          have hsum_eq : (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl r else 0).toReal) =
              ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              (∑' r, if ∃ e ∈ r.2.1, e ∉ (x : D × M × Salt) :: gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (k (fix x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal :=
            Finset.sum_congr rfl fun G₂ _ => by rw [hcongr G₂]
          change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
          rw [hsum_eq]
          have hstep' : (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              (∑' r, if ∃ e ∈ r.2.1, e ∉ (x : D × M × Salt) :: gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (k (fix x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal) ≤ (q' : ℝ) * pB := by
            convert hstep
          have hmono : ((q' : ℝ) * pB) ≤ (((q' + 1 : ℕ) : ℝ) * pB) := by rw [Nat.cast_succ]; nlinarith [hpB]
          exact hstep'.trans hmono
        · let Fval : (D × M × Salt → R × K) → ℝ := fun G₂ =>
            (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (k (G₂ x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal
          have hcongr0 : ∀ G₂ : D × M × Salt → R × K,
              (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else G₂ e) then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl r else 0).toReal =
              Fval G₂ := fun G₂ => by rw [simTrace_g2, if_neg hx]
          have hres : (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * Fval G₂) =
              ∑ rk : R × K, (flat (R × K) rk).toReal *
                ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix x rk e else G₂ e) then
                    simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z)
                      F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal := by
            rw [sum_flat_update_avg (α := D × M × Salt) (β := R × K) x Fval]
            apply Finset.sum_congr rfl; intro rk _
            congr 1; apply Finset.sum_congr rfl; intro G₂ _
            congr 1
            have heqU : (fun z => if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) =
                (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) := by
              funext z
              by_cases hz : z = (x : D × M × Salt)
              · rw [hz, if_neg hx, if_pos List.mem_cons_self, Function.update_self, Function.update_self]
              · by_cases hm : z ∈ gl
                · rw [if_pos hm, if_pos (List.mem_cons_of_mem _ hm), Function.update_of_ne hz]
                · rw [if_neg hm, if_neg (by simp [List.mem_cons, hz, hm]), Function.update_of_ne hz]
            dsimp only [Fval]
            rw [Function.update_self]
            congr 1; apply tsum_congr; intro r
            have hpmf : simTrace P G₁ (fun z => if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl =
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl := by
              rw [heqU]
            have hiff : (∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ gl then fix e else Function.update G₂ (x : D × M × Salt) rk e)) ↔
                (∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk e else G₂ e)) := by
              constructor
              · rintro ⟨e, h1, h2, h3⟩; refine ⟨e, h1, h2, ?_⟩
                have hpt : (if e ∈ gl then fix e else Function.update G₂ (x : D × M × Salt) rk e) =
                    (if e ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk e else G₂ e) := by
                  by_cases hz : e = (x : D × M × Salt)
                  · rw [hz, if_neg hx, if_pos List.mem_cons_self, Function.update_self, Function.update_self]
                  · by_cases hm : e ∈ gl
                    · rw [if_pos hm, if_pos (List.mem_cons_of_mem _ hm), Function.update_of_ne hz]
                    · rw [if_neg hm, if_neg (by simp [List.mem_cons, hz, hm]), Function.update_of_ne hz]
                rwa [← hpt]
              · rintro ⟨e, h1, h2, h3⟩; refine ⟨e, h1, h2, ?_⟩
                have hpt : (if e ∈ gl then fix e else Function.update G₂ (x : D × M × Salt) rk e) =
                    (if e ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk e else G₂ e) := by
                  by_cases hz : e = (x : D × M × Salt)
                  · rw [hz, if_neg hx, if_pos List.mem_cons_self, Function.update_self, Function.update_self]
                  · by_cases hm : e ∈ gl
                    · rw [if_pos hm, if_pos (List.mem_cons_of_mem _ hm), Function.update_of_ne hz]
                    · rw [if_neg hm, if_neg (by simp [List.mem_cons, hz, hm]), Function.update_of_ne hz]
                rwa [hpt]
            split_ifs with h1 h2 h2
            · exact congrArg (fun p : PMF _ => p r) hpmf
            · exact (h2 (by convert hiff.mp (by convert h1))).elim
            · exact (h1 (by convert hiff.mpr (by convert h2))).elim
            · rfl
          change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
          simp_rw [hcongr0]
          rw [hres]
          have hsplit (rk : R × K) :
              (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix x rk e else G₂ e) then
                  simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z)
                    F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal) ≤
              (if B x rk then (1 : ℝ) else 0) + (q' : ℝ) * pB := by
            by_cases hBx : B x rk
            · rw [if_pos hBx]
              have h1 : (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (∑' r, if ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix x rk e else G₂ e) then
                    simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z)
                      F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal) ≤
                  ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * 1 :=
                Finset.sum_le_sum fun G₂ _ => mul_le_mul_of_nonneg_left (trace_prob_le_one _ _) ENNReal.toReal_nonneg
              have hs1 : (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * 1) = 1 := by
                simp_rw [mul_one]
                exact sum_flat_toReal_gen
              linarith [mul_nonneg (Nat.cast_nonneg (α := ℝ) q') hpB]
            · rw [if_neg hBx, zero_add]
              have hih := ih rk q' (hq.2 rk) ((x : D × M × Salt) :: gl) fl dl (Function.update fix x rk)
              refine le_trans (Finset.sum_le_sum fun G₂ _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg) hih
              convert trace_prob_mono (simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z)
                F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl)
                (E₁ := fun r => ∃ e ∈ r.2.1, e ∉ gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix x rk e else G₂ e))
                (E₂ := fun r => ∃ e ∈ r.2.1, e ∉ (x : D × M × Salt) :: gl ∧ B e (if e ∈ (x : D × M × Salt) :: gl then Function.update fix x rk e else G₂ e))
                (fun r ⟨e, he1, he2, heB⟩ => ⟨e, he1, fun hm => (List.mem_cons.mp hm).elim (fun h => by
                  subst h; rw [if_pos List.mem_cons_self, Function.update_self] at heB; exact hBx heB) he2, heB⟩)
          calc
            ∑ rk : R × K, (flat (R × K) rk).toReal * _
                ≤ ∑ rk : R × K, (flat (R × K) rk).toReal * ((if B x rk then (1 : ℝ) else 0) + (q' : ℝ) * pB) :=
                  Finset.sum_le_sum fun rk _ => mul_le_mul_of_nonneg_left (hsplit rk) ENNReal.toReal_nonneg
            _ = (∑ rk : R × K, if B x rk then (flat (R × K) rk).toReal else 0) + (q' : ℝ) * pB := by
                  simp_rw [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, mul_ite, mul_one, mul_zero]
                  rw [sum_flat_toReal_gen, one_mul]
            _ ≤ pB + (q' : ℝ) * pB := add_le_add_left (hB x) _
            _ = ((q'.succ : ℕ) : ℝ) * pB := by rw [Nat.cast_succ]; ring
    · rcases x with ⟨j, ct⟩
      by_cases hct : ct = ctStar
      · have hstep0 : ∀ G₂ : D × M × Salt → R × K,
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
              (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k none) gl fl dl := fun G₂ => by
          rw [simTrace_dec, if_pos hct]
        simp_rw [hstep0]
        exact ih none q (hq.2 none) gl fl dl fix
      · let pk := if j = 0 then pk₀ else pk₁
        let pkh := G₁ pk
        have hfindEq (G₂ : D × M × Salt → R × K) :
            gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (if e ∈ gl then fix e else G₂ e).1 = ct.1)) =
            gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) := by
          apply List.find?_congr; intro e he; simp [he]
        cases hfn : gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) with
        | none =>
          have hstep_none : ∀ G₂ : D × M × Salt → R × K,
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl ((j, ct, gl) :: dl) := fun G₂ => by
            rw [simTrace_dec, if_neg hct]; dsimp only; rw [hfindEq G₂, hfn]
          simp_rw [hstep_none]
          exact ih (some (Hrej (j, ct))) q (hq.2 _) gl fl ((j, ct, gl) :: dl) fix
        | some e =>
          have heMem : e ∈ gl := List.mem_of_find?_eq_some hfn
          have hstep_some : ∀ G₂ : D × M × Salt → R × K,
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (some (F (ct.1, ct.2, (fix e).2)))) gl fl ((j, ct, gl) :: dl) := fun G₂ => by
            rw [simTrace_dec, if_neg hct]; dsimp only; rw [hfindEq G₂, hfn]; simp [heMem]
          simp_rw [hstep_some]
          exact ih (some (F (ct.1, ct.2, (fix e).2))) q (hq.2 _) gl fl ((j, ct, gl) :: dl) fix

/-- **Prefix-Resampling Lemma for Unqueried Decapsulation Spreadness (`q_D · ε_spread`):**
If `∀ pk m c, Pr_{r ← R}[P.encrypt pk m r = c] ≤ ε_spread`, then any program making
at most `q_D` decapsulation queries produces an unqueried decapsulation ciphertext
matching `G₂` with probability at most `q_D · ε_spread` over `G₂ ← flat`! -/
theorem simTrace_dec_spread_bound (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS)
    (pk₀ : PK) (sk₀ : SK) (pk₁ : PK) (sk₁ : SK) (ctStar : C × Salt)
    {epsSpread : ℝ} (heps : 0 ≤ epsSpread)
    (hSpread : ∀ pk m c, (∑ r : R, if P.encrypt pk m r = c then (flat R r).toReal else 0) ≤ epsSpread)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) (q_D : ℕ)
    (hqD : USimulation.Within anoWD prog q_D) :
    simTraceProb P G₁ F Hrej pk₀ pk₁ ctStar prog (fun G₂ r =>
      ∃ d ∈ r.2.2.2,
        let pk := if d.1 = 0 then pk₀ else pk₁
        let sk := if d.1 = 0 then sk₀ else sk₁
        let m := P.decrypt sk d.2.1.1
        let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
        addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1) ≤
      (q_D : ℝ) * epsSpread := by
  let badDec (G₂ : D × M × Salt → R × K) (d : Fin 2 × (C × Salt) × List (D × M × Salt)) : Prop :=
    let pk := if d.1 = 0 then pk₀ else pk₁
    let sk := if d.1 = 0 then sk₀ else sk₁
    let m := P.decrypt sk d.2.1.1
    let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
    addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1
  -- Same clean `gl`-prefix induction, tracking only NEW decapsulation entries `d ∈ r.2.2.2 ∧ d ∉ dl`!
  suffices hgen : ∀ (p0 : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool)
      (q : ℕ) (hq : USimulation.Within anoWD p0 q)
      (gl : List (D × M × Salt)) (fl : List (C × Salt × K))
      (dl : List (Fin 2 × (C × Salt) × List (D × M × Salt)))
      (fix : D × M × Salt → R × K),
      (∑ G₂ : D × M × Salt → R × K,
        (flat (D × M × Salt → R × K) G₂).toReal *
          let G₂' := fun x => if x ∈ gl then fix x else G₂ x
          (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
            simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar p0 gl fl dl r else 0).toReal) ≤
        (q : ℝ) * epsSpread by
    have h0 := hgen prog q_D hqD [] [] [] (fun _ => Classical.choice inferInstance)
    simpa [simTraceProb, badDec] using h0
  intro p0
  induction p0 using OracleComp.inductionOn with
  | pure val =>
    intro q _ gl fl dl fix
    have hzero : ∀ G₂ : D × M × Salt → R × K,
        (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          simTrace P G₁ (fun x => if x ∈ gl then fix x else G₂ x) F Hrej pk₀ pk₁ ctStar (pure val) gl fl dl r else 0).toReal = 0 := fun G₂ => by
      have hts : (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          (PMF.pure (val, gl, fl, dl)) r else 0) = 0 := by
        rw [tsum_eq_single (val, gl, fl, dl)]
        · rw [if_neg]; rintro ⟨d, h1, h2, _⟩; exact h2 h1
        · intro r hr; simp [PMF.pure_apply, hr]
      change (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          (PMF.pure (val, gl, fl, dl)) r else 0).toReal = 0
      rw [hts]; simp
    simp_rw [hzero, mul_zero, Finset.sum_const_zero]
    exact mul_nonneg (Nat.cast_nonneg q) heps
  | failure =>
    intro q _ gl fl dl fix
    have hzero : ∀ G₂ : D × M × Salt → R × K,
        (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          simTrace P G₁ (fun x => if x ∈ gl then fix x else G₂ x) F Hrej pk₀ pk₁ ctStar failure gl fl dl r else 0).toReal = 0 := fun G₂ => by
      have hts : (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          (PMF.pure (false, gl, fl, dl)) r else 0) = 0 := by
        rw [tsum_eq_single (false, gl, fl, dl)]
        · rw [if_neg]; rintro ⟨d, h1, h2, _⟩; exact h2 h1
        · intro r hr; simp [PMF.pure_apply, hr]
      change (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun x => if x ∈ gl then fix x else G₂ x) d then
          (PMF.pure (false, gl, fl, dl)) r else 0).toReal = 0
      rw [hts]; simp
    simp_rw [hzero, mul_zero, Finset.sum_const_zero]
    exact mul_nonneg (Nat.cast_nonneg q) heps
  | query_bind i x k ih =>
    intro q hq gl fl dl fix
    rcases i with (n | oi) | ⟨⟩
    · have hstep (G₂ : D × M × Salt → R × K) :
          let G₂' := fun z => if z ∈ gl then fix z else G₂ z
          (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
            ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl) r else 0).toReal =
          (∑ y : Fin (n + 1), (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
            simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) / (n + 1 : ℕ) := by
        intro G₂'
        have hts : (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
            ((flat (Fin (n + 1))).bind fun y => simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl) r else 0) =
            ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
              ∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
                simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0 := by
          calc
            _ = ∑' r, ∑ y : Fin (n + 1), (flat (Fin (n + 1)) y) *
                  (if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
                    simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0) := by
                apply tsum_congr; intro r; by_cases h : ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d <;>
                  simp [h, PMF.bind_apply, tsum_fintype]
            _ = ∑ y : Fin (n + 1), ∑' r, (flat (Fin (n + 1)) y) *
                  (if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
                    simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0) := ennreal_tsum_finset_sum Finset.univ _
            _ = _ := by apply Finset.sum_congr rfl; intro y _; exact ENNReal.tsum_mul_left
        rw [hts, ENNReal.toReal_sum]
        · simp only [flat, PMF.uniformOfFintype_apply, Fintype.card_fin, ENNReal.toReal_mul,
            ENNReal.toReal_inv, ENNReal.toReal_natCast, ← Finset.mul_sum, div_eq_inv_mul]
        · intro y _
          refine ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (ne_top_of_le_ne_top ENNReal.one_ne_top ?_)
          exact (ENNReal.tsum_le_tsum fun r => by split_ifs <;> [exact le_rfl; exact zero_le]).trans_eq (PMF.tsum_coe _)
      have hsum_eq :
          (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inl n)) x) >>= k) gl fl dl r else 0).toReal) =
          (∑ y : Fin (n + 1), ∑ G₂ : D × M × Salt → R × K,
            (flat (D × M × Salt → R × K) G₂).toReal *
              (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) / (n + 1 : ℕ) := by
        rw [Finset.sum_comm, Finset.sum_div]
        apply Finset.sum_congr rfl; intro G₂ _
        rw [← Finset.mul_sum, mul_div_assoc]; congr 1
        rw [simTrace_coin]; exact hstep G₂
      have hle : (∑ y : Fin (n + 1), ∑ G₂ : D × M × Salt → R × K,
          (flat (D × M × Salt → R × K) G₂).toReal *
            (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k y) gl fl dl r else 0).toReal) ≤
          ∑ _y : Fin (n + 1), (q : ℝ) * epsSpread :=
        Finset.sum_le_sum fun y _ => ih y q (hq.2 y) gl fl dl fix
      change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
      rw [hsum_eq]
      refine (div_le_div_of_nonneg_right hle (by positivity)).trans_eq ?_
      simp only [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
      field_simp
    · cases oi with
      | g1 => exact ih (G₁ x) q (hq.2 (G₁ x)) gl fl dl fix
      | f  => exact ih (F x) q (hq.2 (F x)) gl (x :: fl) dl fix
      | g2 =>
        by_cases hx : (x : D × M × Salt) ∈ gl
        · have heqG (G₂ : D × M × Salt → R × K) :
              (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) = (fun z => if z ∈ gl then fix z else G₂ z) := by
            funext z
            by_cases hz : z = x
            · rw [hz, if_pos List.mem_cons_self, if_pos hx]
            · simp [List.mem_cons, hz]
          have hstep := ih (fix x) q (hq.2 (fix x)) ((x : D × M × Salt) :: gl) fl dl fix
          have hcongr : ∀ G₂ : D × M × Salt → R × K,
              (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl r else 0).toReal =
              (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) d then
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (k (fix x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal := fun G₂ => by
            rw [simTrace_g2, if_pos hx]
            congr 1; apply tsum_congr; intro r
            have hfun : ∀ z : D × M × Salt,
                (if z ∈ gl then fix z else G₂ z) = (if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) := fun z => by
              by_cases hz : z = x
              · rw [hz]; simp [hx]
              · simp [List.mem_cons, hz]
            have hpmf : simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (fix x)) ((x : D × M × Salt) :: gl) fl dl =
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k (fix x)) ((x : D × M × Salt) :: gl) fl dl := by
              congr 1; funext z; exact hfun z
            have hiff : (∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d) ↔
                (∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ (x : D × M × Salt) :: gl then fix z else G₂ z) d) := by
              constructor
              · rintro ⟨d, h1, h2, h3⟩; refine ⟨d, h1, h2, ?_⟩
                dsimp only [badDec] at h3 ⊢; rw [← hfun]; exact h3
              · rintro ⟨d, h1, h2, h3⟩; refine ⟨d, h1, h2, ?_⟩
                dsimp only [badDec] at h3 ⊢; rw [hfun]; exact h3
            split_ifs with h1 h2 h2
            · exact congrArg (fun p : PMF _ => p r) hpmf
            · exact (h2 (by convert hiff.mp (by convert h1))).elim
            · exact (h1 (by convert hiff.mpr (by convert h2))).elim
            · rfl
          change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
          simp_rw [hcongr]; exact hstep
        · let Fval : (D × M × Salt → R × K) → ℝ := fun G₂ =>
            (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
              simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                (k (G₂ x)) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal
          have hcongr0 : ∀ G₂ : D × M × Salt → R × K,
              (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else G₂ z) d then
                simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
                  (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inl (.inr .g2)) x) >>= k) gl fl dl r else 0).toReal =
              Fval G₂ := fun G₂ => by rw [simTrace_g2, if_neg hx]
          have hres : (∑ G₂, (flat (D × M × Salt → R × K) G₂).toReal * Fval G₂) =
              ∑ rk : R × K, (flat (R × K) rk).toReal *
                ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z) d then
                    simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix x rk z else G₂ z)
                      F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl r else 0).toReal := by
            rw [sum_flat_update_avg (α := D × M × Salt) (β := R × K) x Fval]
            apply Finset.sum_congr rfl; intro rk _
            congr 1; apply Finset.sum_congr rfl; intro G₂ _
            congr 1
            have heqU : (fun z => if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) =
                (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) := by
              funext z
              by_cases hz : z = (x : D × M × Salt)
              · rw [hz, if_neg hx, if_pos List.mem_cons_self, Function.update_self, Function.update_self]
              · by_cases hm : z ∈ gl
                · rw [if_pos hm, if_pos (List.mem_cons_of_mem _ hm), Function.update_of_ne hz]
                · rw [if_neg hm, if_neg (by simp [List.mem_cons, hz, hm]), Function.update_of_ne hz]
            dsimp only [Fval]
            rw [Function.update_self]
            congr 1; apply tsum_congr; intro r
            have hfun : ∀ z : D × M × Salt,
                (if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) =
                (if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) := fun z => by
              by_cases hz : z = (x : D × M × Salt)
              · rw [hz, if_neg hx, if_pos List.mem_cons_self, Function.update_self, Function.update_self]
              · by_cases hm : z ∈ gl
                · rw [if_pos hm, if_pos (List.mem_cons_of_mem _ hm), Function.update_of_ne hz]
                · rw [if_neg hm, if_neg (by simp [List.mem_cons, hz, hm]), Function.update_of_ne hz]
            have hpmf : simTrace P G₁ (fun z => if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl =
                simTrace P G₁ (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) F Hrej pk₀ pk₁ ctStar (k rk) ((x : D × M × Salt) :: gl) fl dl := by
              rw [funext hfun]
            have hiff : (∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ gl then fix z else Function.update G₂ (x : D × M × Salt) rk z) d) ↔
                (∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec (fun z => if z ∈ (x : D × M × Salt) :: gl then Function.update fix (x : D × M × Salt) rk z else G₂ z) d) := by
              constructor
              · rintro ⟨d, h1, h2, h3⟩; refine ⟨d, h1, h2, ?_⟩
                dsimp only [badDec] at h3 ⊢; rw [← hfun]; exact h3
              · rintro ⟨d, h1, h2, h3⟩; refine ⟨d, h1, h2, ?_⟩
                dsimp only [badDec] at h3 ⊢; rw [hfun]; exact h3
            split_ifs with h1 h2 h2
            · exact congrArg (fun p : PMF _ => p r) hpmf
            · exact (h2 (by convert hiff.mp (by convert h1))).elim
            · exact (h1 (by convert hiff.mpr (by convert h2))).elim
            · rfl
          change (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * _) ≤ _
          simp_rw [hcongr0]
          rw [hres]
          calc
            _ ≤ ∑ rk : R × K, (flat (R × K) rk).toReal * ((q : ℝ) * epsSpread) :=
              Finset.sum_le_sum fun rk _ => mul_le_mul_of_nonneg_left
                (ih rk q (hq.2 rk) ((x : D × M × Salt) :: gl) fl dl (Function.update fix x rk)) ENNReal.toReal_nonneg
            _ = (q : ℝ) * epsSpread := by
              rw [← Finset.sum_mul, sum_flat_toReal_gen, one_mul]
    · obtain ⟨q', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hq.1; dsimp [anoWD] at this; omega : q ≠ 0)
      rcases x with ⟨j, ct⟩
      by_cases hct : ct = ctStar
      · have hstep0 : ∀ G₂ : D × M × Salt → R × K,
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
              (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k none) gl fl dl := fun G₂ => by
          rw [simTrace_dec, if_pos hct]
        simp_rw [hstep0]
        refine (ih none q' (hq.2 none) gl fl dl fix).trans ?_
        rw [Nat.cast_succ]; nlinarith [heps]
      · let pk := if j = 0 then pk₀ else pk₁
        let sk := if j = 0 then sk₀ else sk₁
        let pkh := G₁ pk
        let dNow : Fin 2 × (C × Salt) × List (D × M × Salt) := (j, ct, gl)
        have hfindEq (G₂ : D × M × Salt → R × K) :
            gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (if e ∈ gl then fix e else G₂ e).1 = ct.1)) =
            gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) := by
          apply List.find?_congr; intro e he; simp [he]
        let simAns : Option SS :=
          match gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) with
          | some e => some (F (ct.1, ct.2, (fix e).2))
          | none => some (Hrej (j, ct))
        have hsim_eq (G₂ : D × M × Salt → R × K) :
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar
              (liftM (query (spec := AnoCCASpec PK C M Salt D R K SS) (.inr ()) (j, ct)) >>= k) gl fl dl =
            simTrace P G₁ (fun z => if z ∈ gl then fix z else G₂ z) F Hrej pk₀ pk₁ ctStar (k simAns) gl fl (dNow :: dl) := by
          rw [simTrace_dec, if_neg hct]; dsimp only
          have hfe : gl.find? (fun e => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧ e.2.2 = ct.2 ∧
              P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (if e ∈ gl then fix e else G₂ e).1 = ct.1)) =
              gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) := hfindEq G₂
          rw [hfe]
          cases hfn : gl.find? (fun e => decide (e.1 = pkh ∧ e.2.2 = ct.2 ∧ P.encrypt pk e.2.1 (fix e).1 = ct.1)) with
          | none => dsimp only [simAns, dNow]; rw [hfn]
          | some e =>
            have heMem : e ∈ gl := List.mem_of_find?_eq_some hfn
            dsimp only [simAns, dNow]; rw [hfn, if_pos heMem]
        simp_rw [hsim_eq]
        have hsplit (G₂ : D × M × Salt → R × K) :
            let G₂' := fun z => if z ∈ gl then fix z else G₂ z
            (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d then
              simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k simAns) gl fl (dNow :: dl) r else 0).toReal ≤
            (if badDec G₂' dNow then (1 : ℝ) else 0) +
            (∑' r, if ∃ d ∈ r.2.2.2, d ∉ dNow :: dl ∧ badDec G₂' d then
              simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k simAns) gl fl (dNow :: dl) r else 0).toReal := by
          intro G₂'
          by_cases hnow : badDec G₂' dNow
          · rw [if_pos hnow]
            have h1 := trace_prob_le_one (simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k simAns) gl fl (dNow :: dl))
              (fun r => ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d)
            convert h1.trans (le_add_of_nonneg_right ENNReal.toReal_nonneg)
          · rw [if_neg hnow, zero_add]
            convert trace_prob_mono (simTrace P G₁ G₂' F Hrej pk₀ pk₁ ctStar (k simAns) gl fl (dNow :: dl))
              (E₁ := fun r => ∃ d ∈ r.2.2.2, d ∉ dl ∧ badDec G₂' d)
              (E₂ := fun r => ∃ d ∈ r.2.2.2, d ∉ dNow :: dl ∧ badDec G₂' d)
              (fun r ⟨d, hd1, hd2, hdB⟩ =>
                ⟨d, hd1, fun hm => (List.mem_cons.mp hm).elim (fun h => hnow (h ▸ hdB)) hd2, hdB⟩)
        -- Bound `Pr_{G₂}[badDec G₂' dNow] ≤ epsSpread`!
        have hnow_bound :
            (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              (if badDec (fun z => if z ∈ gl then fix z else G₂ z) dNow then (1 : ℝ) else 0)) ≤ epsSpread := by
          let m := P.decrypt sk ct.1
          let addr : D × M × Salt := (pkh, m, ct.2)
          by_cases hIn : addr ∈ gl
          · have hz : ∀ G₂ : D × M × Salt → R × K, ¬ badDec (fun z => if z ∈ gl then fix z else G₂ z) dNow := fun G₂ h => h.1 hIn
            simp_rw [if_neg (hz _), mul_zero, Finset.sum_const_zero]
            exact heps
          · have hev : ∀ G₂ : D × M × Salt → R × K,
                badDec (fun z => if z ∈ gl then fix z else G₂ z) dNow ↔ P.encrypt pk m (G₂ addr).1 = ct.1 := fun G₂ => by
              simp [badDec, dNow, pk, sk, pkh, m, addr, hIn]
            simp_rw [hev]
            have hmarg : (flat (D × M × Salt → R × K)).map (fun G₂ => (G₂ addr).1) = flat R := by
              have h1 : (flat (D × M × Salt → R × K)).map (fun G₂ => G₂ addr) = flat (R × K) := by
                ext rk
                simp only [flat, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype]
                have hcnt : (Finset.univ.filter fun G₂ : D × M × Salt → R × K => rk = G₂ addr).card *
                    Fintype.card (R × K) = Fintype.card (D × M × Salt → R × K) := by
                  let e : (D × M × Salt → R × K) ≃ (R × K) × ({z : D × M × Salt // z ≠ addr} → R × K) :=
                    { toFun := fun f => (f addr, fun z => f z.1)
                      invFun := fun p z => if h : z = addr then p.1 else p.2 ⟨z, h⟩
                      left_inv := fun f => funext fun z => by by_cases h : z = addr <;> simp [h]
                      right_inv := fun ⟨a, b⟩ => Prod.ext (by simp) (funext fun ⟨z, hz⟩ => by simp [hz]) }
                  have hsub : (Finset.univ.filter fun G₂ : D × M × Salt → R × K => rk = G₂ addr).card =
                      Fintype.card ({z : D × M × Salt // z ≠ addr} → R × K) := by
                    let e2 : {G₂ : D × M × Salt → R × K // rk = G₂ addr} ≃ ({z : D × M × Salt // z ≠ addr} → R × K) :=
                      { toFun := fun f z => f.1 z.1
                        invFun := fun g => ⟨fun z => if h : z = addr then rk else g ⟨z, h⟩, by simp⟩
                        left_inv := fun ⟨f, hf⟩ => Subtype.ext (funext fun z => by
                          by_cases h : z = addr
                          · subst h; simp [hf]
                          · simp [h])
                        right_inv := fun g => funext fun ⟨z, hz⟩ => by simp [hz] }
                    exact (Fintype.card_subtype _).symm.trans (Fintype.card_congr e2)
                  rw [hsub, mul_comm, ← Fintype.card_prod]
                  exact (Fintype.card_congr e).symm
                rw [← Finset.sum_filter, Finset.sum_const, nsmul_eq_mul]
                have hA : (Fintype.card (D × M × Salt → R × K) : ℝ≥0∞) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                have hcast : ((Finset.univ.filter fun G₂ : D × M × Salt → R × K => rk = G₂ addr).card : ℝ≥0∞) *
                    (Fintype.card (R × K) : ℝ≥0∞) = (Fintype.card (D × M × Salt → R × K) : ℝ≥0∞) := by exact_mod_cast hcnt
                have hneF : ((Finset.univ.filter fun G₂ : D × M × Salt → R × K => rk = G₂ addr).card : ℝ≥0∞) ≠ 0 := by
                  intro h; rw [h, zero_mul] at hcast; exact hA hcast.symm
                rw [← hcast, ENNReal.mul_inv (Or.inl hneF) (Or.inl (ENNReal.natCast_ne_top _)), ← mul_assoc,
                  ENNReal.mul_inv_cancel hneF (ENNReal.natCast_ne_top _), one_mul]
              have h2 : (flat (R × K)).map Prod.fst = flat R := by
                ext r; simp only [flat, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype,
                  Fintype.card_prod, Nat.cast_mul]
                rw [Fintype.sum_prod_type, Finset.sum_eq_single r]
                · simp only [↓reduceIte, Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
                  rw [ENNReal.mul_inv (Or.inl (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')) (Or.inl (ENNReal.natCast_ne_top _)),
                    mul_left_comm, ENNReal.mul_inv_cancel (Nat.cast_ne_zero.mpr Fintype.card_pos.ne') (ENNReal.natCast_ne_top _), mul_one]
                · intro r' _ hr'; apply Finset.sum_eq_zero; intro _ _; simp [hr'.symm]
                · intro h; exact absurd (Finset.mem_univ _) h
              change ((flat (D × M × Salt → R × K)).map (Prod.fst ∘ fun G₂ => G₂ addr)) = _
              rw [← PMF.map_comp, h1, h2]
            have hsum_eq :
                (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (if P.encrypt pk m (G₂ addr).1 = ct.1 then (1 : ℝ) else 0)) =
                ∑ r : R, if P.encrypt pk m r = ct.1 then (flat R r).toReal else 0 := by
              have h1 : ∀ r : R, (flat R r).toReal =
                  ∑ G₂ : D × M × Salt → R × K, if r = (G₂ addr).1 then (flat (D × M × Salt → R × K) G₂).toReal else 0 := fun r => by
                rw [← hmarg, PMF.map_apply, tsum_fintype,
                  ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                apply Finset.sum_congr rfl; intro G₂ _; split_ifs <;> simp
              simp_rw [h1]
              trans ∑ r : R, ∑ G₂ : D × M × Salt → R × K,
                if P.encrypt pk m r = ct.1 ∧ r = (G₂ addr).1 then (flat (D × M × Salt → R × K) G₂).toReal else 0
              · rw [Finset.sum_comm]; apply Finset.sum_congr rfl; intro G₂ _
                rw [Finset.sum_eq_single (G₂ addr).1]
                · by_cases h : P.encrypt pk m (G₂ addr).1 = ct.1 <;> simp [h]
                · intro r _ hr; simp [hr]
                · intro h; exact absurd (Finset.mem_univ _) h
              · apply Finset.sum_congr rfl; intro r _
                by_cases h : P.encrypt pk m r = ct.1 <;> simp [h]
            rw [hsum_eq]
            exact hSpread pk m ct.1
        have htot := Finset.sum_le_sum (s := (Finset.univ : Finset (D × M × Salt → R × K))) fun G₂ _ =>
          mul_le_mul_of_nonneg_left (hsplit G₂) (ENNReal.toReal_nonneg (a := flat (D × M × Salt → R × K) G₂))
        simp only [mul_add, Finset.sum_add_distrib] at htot
        have hih := ih simAns q' (hq.2 simAns) gl fl (dNow :: dl) fix
        have hsucc : epsSpread + (q' : ℝ) * epsSpread = ((q'.succ : ℕ) : ℝ) * epsSpread := by rw [Nat.cast_succ]; ring
        linarith

/-- Length bound on `simTrace` query logs from `Within` budgets. -/
private theorem simTrace_log_lengths (P : ExplicitPKE PK SK C M R)
    (G₁ : PK → D) (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS)
    (Hrej : Fin 2 × (C × Salt) → SS) (pk₀ pk₁ : PK) (ctStar : C × Salt)
    (prog : OracleComp (AnoCCASpec PK C M Salt D R K SS) Bool) (q₂ qF : ℕ)
    (hq₂ : USimulation.Within anoWG2 prog q₂) (hqF : USimulation.Within anoWF prog qF)
    (gl : List (D × M × Salt)) (fl : List (C × Salt × K))
    (dl : List (Fin 2 × (C × Salt) × List (D × M × Salt)))
    (r) (hr : r ∈ (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar prog gl fl dl).support) :
    r.2.1.length ≤ gl.length + q₂ ∧ r.2.2.1.length ≤ fl.length + qF := by
  induction prog using OracleComp.inductionOn generalizing q₂ qF gl fl dl with
  | pure b =>
    rw [simTrace_pure] at hr; simp only [PMF.support_pure, Set.mem_singleton_iff] at hr
    rcases hr with rfl; exact ⟨Nat.le_add_right _ _, Nat.le_add_right _ _⟩
  | failure =>
    rw [simTrace_failure] at hr; simp only [PMF.support_pure, Set.mem_singleton_iff] at hr
    rcases hr with rfl; exact ⟨Nat.le_add_right _ _, Nat.le_add_right _ _⟩
  | query_bind i x k ih =>
    rcases i with (n | oi) | ⟨⟩
    · rw [simTrace_coin] at hr
      obtain ⟨y, _, hy⟩ := (PMF.mem_support_bind_iff ..).mp hr
      exact ih y q₂ qF (hq₂.2 y) (hqF.2 y) gl fl dl hy
    · cases oi with
      | g1 => rw [simTrace_g1] at hr; exact ih (G₁ x) q₂ qF (hq₂.2 _) (hqF.2 _) gl fl dl hr
      | g2 =>
        rw [simTrace_g2] at hr
        obtain ⟨q₂', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hq₂.1; dsimp [anoWG2] at this; omega : q₂ ≠ 0)
        have ⟨h1, h2⟩ := ih (G₂ x) q₂' qF (hq₂.2 _) (hqF.2 _) ((x : D × M × Salt) :: gl) fl dl hr
        exact ⟨by simp at h1; omega, h2⟩
      | f =>
        rw [simTrace_f] at hr
        obtain ⟨qF', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hqF.1; dsimp [anoWF] at this; omega : qF ≠ 0)
        have ⟨h1, h2⟩ := ih (F x) q₂ qF' (hq₂.2 _) (hqF.2 _) gl ((x : C × Salt × K) :: fl) dl hr
        exact ⟨h1, by simp at h2; omega⟩
    · rcases x with ⟨j, ct⟩
      rw [simTrace_dec] at hr
      by_cases hct : ct = ctStar
      · rw [if_pos hct] at hr; exact ih none q₂ qF (hq₂.2 _) (hqF.2 _) gl fl dl hr
      · rw [if_neg hct] at hr
        change r ∈ (match gl.find? (fun (e : D × M × Salt) => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧
            e.2.2 = ct.2 ∧ P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) with
          | some e => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (F (ct.1, ct.2, (G₂ e).2)))) gl fl ((j, ct, gl) :: dl)
          | none => simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (k (some (Hrej (j, ct)))) gl fl ((j, ct, gl) :: dl)).support at hr
        cases hfn : gl.find? (fun (e : D × M × Salt) => decide (e.1 = G₁ (if j = 0 then pk₀ else pk₁) ∧
            e.2.2 = ct.2 ∧ P.encrypt (if j = 0 then pk₀ else pk₁) e.2.1 (G₂ e).1 = ct.1)) with
        | none => rw [hfn] at hr; exact ih (some _) q₂ qF (hq₂.2 _) (hqF.2 _) gl fl _ hr
        | some e => rw [hfn] at hr; exact ih (some _) q₂ qF (hq₂.2 _) (hqF.2 _) gl fl _ hr

/-- **Real `saltedFO` `ANO-CCA` Experiment (`[GMP22]` Fig. 1):**
Two honest keypairs `(pk₀, sk₀, s₀), (pk₁, sk₁, s₁)`, uniform challenge bit `b`,
honest challenge `(ct*, ss*)` under `pk_b`, full ROM `(G₁, G₂, F)`, and both
decapsulation oracles `Decaps(0, ·), Decaps(1, ·)` refusing `ct*`. -/
def realAnoCCAGame (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) : PMF Bool :=
  keygen.bind fun ⟨pk₀, sk₀⟩ =>
  keygen.bind fun ⟨pk₁, sk₁⟩ =>
  (flat K).bind fun s₀ =>
  (flat K).bind fun s₁ =>
  PKE.coin.bind fun b =>
  (flat M).bind fun μStar =>
  (flat Salt).bind fun saltStar =>
  (flat (PK → D)).bind fun G₁ =>
  (flat (D × M × Salt → R × K)).bind fun G₂ =>
  (flat (C × Salt × K → SS)).bind fun F =>
    let pkB := if b then pk₁ else pk₀
    let rkStar := G₂ (G₁ pkB, μStar, saltStar)
    let ctStar : C × Salt := (P.encrypt pkB μStar rkStar.1, saltStar)
    let ssStar : SS := F (ctStar.1, ctStar.2, rkStar.2)
    (realAnoExec P G₁ G₂ F pk₀ sk₀ s₀ pk₁ sk₁ s₁ ctStar (A pk₀ pk₁ ctStar ssStar)).map (fun g => g == b)

/-- **Key-Free Base-PKE `ANO-CPA` Reduction (`B_ano`) for `saltedFO`:**
Given `(pk₀, pk₁)` and a base-PKE ciphertext `c* = P.encrypt pk_b μ* r*` (never seeing
`sk₀, sk₁, s₀, s₁, μ*, r*`), draws fresh `(salt*, ss*, G₁, G₂, F, Hrej)` and runs the
key-free simulator `simAnoExec` on `A`! -/
def simAnoBaseGame (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) : PMF Bool :=
  keygen.bind fun ⟨pk₀, _⟩ =>
  keygen.bind fun ⟨pk₁, _⟩ =>
  PKE.coin.bind fun b =>
  (flat M).bind fun μStar =>
  (flat R).bind fun rStar =>
  (flat Salt).bind fun saltStar =>
  (flat SS).bind fun ssStar =>
  (flat (PK → D)).bind fun G₁ =>
  (flat (D × M × Salt → R × K)).bind fun G₂ =>
  (flat (C × Salt × K → SS)).bind fun F =>
  (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
    let pkB := if b then pk₁ else pk₀
    let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
    (simAnoExec P G₁ G₂ F Hrej pk₀ pk₁ ctStar (A pk₀ pk₁ ctStar ssStar) []).map (fun g => g == b)

/-- **Base-PKE `IND-CPA` Distinguisher (`B_ind`) Detecting `addr* ∈ g2l`:**
Given `pk` and `c* = P.encrypt pk m_chal r*` (where `m_chal = μ*` for `b_ind = true`
and `m_chal = m₀` for `b_ind = false`), samples a sibling public key `pkOther`,
places `pk` in slot `b ← Bool`, runs `simTrace` on `A`, and returns `true` iff
`A` queried `G₂` at `(G₁ pk, μ*, salt*)`! -/
def indChalDetect (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) (m₀ : M) (bInd : Bool) : PMF Bool :=
  keygen.bind fun ⟨pk₀, _⟩ =>
  keygen.bind fun ⟨pk₁, _⟩ =>
  PKE.coin.bind fun b =>
  (flat M).bind fun μStar =>
  (flat R).bind fun rStar =>
  (flat Salt).bind fun saltStar =>
  (flat SS).bind fun ssStar =>
  (flat (PK → D)).bind fun G₁ =>
  (flat (D × M × Salt → R × K)).bind fun G₂ =>
  (flat (C × Salt × K → SS)).bind fun F =>
  (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
    let pkB := if b then pk₁ else pk₀
    let ctStar : C × Salt := (P.encrypt pkB (if bInd then μStar else m₀) rStar, saltStar)
    let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
    (simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (A pk₀ pk₁ ctStar ssStar) [] [] []).map
      (fun r => decide (addrStar ∈ r.2.1))

/-- Base-PKE `IND-CPA` advantage of `indChalDetect`. -/
def indChalAdv (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) (m₀ : M) : ℝ :=
  |win (indChalDetect P keygen A m₀ true) - win (indChalDetect P keygen A m₀ false)|

/-- Base-PKE `ANO-CPA` advantage of `simAnoBaseGame`. -/
def simAnoBaseAdv (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) : ℝ :=
  2 * |win (simAnoBaseGame P keygen A) - 1 / 2|

private theorem win_map_eq_bool (μ : PMF Bool) (b : Bool) :
    win (μ.map (fun g => g == b)) = if b then win μ else 1 - win μ := by
  cases b
  · have hsum : μ true + μ false = 1 := by
      have h := μ.tsum_coe; rw [tsum_fintype] at h; simpa [Fintype.sum_bool] using h
    have hmap : (μ.map (fun g => g == false)) true = μ false := by
      rw [PMF.map_apply, tsum_fintype, Fintype.sum_bool]; simp
    unfold win; rw [if_neg Bool.false_ne_true, hmap]
    have hr := congrArg ENNReal.toReal hsum
    rw [ENNReal.toReal_add (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _), ENNReal.toReal_one] at hr
    linarith
  · have hmap : (μ.map (fun g => g == true)) true = μ true := by
      rw [PMF.map_apply, tsum_fintype, Fintype.sum_bool]; simp
    unfold win; rw [if_pos rfl, hmap]

private theorem abs_win_map_eq_bool (μ₁ μ₂ : PMF Bool) (b : Bool) :
    |win (μ₁.map (fun g => g == b)) - win (μ₂.map (fun g => g == b))| = |win μ₁ - win μ₂| := by
  rw [win_map_eq_bool, win_map_eq_bool]
  cases b
  · simp [abs_sub_comm]
  · simp

private theorem win_bind_real {α : Type} [Fintype α] (μ : PMF α) (f : α → PMF Bool) :
    win (μ.bind f) = ∑ a : α, (μ a).toReal * win (f a) := by
  unfold win
  rw [PMF.bind_apply, tsum_fintype,
    ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _))]
  apply Finset.sum_congr rfl; intro a _
  rw [ENNReal.toReal_mul]

private theorem win_diff_bind_le {α : Type} [Fintype α] (μ : PMF α) (f g : α → PMF Bool) :
    |win (μ.bind f) - win (μ.bind g)| ≤ ∑ a : α, (μ a).toReal * |win (f a) - win (g a)| := by
  rw [win_bind_real, win_bind_real, ← Finset.sum_sub_distrib]
  refine (Finset.abs_sum_le_sum_abs ..).trans (Finset.sum_le_sum fun a _ => ?_)
  rw [← mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]

private theorem sum_flat_toReal {α : Type} [Fintype α] [Nonempty α] :
    (∑ a : α, (flat α a).toReal) = 1 := by
  simp only [flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
    Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
  exact mul_inv_cancel₀ (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')

private theorem sum_pmf_toReal {α : Type} [Fintype α] (μ : PMF α) :
    (∑ a : α, (μ a).toReal) = 1 := by
  rw [← ENNReal.toReal_sum (fun _ _ => PMF.apply_ne_top _ _), ← tsum_fintype (L := SummationFilter.unconditional _), μ.tsum_coe, ENNReal.toReal_one]

private theorem flat_card_mem_le {α β : Type} [Fintype α] [Nonempty α] [DecidableEq α]
    (l : List β) (proj : β → α) :
    (∑ a : α, if ∃ x ∈ l, proj x = a then (flat α a).toReal else 0) ≤
      (l.length : ℝ) / Fintype.card α := by
  have hsub : (Finset.univ.filter fun a : α => ∃ x ∈ l, proj x = a).card ≤ l.length := by
    calc
      (Finset.univ.filter fun a : α => ∃ x ∈ l, proj x = a).card
          ≤ (l.map proj).toFinset.card := by
            apply Finset.card_le_card; intro a ha
            rcases (Finset.mem_filter.mp ha).2 with ⟨x, hx, rfl⟩
            exact List.mem_toFinset.mpr (List.mem_map_of_mem hx)
      _ ≤ (l.map proj).length := List.toFinset_card_le _
      _ = l.length := List.length_map _
  calc
    (∑ a : α, if ∃ x ∈ l, proj x = a then (flat α a).toReal else 0)
        = ∑ a ∈ Finset.univ.filter (fun a : α => ∃ x ∈ l, proj x = a), (Fintype.card α : ℝ)⁻¹ := by
          rw [Finset.sum_filter]; apply Finset.sum_congr rfl; intro a _
          simp [flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast]
    _ = ((Finset.univ.filter fun a : α => ∃ x ∈ l, proj x = a).card : ℝ) / Fintype.card α := by
          rw [Finset.sum_const, nsmul_eq_mul, div_eq_mul_inv]
    _ ≤ (l.length : ℝ) / Fintype.card α :=
          div_le_div_of_nonneg_right (Nat.cast_le.mpr hsub) (Nat.cast_nonneg _)

/-- In `indChalDetect ... false`, `μ*` is completely unused by `simTrace`, so
`Pr[(G₁ pk_b, μ*, salt*) ∈ g2l] ≤ q₂ / |M|`! -/
theorem indChalDetect_false_le (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) (m₀ : M) (q₂ qF : ℕ)
    (hq₂ : ∀ pk₀ pk₁ ct ss, USimulation.Within anoWG2 (A pk₀ pk₁ ct ss) q₂)
    (hqF : ∀ pk₀ pk₁ ct ss, USimulation.Within anoWF  (A pk₀ pk₁ ct ss) qF) :
    win (indChalDetect P keygen A m₀ false) ≤ (q₂ : ℝ) / Fintype.card M := by
  unfold indChalDetect
  simp only [Bool.false_eq_true, ↓reduceIte]
  -- Pull `μStar` inside all variables it does NOT affect!
  have havg {α : Type} [Fintype α] (μ : PMF α) (f : α → PMF Bool) {B : ℝ}
      (hf : ∀ a, win (f a) ≤ B) : win (μ.bind f) ≤ B := by
    rw [win_bind_real]
    calc
      ∑ a : α, (μ a).toReal * win (f a) ≤ ∑ a : α, (μ a).toReal * B :=
        Finset.sum_le_sum fun a _ => mul_le_mul_of_nonneg_left (hf a) ENNReal.toReal_nonneg
      _ = B := by rw [← Finset.sum_mul, sum_pmf_toReal, one_mul]
  apply havg; rintro ⟨pk₀, _⟩
  apply havg; rintro ⟨pk₁, _⟩
  apply havg; intro b
  -- Commute `μStar` past `rStar, saltStar, ssStar, G₁, G₂, F, Hrej` so `μStar` is innermost!
  rw [PMF.bind_comm]; apply havg; intro rStar
  rw [PMF.bind_comm]; apply havg; intro saltStar
  rw [PMF.bind_comm]; apply havg; intro ssStar
  rw [PMF.bind_comm]; apply havg; intro G₁
  rw [PMF.bind_comm]; apply havg; intro G₂
  rw [PMF.bind_comm]; apply havg; intro F
  rw [PMF.bind_comm]; apply havg; intro Hrej
  let pkB := if b then pk₁ else pk₀
  let ctStar : C × Salt := (P.encrypt pkB m₀ rStar, saltStar)
  let trace := simTrace P G₁ G₂ F Hrej pk₀ pk₁ ctStar (A pk₀ pk₁ ctStar ssStar) [] [] []
  -- Swap `μStar ← flat M` and `r ← trace`: for every trace `r`, `r.2.1.length ≤ q₂`!
  have hcomm : ((flat M).bind fun μStar => trace.map fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)) =
      trace.bind fun r => (flat M).map fun μStar => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1) := by
    change (flat M).bind (fun μStar => trace.bind fun r => PMF.pure (decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1))) = _
    rw [PMF.bind_comm]; rfl
  rw [hcomm]
  unfold win
  rw [PMF.bind_apply]
  have hle_enn : (∑' r, trace r * ((flat M).map fun μStar => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)) true) ≤
      ENNReal.ofReal ((q₂ : ℝ) / Fintype.card M) := by
    calc
      ∑' r, trace r * ((flat M).map fun μStar => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)) true
          ≤ ∑' r, trace r * ENNReal.ofReal ((q₂ : ℝ) / Fintype.card M) := by
            apply ENNReal.tsum_le_tsum; intro r
            by_cases hmem : r ∈ trace.support
            · apply mul_le_mul_left'
              have hlen : r.2.1.length ≤ q₂ := by
                have := simTrace_log_lengths P G₁ G₂ F Hrej pk₀ pk₁ ctStar
                  (A pk₀ pk₁ ctStar ssStar) q₂ qF (hq₂ ..) (hqF ..) [] [] [] r hmem
                simpa using this.1
              have hpr : (((flat M).map fun μStar => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)) true).toReal ≤
                  (q₂ : ℝ) / Fintype.card M := by
                rw [PMF.map_apply, tsum_fintype,
                  ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                refine (Finset.sum_le_sum fun μStar _ => ?_).trans
                  ((flat_card_mem_le r.2.1 (fun e => e.2.1)).trans
                    (div_le_div_of_nonneg_right (Nat.cast_le.mpr hlen) (Nat.cast_nonneg _)))
                by_cases hm : (G₁ pkB, μStar, saltStar) ∈ r.2.1
                · rw [if_pos (by simp [hm]), if_pos ⟨(G₁ pkB, μStar, saltStar), hm, rfl⟩]
                · rw [if_neg (by simp [hm]), ENNReal.toReal_zero]; split_ifs <;> simp [ENNReal.toReal_nonneg]
              rw [← ENNReal.ofReal_toReal (PMF.apply_ne_top _ _)]
              exact ENNReal.ofReal_le_ofReal hpr
            · have hz : trace r = 0 := (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
              simp [hz]
      _ = (∑' r, trace r) * ENNReal.ofReal ((q₂ : ℝ) / Fintype.card M) := ENNReal.tsum_mul_right
      _ = ENNReal.ofReal ((q₂ : ℝ) / Fintype.card M) := by rw [PMF.tsum_coe, one_mul]
  exact (ENNReal.toReal_mono ENNReal.ofReal_ne_top hle_enn).trans_eq (ENNReal.toReal_ofReal (by positivity))

set_option maxHeartbeats 2400000 in
/-- **Main Theorem (`[GMP22]`): `saltedFO` (`eFrodoKEM` & `FrodoKEM`) `ANO-CCA` → Base PKE `ANO-CPA` + `IND-CPA`:**
For any base PKE `(P, keygen)` with key-collision bound `pkColl`, γ-spreadness `epsSpread`,
and expected worst-message decryption failure `delta1`, any adaptive `ANO-CCA` adversary `A`
making at most `(q₂, qF, qD)` queries to `(G₂, F, Decaps)` satisfies:
```
2 |Pr[realAnoCCAGame wins] - 1/2|
  ≤ Adv^{ANO-CPA}_{P, keygen}(B_ano)
  + 2 · Adv^{IND-CPA}_{P, keygen}(B_ind)
  + 2 · (pkColl + 1/|D| + (3 + 3·qF + 2·q₂)/|K| + q₂/|M| + 2·q₂·δ₁ + qD·ε_spread)
```
Instantiates directly to both unsalted `eFrodoKEM` (`Salt = Bytes 0`) and salted `FrodoKEM`
(`Salt = Bytes p.saltBytes`), and composes with Part 1 (`frodoPKE_ano_cpa_uniform_secret`)
and `Theorem3MultiUser` to reduce all 12 profiles end-to-end to uniform-secret Decision-LWE! -/
theorem saltedFO_ano_cca (P : ExplicitPKE PK SK C M R) (keygen : PMF (PK × SK))
    (A : AnoCCAAdv PK C M Salt D R K SS) (m₀ : M) (q₂ qF qD : ℕ)
    (hq₂ : ∀ pk₀ pk₁ ct ss, USimulation.Within anoWG2 (A pk₀ pk₁ ct ss) q₂)
    (hqF : ∀ pk₀ pk₁ ct ss, USimulation.Within anoWF  (A pk₀ pk₁ ct ss) qF)
    (hqD : ∀ pk₀ pk₁ ct ss, USimulation.Within anoWD  (A pk₀ pk₁ ct ss) qD)
    {pkColl epsSpread delta1 : ℝ}
    (_hpk0 : 0 ≤ pkColl) (heps0 : 0 ≤ epsSpread) (_hdel0 : 0 ≤ delta1)
    (hpkColl : (∑ k₀ : PK × SK, (keygen k₀).toReal *
      ∑ k₁ : PK × SK, if k₀.1 = k₁.1 then (keygen k₁).toReal else 0) ≤ pkColl)
    (hSpread : ∀ pk m c, (∑ r : R, if P.encrypt pk m r = c then (flat R r).toReal else 0) ≤ epsSpread)
    (hDelta : (∑ k : PK × SK, (keygen k).toReal *
      (Finset.univ.sup' Finset.univ_nonempty fun m : M =>
        ∑ r : R, if P.decrypt k.2 (P.encrypt k.1 m r) ≠ m then (flat R r).toReal else 0)) ≤ delta1) :
    2 * |win (realAnoCCAGame P keygen A) - 1 / 2| ≤
      simAnoBaseAdv P keygen A +
      2 * indChalAdv P keygen A m₀ +
      2 * (pkColl + 1 / Fintype.card D +
        (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
        (q₂ : ℝ) / Fintype.card M +
        2 * (q₂ : ℝ) * delta1 +
        (qD : ℝ) * epsSpread) := by
  -- Step 1: Bound `|win realAnoCCAGame - win simAnoBaseGame|`!
  suffices hdiff : |win (realAnoCCAGame P keygen A) - win (simAnoBaseGame P keygen A)| ≤
      indChalAdv P keygen A m₀ +
      pkColl + 1 / Fintype.card D +
      (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
      (q₂ : ℝ) / Fintype.card M +
      2 * (q₂ : ℝ) * delta1 +
      (qD : ℝ) * epsSpread by
    unfold simAnoBaseAdv
    have htri : |win (realAnoCCAGame P keygen A) - 1 / 2| ≤
        |win (realAnoCCAGame P keygen A) - win (simAnoBaseGame P keygen A)| +
        |win (simAnoBaseGame P keygen A) - 1 / 2| := abs_sub_le ..
    linarith
  -- Step 2: Introduce independent `(s₀, s₁, kStar)` into `simAnoBaseGame` (which ignores them)
  -- and reparameterize `(G₂, F)` in `realAnoCCAGame` via `update_uniform` and `glueF_uniform`!
  -- First define the inner difference `Δ(k₀, k₁, s₀, s₁, b, μ*, salt*, G₁, r*, k*)`!
  let realAt (k₀ k₁ : PK × SK) (s₀ s₁ : K) (b : Bool) (μStar : M) (saltStar : Salt)
      (G₁ : PK → D) : PMF Bool :=
    (flat (D × M × Salt → R × K)).bind fun G₂ =>
    (flat (C × Salt × K → SS)).bind fun F =>
      let pkB := if b then k₁.1 else k₀.1
      let rkStar := G₂ (G₁ pkB, μStar, saltStar)
      let ctStar : C × Salt := (P.encrypt pkB μStar rkStar.1, saltStar)
      let ssStar : SS := F (ctStar.1, ctStar.2, rkStar.2)
      (realAnoExec P G₁ G₂ F k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar (A k₀.1 k₁.1 ctStar ssStar)).map (fun g => g == b)
  let simAt (k₀ k₁ : PK × SK) (b : Bool) (μStar : M) (saltStar : Salt) (G₁ : PK → D) : PMF Bool :=
    (flat R).bind fun rStar =>
    (flat SS).bind fun ssStar =>
    (flat (D × M × Salt → R × K)).bind fun G₂ =>
    (flat (C × Salt × K → SS)).bind fun F =>
    (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
      let pkB := if b then k₁.1 else k₀.1
      let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
      (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b)
  -- Reparameterize `realAt` when `s₀ ≠ s₁`!
  have hreal_reparam (k₀ k₁ : PK × SK) (s₀ s₁ : K) (hs01 : s₀ ≠ s₁)
      (b : Bool) (μStar : M) (saltStar : Salt) (G₁ : PK → D) :
      |win (realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) - win (simAt k₀ k₁ b μStar saltStar G₁)| ≤
        (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) +
        (2 : ℝ) / Fintype.card K +
        ∑ rStar : R, (flat R rStar).toReal *
        ∑ kStar : K, (flat K kStar).toReal *
        ∑ ssStar : SS, (flat SS ssStar).toReal *
        ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
        ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
        ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
          let pkB := if b then k₁.1 else k₀.1
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
          if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then 0
          else
            (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
              simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
    let pkB := if b then k₁.1 else k₀.1
    let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
    -- Step A: Replace `G₂ ← flat` in `realAt` by `(G₂, r*, k*) ↦ Function.update G₂ addr* (r*, k*)`!
    have hG2eq : realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁ =
        (flat R).bind fun rStar =>
        (flat K).bind fun kStar =>
        (flat (D × M × Salt → R × K)).bind fun G₂ =>
        (flat (C × Salt × K → SS)).bind fun F =>
          let G₂R := Function.update G₂ addrStar (rStar, kStar)
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          let ssStar : SS := F (ctStar.1, ctStar.2, kStar)
          (realAnoExec P G₁ G₂R F k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar (A k₀.1 k₁.1 ctStar ssStar)).map (fun g => g == b) := by
      unfold realAt
      have hprod : (flat (R × K)) = (flat R).bind fun rStar => (flat K).map fun kStar => (rStar, kStar) := by
        ext ⟨rStar, kStar⟩
        simp only [flat, PMF.bind_apply, PMF.map_apply, PMF.uniformOfFintype_apply, tsum_fintype,
          Fintype.card_prod, Nat.cast_mul]
        rw [Finset.sum_eq_single rStar]
        · rw [Finset.sum_eq_single kStar]
          · simp only [↓reduceIte]
            rw [ENNReal.mul_inv (Or.inl (Nat.cast_ne_zero.mpr Fintype.card_pos.ne')) (Or.inl (ENNReal.natCast_ne_top _))]
          · intro y _ hy; simp [hy.symm]
          · intro h; exact absurd (Finset.mem_univ _) h
        · intro x _ hx; rw [Finset.sum_eq_zero (fun y _ => by simp [hx.symm]), mul_zero]
        · intro h; exact absurd (Finset.mem_univ _) h
      conv_lhs => rw [← update_uniform (α := D × M × Salt) (β := R × K) addrStar, hprod]
      simp only [PMF.bind_bind, PMF.map_bind, PMF.bind_map, Function.comp_def]
      rw [PMF.bind_comm]; apply congrArg (flat R).bind; funext rStar
      rw [PMF.bind_comm]; apply congrArg (flat K).bind; funext kStar
      apply congrArg (flat (D × M × Salt → R × K)).bind; funext G₂
      have hupd : Function.update G₂ addrStar (rStar, kStar) (G₁ pkB, μStar, saltStar) = (rStar, kStar) :=
        Function.update_self addrStar (rStar, kStar) G₂
      simp only [pkB, hupd]
    -- Step B: Also introduce dummy `kStar ← flat K` in `simAt`, then bound pointwise!
    have hSimeq : simAt k₀ k₁ b μStar saltStar G₁ =
        (flat R).bind fun rStar =>
        (flat K).bind fun _kStar =>
        (flat (D × M × Salt → R × K)).bind fun G₂ =>
        (flat SS).bind fun ssStar =>
        (flat (C × Salt × K → SS)).bind fun F =>
        (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b) := by
      unfold simAt
      apply congrArg (flat R).bind; funext rStar
      symm; rw [PMF.bind_const, PMF.bind_comm (flat (D × M × Salt → R × K)) (flat SS)]
    rw [hG2eq, hSimeq]
    -- Bound by averaging over `rStar`, `kStar`!
    refine (win_diff_bind_le (flat R) _ _).trans ?_
    have hinner (rStar : R) :
        |win ((flat K).bind fun kStar =>
            (flat (D × M × Salt → R × K)).bind fun G₂ =>
            (flat (C × Salt × K → SS)).bind fun F =>
              let G₂R := Function.update G₂ addrStar (rStar, kStar)
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              (realAnoExec P G₁ G₂R F k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                (A k₀.1 k₁.1 ctStar (F (ctStar.1, ctStar.2, kStar)))).map (fun g => g == b)) -
         win ((flat K).bind fun _kStar =>
            (flat (D × M × Salt → R × K)).bind fun G₂ =>
            (flat SS).bind fun ssStar =>
            (flat (C × Salt × K → SS)).bind fun F =>
            (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b))| ≤
        (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) +
        (2 : ℝ) / Fintype.card K +
        ∑ kStar : K, (flat K kStar).toReal *
        ∑ ssStar : SS, (flat SS ssStar).toReal *
        ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
        ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
        ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then 0
          else
            (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
              simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
      have hwin_le1 (p1 p2 : PMF Bool) : |win p1 - win p2| ≤ 1 := by
        have h01 (p' : PMF Bool) : 0 ≤ win p' ∧ win p' ≤ 1 :=
          ⟨ENNReal.toReal_nonneg, ENNReal.toReal_le_of_le_ofReal zero_le_one (by simpa using PMF.coe_le_one p' true)⟩
        rw [abs_le]; constructor <;> linarith [(h01 p1).1, (h01 p1).2, (h01 p2).1, (h01 p2).2]
      by_cases hpkh : G₁ k₀.1 = G₁ k₁.1
      · rw [if_pos hpkh]
        refine (hwin_le1 _ _).trans (le_add_of_le_of_nonneg (le_add_of_le_of_nonneg le_rfl (by positivity)) ?_)
        exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
          (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
            (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (ite_nonneg le_rfl ENNReal.toReal_nonneg)))))
      · rw [if_neg hpkh, zero_add]
        refine (win_diff_bind_le (flat K) _ _).trans ?_
        have hkStep (kStar : K) :
            |win ((flat (D × M × Salt → R × K)).bind fun G₂ =>
              (flat (C × Salt × K → SS)).bind fun F =>
                let G₂R := Function.update G₂ addrStar (rStar, kStar)
                let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                (realAnoExec P G₁ G₂R F k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                  (A k₀.1 k₁.1 ctStar (F (ctStar.1, ctStar.2, kStar)))).map (fun g => g == b)) -
             win ((flat (D × M × Salt → R × K)).bind fun G₂ =>
              (flat SS).bind fun ssStar =>
              (flat (C × Salt × K → SS)).bind fun F =>
              (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
                let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b))| ≤
            (if kStar = s₀ ∨ kStar = s₁ then (1 : ℝ) else 0) +
            ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then 0
              else
                (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                    TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                  simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
          by_cases hks : kStar = s₀ ∨ kStar = s₁
          · rw [if_pos hks]
            refine (hwin_le1 _ _).trans (le_add_of_le_of_nonneg le_rfl ?_)
            exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
              (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
                (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (ite_nonneg le_rfl ENNReal.toReal_nonneg))))
          · rw [if_neg hks, zero_add]
            push_neg at hks
            let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
            -- Use `glueF_uniform` on `F ← flat`!
            have hglue := glueF_uniform (C := C) (Salt := Salt) (K := K) (SS := SS) s₀ s₁ ctStar kStar hs01 hks.1 hks.2
            have hLHS :
                ((flat (D × M × Salt → R × K)).bind fun G₂ =>
                  (flat (C × Salt × K → SS)).bind fun F =>
                    let G₂R := Function.update G₂ addrStar (rStar, kStar)
                    (realAnoExec P G₁ G₂R F k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                      (A k₀.1 k₁.1 ctStar (F (ctStar.1, ctStar.2, kStar)))).map (fun g => g == b)) =
                (flat SS).bind fun ssStar =>
                (flat (D × M × Salt → R × K)).bind fun G₂ =>
                (flat (C × Salt × K → SS)).bind fun F =>
                (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
                  let G₂R := Function.update G₂ addrStar (rStar, kStar)
                  let FR := glueF F Hrej s₀ s₁ ctStar kStar ssStar
                  (realAnoExec P G₁ G₂R FR k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                    (A k₀.1 k₁.1 ctStar ssStar)).map (fun g => g == b) := by
              rw [PMF.bind_comm (flat SS) (flat (D × M × Salt → R × K))]
              apply congrArg (flat (D × M × Salt → R × K)).bind; funext G₂
              conv_lhs => rw [← hglue]
              simp only [PMF.bind_bind, PMF.bind_map, Function.comp_def]
              have hsw1 : ∀ F : C × Salt × K → SS,
                  ((flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej => (flat SS).bind fun ssStar =>
                    (realAnoExec P G₁ (Function.update G₂ addrStar (rStar, kStar)) (glueF F Hrej s₀ s₁ ctStar kStar ssStar)
                      k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                      (A k₀.1 k₁.1 ctStar (glueF F Hrej s₀ s₁ ctStar kStar ssStar (ctStar.1, ctStar.2, kStar)))).map (fun g => g == b)) =
                  (flat SS).bind fun ssStar => (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
                    (realAnoExec P G₁ (Function.update G₂ addrStar (rStar, kStar)) (glueF F Hrej s₀ s₁ ctStar kStar ssStar)
                      k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar
                      (A k₀.1 k₁.1 ctStar (glueF F Hrej s₀ s₁ ctStar kStar ssStar (ctStar.1, ctStar.2, kStar)))).map (fun g => g == b) :=
                fun _ => PMF.bind_comm _ _ _
              simp_rw [hsw1]
              rw [PMF.bind_comm (flat (C × Salt × K → SS)) (flat SS)]
              apply congrArg (flat SS).bind; funext ssStar
              apply congrArg (flat (C × Salt × K → SS)).bind; funext F
              apply congrArg (flat (Fin 2 × (C × Salt) → SS)).bind; funext Hrej
              have hss : glueF F Hrej s₀ s₁ ctStar kStar ssStar (ctStar.1, ctStar.2, kStar) = ssStar := by
                simp [glueF]
              simp only [hss]
            have hRHS :
                ((flat (D × M × Salt → R × K)).bind fun G₂ =>
                  (flat SS).bind fun ssStar =>
                  (flat (C × Salt × K → SS)).bind fun F =>
                  (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
                    (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b)) =
                (flat SS).bind fun ssStar =>
                (flat (D × M × Salt → R × K)).bind fun G₂ =>
                (flat (C × Salt × K → SS)).bind fun F =>
                (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
                  (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) []).map (fun g => g == b) := by
              rw [PMF.bind_comm (flat (D × M × Salt → R × K)) (flat SS)]
            rw [hLHS, hRHS]
            refine (win_diff_bind_le (flat SS) _ _).trans (Finset.sum_le_sum fun ssStar _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg)
            refine (win_diff_bind_le (flat (D × M × Salt → R × K)) _ _).trans (Finset.sum_le_sum fun G₂ _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg)
            refine (win_diff_bind_le (flat (C × Salt × K → SS)) _ _).trans (Finset.sum_le_sum fun F _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg)
            refine (win_diff_bind_le (flat (Fin 2 × (C × Salt) → SS)) _ _).trans (Finset.sum_le_sum fun Hrej _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg)
            rw [if_neg (by push_neg; exact ⟨hpkh, hks.1, hks.2⟩)]
            rw [abs_win_map_eq_bool]
            exact real_sim_diff_le_bad P G₁ G₂ F Hrej k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ b μStar saltStar rStar kStar ssStar
              (A k₀.1 k₁.1 ctStar ssStar) hs01 hks.1 hks.2 hpkh
        have hksum : (∑ kStar : K, (flat K kStar).toReal * (if kStar = s₀ ∨ kStar = s₁ then (1 : ℝ) else 0)) ≤
            (2 : ℝ) / Fintype.card K := by
          have hle2 : (∑ kStar : K, if ∃ x ∈ ([s₀, s₁] : List K), x = kStar then (flat K kStar).toReal else 0) ≤
              (2 : ℝ) / Fintype.card K := by
            simpa using flat_card_mem_le ([s₀, s₁] : List K) (id : K → K)
          refine (Finset.sum_le_sum fun kStar _ => ?_).trans hle2
          by_cases h : kStar = s₀ ∨ kStar = s₁
          · rw [if_pos h, mul_one, if_pos]
            rcases h with h | h
            · exact ⟨s₀, List.mem_cons_self, h.symm⟩
            · exact ⟨s₁, List.mem_cons_of_mem _ List.mem_cons_self, h.symm⟩
          · rw [if_neg h, mul_zero]; split_ifs <;> simp [ENNReal.toReal_nonneg]
        have hstep1 := Finset.sum_le_sum (s := (Finset.univ : Finset K)) fun kStar _ =>
          mul_le_mul_of_nonneg_left (hkStep kStar) (ENNReal.toReal_nonneg (a := flat K kStar))
        simp only [mul_add, Finset.sum_add_distrib] at hstep1
        linarith
    have hr1 := Finset.sum_le_sum (s := (Finset.univ : Finset R)) fun rStar _ =>
      mul_le_mul_of_nonneg_left (hinner rStar) (ENNReal.toReal_nonneg (a := flat R rStar))
    simp only [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_flat_toReal, one_mul] at hr1
    exact hr1
  have hRealDef : realAnoCCAGame P keygen A =
      keygen.bind fun k₀ => keygen.bind fun k₁ => (flat K).bind fun s₀ => (flat K).bind fun s₁ =>
        PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
          (flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁ := rfl
  have hSimDef : simAnoBaseGame P keygen A =
      keygen.bind fun k₀ => keygen.bind fun k₁ => (flat K).bind fun _s₀ => (flat K).bind fun _s₁ =>
        PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
          (flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁ := by
    unfold simAnoBaseGame simAt
    apply congrArg keygen.bind; funext k₀
    apply congrArg keygen.bind; funext k₁
    symm; rw [PMF.bind_const, PMF.bind_const]; symm
    apply congrArg PKE.coin.bind; funext b
    apply congrArg (flat M).bind; funext μStar
    rw [PMF.bind_comm (flat R) (flat Salt)]; apply congrArg (flat Salt).bind; funext saltStar
    have h1 : ∀ rStar, ((flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
        (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
          (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
            (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
              (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) []).map (fun g => g == b)) =
        (flat (PK → D)).bind fun G₁ => (flat SS).bind fun ssStar =>
        (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
          (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
            (simAnoExec P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
              (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) []).map (fun g => g == b) :=
      fun _ => PMF.bind_comm _ _ _
    simp_rw [h1]
    rw [PMF.bind_comm (flat R) (flat (PK → D))]
  rw [hRealDef, hSimDef]
  -- Split `s₀ = s₁` (prob `1 / |K|`) and on `s₀ ≠ s₁`, apply `hreal_reparam` + 7-way union bound on `¬ TraceGood`!
  -- First prove the clean 7-way union bound on `¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧ TraceGood ...)`!
  have htrace_split (k₀ k₁ : PK × SK) (s₀ s₁ : K) (b : Bool) (μStar : M) (saltStar : Salt)
      (G₁ : PK → D) (rStar : R) (kStar : K) (ssStar : SS)
      (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS)
      (hs01 : s₀ ≠ s₁) (hpkh : G₁ k₀.1 ≠ G₁ k₁.1) (hk0 : kStar ≠ s₀) (hk1 : kStar ≠ s₁) :
      let pkB := if b then k₁.1 else k₀.1
      let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
      let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
      let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
      (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
          TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then μ r else 0).toReal ≤
        (∑' r, if addrStar ∈ r.2.1 then μ r else 0).toReal +
        (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0).toReal +
        (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal +
        (∑' r, if ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁ then μ r else 0).toReal +
        (∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0).toReal +
        (∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0).toReal +
        (∑' r, if ∃ d ∈ r.2.2.2,
            let pk := if d.1 = 0 then k₀.1 else k₁.1
            let sk := if d.1 = 0 then k₀.2 else k₁.2
            let m := P.decrypt sk d.2.1.1
            let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
            addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1 then μ r else 0).toReal := by
    intro pkB ctStar addrStar μ
    have himp : ∀ r : Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt)),
        ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
        TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) →
        (addrStar ∈ r.2.1) ∨
        ((ctStar.1, ctStar.2, kStar) ∈ r.2.2.1) ∨
        (∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁) ∨
        (∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁) ∨
        (∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1) ∨
        (∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1) ∨
        (∃ d ∈ r.2.2.2,
          let pk := if d.1 = 0 then k₀.1 else k₁.1
          let sk := if d.1 = 0 then k₀.2 else k₁.2
          let m := P.decrypt sk d.2.1.1
          let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
          addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1) := by
      intro r hnot
      exact Classical.byContradiction fun hnone => by
        push_neg at hnone
        rcases hnone with ⟨h1, h2, h3, h4, h5, h6, h7⟩
        apply hnot
        refine ⟨hk0, hk1, hpkh, hs01, h1, h2, h3, h4, h5, h6, fun d hd => ?_⟩
        dsimp only; intro hnotd _ heq; exact h7 d hd ⟨hnotd, heq⟩
    let T := Bool × List (D × M × Salt) × List (C × Salt × K) × List (Fin 2 × (C × Salt) × List (D × M × Salt))
    let P1 : T → Prop := fun r => addrStar ∈ r.2.1
    let P2 : T → Prop := fun r => (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1
    let P3 : T → Prop := fun r => ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁
    let P4 : T → Prop := fun r => ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁
    let P5 : T → Prop := fun r => ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1
    let P6 : T → Prop := fun r => ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1
    let P7 : T → Prop := fun r => ∃ d ∈ r.2.2.2,
      let pk := if d.1 = 0 then k₀.1 else k₁.1
      let sk := if d.1 = 0 then k₀.2 else k₁.2
      let m := P.decrypt sk d.2.1.1
      let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
      addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1
    have hmon := trace_prob_mono μ (E₂ := fun r => P1 r ∨ P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r) himp
    have u1 : (∑' r, if P1 r ∨ P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P1 r then μ r else 0).toReal + (∑' r, if P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P1 (fun r => P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r)
    have u2 : (∑' r, if P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P2 r then μ r else 0).toReal + (∑' r, if P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P2 (fun r => P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r)
    have u3 : (∑' r, if P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P3 r then μ r else 0).toReal + (∑' r, if P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P3 (fun r => P4 r ∨ P5 r ∨ P6 r ∨ P7 r)
    have u4 : (∑' r, if P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P4 r then μ r else 0).toReal + (∑' r, if P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P4 (fun r => P5 r ∨ P6 r ∨ P7 r)
    have u5 : (∑' r, if P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P5 r then μ r else 0).toReal + (∑' r, if P6 r ∨ P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P5 (fun r => P6 r ∨ P7 r)
    have u6 : (∑' r, if P6 r ∨ P7 r then μ r else 0).toReal ≤
        (∑' r, if P6 r then μ r else 0).toReal + (∑' r, if P7 r then μ r else 0).toReal := by
      convert trace_prob_union μ P6 P7
    have hcomb : (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
        TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then μ r else 0).toReal ≤
        (∑' r, if P1 r then μ r else 0).toReal + (∑' r, if P2 r then μ r else 0).toReal +
        (∑' r, if P3 r then μ r else 0).toReal + (∑' r, if P4 r then μ r else 0).toReal +
        (∑' r, if P5 r then μ r else 0).toReal + (∑' r, if P6 r then μ r else 0).toReal +
        (∑' r, if P7 r then μ r else 0).toReal := by
      have h1 : (∑' r, if P1 r ∨ P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal ≤
          (∑' r, if P1 r then μ r else 0).toReal + (∑' r, if P2 r then μ r else 0).toReal +
          (∑' r, if P3 r then μ r else 0).toReal + (∑' r, if P4 r then μ r else 0).toReal +
          (∑' r, if P5 r then μ r else 0).toReal + (∑' r, if P6 r then μ r else 0).toReal +
          (∑' r, if P7 r then μ r else 0).toReal := by linarith
      have hmon' : (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
          TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then μ r else 0).toReal ≤
          (∑' r, if P1 r ∨ P2 r ∨ P3 r ∨ P4 r ∨ P5 r ∨ P6 r ∨ P7 r then μ r else 0).toReal := by
        convert hmon
      exact hmon'.trans h1
    convert hcomb using 1
  -- Now bound each of the 7 terms averaged over `(k₀, k₁, s₀, s₁, b, μ*, salt*, G₁, r*, k*, ss*, G₂, F, Hrej)`:
  -- Term A: `s₀ = s₁` → `1 / |K|`
  -- Term B: `G₁ k₀.1 = G₁ k₁.1` → `pkColl + 1 / |D|`
  -- Term C: `2 / |K|` (from `kStar ∈ {s₀, s₁}`)
  -- Term 1 (`addrStar ∈ g2l`): `win (indChalDetect ... true) ≤ indChalAdv + q₂ / |M|`
  -- Term 2 (`(ctStar, kStar) ∈ fl`): `≤ qF / |K|` (averaging over `kStar ← flat K` inside!)
  -- Term 3 (`∃ x ∈ fl, x.2.2 ∈ {s₀, s₁}`): `≤ 2 qF / |K|` (averaging over `s₀, s₁ ← flat K` inside!)
  -- Term 4 (`∃ e ∈ g2l, (G₂ e).2 ∈ {s₀, s₁}`): `≤ 2 q₂ / |K|` (by `simTrace_g2_bad_bound`!)
  -- Term 5 + 6 (decryption failures on `k₀` and `k₁`): `≤ q₂ · worstFail k₀ + q₂ · worstFail k₁` (by `simTrace_g2_bad_bound`), averaging to `≤ 2 q₂ · delta1`!
  -- Term 7 (unqueried decaps spreadness): `≤ qD · epsSpread` (by `simTrace_dec_spread_bound`!)
  -- Let's apply `win_diff_bind_le` down to `(k₀, k₁, s₀, s₁, b, μ*, salt*, G₁)`!
  refine (win_diff_bind_le keygen _ _).trans ?_
  have hper_k01 (k₀ k₁ : PK × SK) :
      |win ((flat K).bind fun s₀ => (flat K).bind fun s₁ => PKE.coin.bind fun b =>
          (flat M).bind fun μStar => (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ =>
            realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
       win ((flat K).bind fun _s₀ => (flat K).bind fun _s₁ => PKE.coin.bind fun b =>
          (flat M).bind fun μStar => (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ =>
            simAt k₀ k₁ b μStar saltStar G₁)| ≤
      (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
      (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
      (q₂ : ℝ) * (Finset.univ.sup' Finset.univ_nonempty fun m : M =>
        ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0) +
      (q₂ : ℝ) * (Finset.univ.sup' Finset.univ_nonempty fun m : M =>
        ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 m r) ≠ m then (flat R r).toReal else 0) +
      (qD : ℝ) * epsSpread +
      win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat R).bind fun rStar =>
        (flat Salt).bind fun saltStar => (flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
        (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
        (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
          let pkB := if b then k₁.1 else k₀.1
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          (simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
            (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1))) := by
    let wf0 : ℝ := Finset.univ.sup' Finset.univ_nonempty fun m : M =>
      ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0
    let wf1 : ℝ := Finset.univ.sup' Finset.univ_nonempty fun m : M =>
      ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 m r) ≠ m then (flat R r).toReal else 0
    have hwf0_nn : 0 ≤ wf0 := by
      have hm := Finset.le_sup' (f := fun m : M => ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0) (Finset.mem_univ m₀)
      exact le_trans (Finset.sum_nonneg fun _ _ => by split_ifs <;> simp [ENNReal.toReal_nonneg]) hm
    have hwf1_nn : 0 ≤ wf1 := by
      have hm := Finset.le_sup' (f := fun m : M => ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 m r) ≠ m then (flat R r).toReal else 0) (Finset.mem_univ m₀)
      exact le_trans (Finset.sum_nonneg fun _ _ => by split_ifs <;> simp [ENNReal.toReal_nonneg]) hm
    -- Apply `win_diff_bind_le` over `s₀, s₁, b, μ*, salt*, G₁`!
    refine (win_diff_bind_le (flat K) _ _).trans ?_
    have hwin_le1 (p1 p2 : PMF Bool) : |win p1 - win p2| ≤ 1 := by
      have h01 (p' : PMF Bool) : 0 ≤ win p' ∧ win p' ≤ 1 :=
        ⟨ENNReal.toReal_nonneg, ENNReal.toReal_le_of_le_ofReal zero_le_one (by simpa using PMF.coe_le_one p' true)⟩
      rw [abs_le]; constructor <;> linarith [(h01 p1).1, (h01 p1).2, (h01 p2).1, (h01 p2).2]
    -- Bound for each `(s₀, s₁)`: if `s₀ = s₁`, bound by `1`; else apply `hreal_reparam` + `htrace_split`!
    have hsStep (s₀ s₁ : K) :
        |win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
            (flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
         win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
            (flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁)| ≤
        (if s₀ = s₁ then (1 : ℝ) else 0) +
        (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
        (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
        (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
        (∑ b : Bool, (PKE.coin b).toReal *
         ∑ μStar : M, (flat M μStar).toReal *
         ∑ saltStar : Salt, (flat Salt saltStar).toReal *
         ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
         ∑ rStar : R, (flat R rStar).toReal *
         ∑ ssStar : SS, (flat SS ssStar).toReal *
         ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
         ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
         ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
           let pkB := if b then k₁.1 else k₀.1
           let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
           let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
           ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
            (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal)) := by
      by_cases hs : s₀ = s₁
      · rw [if_pos hs]
        have hnn1 : 0 ≤ (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) := by split_ifs <;> positivity
        have hnn2 : 0 ≤ (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K := by positivity
        have hnn3 : 0 ≤ (q₂ : ℝ) * wf0 := mul_nonneg (Nat.cast_nonneg _) hwf0_nn
        have hnn4 : 0 ≤ (q₂ : ℝ) * wf1 := mul_nonneg (Nat.cast_nonneg _) hwf1_nn
        have hnn5 : 0 ≤ (qD : ℝ) * epsSpread := mul_nonneg (Nat.cast_nonneg _) heps0
        refine (hwin_le1 _ _).trans (le_add_of_le_of_nonneg (by linarith) ?_)
        exact Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
          (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
            (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
              (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg
                (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (add_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg)))))))))
      · rw [if_neg hs, zero_add]
        -- Helper: `G₁ k₀.1 = G₁ k₁.1` probability over `G₁ ← flat (PK → D)`!
        have hG1_coll :
            (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0)) ≤
            (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) := by
          by_cases hpk : k₀.1 = k₁.1
          · simp [hpk, sum_flat_toReal]
          · rw [if_neg hpk]
            -- For `k₀.1 ≠ k₁.1`, `(G₁ k₀.1, G₁ k₁.1)` is uniform on `D × D`, so `Pr[G₁ k₀.1 = G₁ k₁.1] = 1 / |D|`!
            have hcnt : (Finset.univ.filter fun G₁ : PK → D => G₁ k₀.1 = G₁ k₁.1).card * Fintype.card D =
                Fintype.card (PK → D) := by
              let e : (PK → D) ≃ D × ({x : PK // x ≠ k₁.1} → D) :=
                { toFun := fun f => (f k₁.1, fun x => f x.1)
                  invFun := fun p x => if hx : x = k₁.1 then p.1 else p.2 ⟨x, hx⟩
                  left_inv := fun f => funext fun x => by by_cases hx : x = k₁.1 <;> simp [hx]
                  right_inv := fun ⟨a, b⟩ => Prod.ext (by simp) (funext fun ⟨x, hx⟩ => by simp [hx]) }
              let e2 : {G₁ : PK → D // G₁ k₀.1 = G₁ k₁.1} ≃ ({x : PK // x ≠ k₁.1} → D) :=
                { toFun := fun f x => f.1 x.1
                  invFun := fun g => ⟨fun x => if hx : x = k₁.1 then g ⟨k₀.1, hpk⟩ else g ⟨x, hx⟩, by simp [hpk]⟩
                  left_inv := fun ⟨f, hf⟩ => Subtype.ext (funext fun x => by
                    by_cases hx : x = k₁.1
                    · subst hx; simp [hf]
                    · simp [hx])
                  right_inv := fun g => funext fun ⟨x, hx⟩ => by simp [hx] }
              rw [← Fintype.card_subtype, Fintype.card_congr e2, mul_comm, ← Fintype.card_prod]
              exact (Fintype.card_congr e).symm
            exact le_of_eq (calc
              (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0))
                  = ((Finset.univ.filter fun G₁ : PK → D => G₁ k₀.1 = G₁ k₁.1).card : ℝ) / Fintype.card (PK → D) := by
                    simp only [mul_ite, mul_one, mul_zero, ← Finset.sum_filter, flat, PMF.uniformOfFintype_apply,
                      ENNReal.toReal_inv, ENNReal.toReal_natCast, Finset.sum_const, nsmul_eq_mul, div_eq_mul_inv]
              _ = 1 / Fintype.card D := by
                    have hcast : ((Finset.univ.filter fun G₁ : PK → D => G₁ k₀.1 = G₁ k₁.1).card : ℝ) *
                        (Fintype.card D : ℝ) = (Fintype.card (PK → D) : ℝ) := by exact_mod_cast hcnt
                    have hDpos : (Fintype.card D : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                    have hFpos : (Fintype.card (PK → D) : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                    rw [div_eq_div_iff hFpos hDpos, one_mul]; exact hcast)
        -- Helper: for fixed `(b, μ*, salt*, G₁, r*, ss*, F, Hrej)`, bound the `kStar, G₂` average of terms 2, 4, 5, 6, 7!
        have hper_tuple (b : Bool) (μStar : M) (saltStar : Salt) (G₁ : PK → D)
            (rStar : R) (ssStar : SS) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS) :
            let pkB := if b then k₁.1 else k₀.1
            let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
            let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
            (∑ kStar : K, (flat K kStar).toReal *
             ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
               if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
               else
                 (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                     TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                   simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) ≤
            (qF : ℝ) / Fintype.card K + 2 * (q₂ : ℝ) / Fintype.card K +
            (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
              ((∑' r, if addrStar ∈ r.2.1 then μ r else 0).toReal +
               (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
          intro pkB ctStar addrStar
          by_cases hpkh : G₁ k₀.1 = G₁ k₁.1
          · simp only [hpkh, true_or, ↓reduceIte, mul_zero, Finset.sum_const_zero]
            refine add_nonneg ?_ (Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (add_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
            nlinarith [hwf0_nn, hwf1_nn, heps0, Nat.cast_nonneg (α := ℝ) q₂, Nat.cast_nonneg (α := ℝ) qD,
              show (0 : ℝ) ≤ (qF : ℝ) / Fintype.card K by positivity, show (0 : ℝ) ≤ 2 * (q₂ : ℝ) / Fintype.card K by positivity]
          · -- Apply `htrace_split` on each `(kStar, G₂)` with `kStar ∉ {s₀, s₁}`!
            have hpt (kStar : K) (G₂ : D × M × Salt → R × K) :
                let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                (if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
                 else (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                     TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then μ r else 0).toReal) ≤
                (∑' r, if addrStar ∈ r.2.1 then μ r else 0).toReal +
                (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0).toReal +
                (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal +
                (∑' r, if ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁ then μ r else 0).toReal +
                (∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0).toReal +
                (∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0).toReal +
                (∑' r, if ∃ d ∈ r.2.2.2,
                  let pk := if d.1 = 0 then k₀.1 else k₁.1
                  let sk := if d.1 = 0 then k₀.2 else k₁.2
                  let m := P.decrypt sk d.2.1.1
                  let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
                  addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1 then μ r else 0).toReal := by
              intro μ
              by_cases hks : kStar = s₀ ∨ kStar = s₁
              · rw [if_pos (Or.inr hks)]
                have h0 := ENNReal.toReal_nonneg (a := ∑' r, if addrStar ∈ r.2.1 then μ r else 0)
                have h1 := ENNReal.toReal_nonneg (a := ∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0)
                have h2 := ENNReal.toReal_nonneg (a := ∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0)
                have h3 := ENNReal.toReal_nonneg (a := ∑' r, if ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁ then μ r else 0)
                have h4 := ENNReal.toReal_nonneg (a := ∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0)
                have h5 := ENNReal.toReal_nonneg (a := ∑' r, if ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1 then μ r else 0)
                have h6 := ENNReal.toReal_nonneg (a := ∑' r, if ∃ d ∈ r.2.2.2, let pk := if d.1 = 0 then k₀.1 else k₁.1; let sk := if d.1 = 0 then k₀.2 else k₁.2; let m := P.decrypt sk d.2.1.1; let addr : D × M × Salt := (G₁ pk, m, d.2.1.2); addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1 then μ r else 0)
                linarith
              · rw [if_neg (by push_neg; push_neg at hks; exact ⟨hpkh, hks.1, hks.2⟩)]
                push_neg at hks
                exact htrace_split k₀ k₁ s₀ s₁ b μStar saltStar G₁ rStar kStar ssStar G₂ F Hrej hs hpkh hks.1 hks.2
            -- Bound Term 2 (`(ctStar, kStar) ∈ fl`) over `kStar` for each `G₂`!
            have hT2 (G₂ : D × M × Salt → R × K) :
                let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                (∑ kStar : K, (flat K kStar).toReal *
                  (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0).toReal) ≤
                (qF : ℝ) / Fintype.card K := by
              intro μ
              have hcomm :
                  (∑ kStar : K, (flat K kStar).toReal * (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0).toReal) =
                  (∑' r, μ r * ∑ kStar : K, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then flat K kStar else 0).toReal := by
                have hne (kStar : K) : (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0) ≠ ⊤ :=
                  ne_top_of_le_ne_top ENNReal.one_ne_top ((ENNReal.tsum_le_tsum fun _ => by split_ifs <;> simp).trans_eq (PMF.tsum_coe μ))
                simp_rw [← ENNReal.toReal_mul]
                rw [← ENNReal.toReal_sum (fun kStar _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (hne kStar))]
                congr 1
                calc
                  ∑ kStar : K, flat K kStar * ∑' r, (if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0)
                      = ∑ kStar : K, ∑' r, flat K kStar * (if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0) := by
                        apply Finset.sum_congr rfl; intro kStar _; exact ENNReal.tsum_mul_left.symm
                  _ = ∑' r, ∑ kStar : K, flat K kStar * (if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then μ r else 0) :=
                        (ennreal_tsum_finset_sum Finset.univ _).symm
                  _ = ∑' r, μ r * ∑ kStar : K, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then flat K kStar else 0 := by
                        apply tsum_congr; intro r; rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro kStar _
                        split_ifs <;> ring
              rw [hcomm]
              have hle_enn : (∑' r, μ r * ∑ kStar : K, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then flat K kStar else 0) ≤
                  ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by
                calc
                  _ ≤ ∑' r, μ r * ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by
                    apply ENNReal.tsum_le_tsum; intro r
                    by_cases hmem : r ∈ μ.support
                    · apply mul_le_mul_left'
                      have hlen : r.2.2.1.length ≤ qF := by
                        have := simTrace_log_lengths P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar
                          (A k₀.1 k₁.1 ctStar ssStar) q₂ qF (hq₂ ..) (hqF ..) [] [] [] r hmem
                        simpa using this.2
                      have hr : (∑ kStar : K, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then flat K kStar else 0).toReal ≤
                          (qF : ℝ) / Fintype.card K := by
                        rw [ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                        refine (Finset.sum_le_sum fun kStar _ => ?_).trans ((flat_card_mem_le r.2.2.1 (fun x => x.2.2)).trans
                          (div_le_div_of_nonneg_right (Nat.cast_le.mpr hlen) (Nat.cast_nonneg _)))
                        by_cases hm : (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1
                        · rw [if_pos hm, if_pos ⟨(ctStar.1, ctStar.2, kStar), hm, rfl⟩]
                        · rw [if_neg hm]; split_ifs <;> simp [ENNReal.toReal_nonneg]
                      rw [← ENNReal.ofReal_toReal (ENNReal.sum_ne_top.mpr fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                      exact ENNReal.ofReal_le_ofReal hr
                    · have hz : μ r = 0 := (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
                      simp [hz]
                  _ = (∑' r, μ r) * ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := ENNReal.tsum_mul_right
                  _ = ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by rw [PMF.tsum_coe, one_mul]
              exact (ENNReal.toReal_mono ENNReal.ofReal_ne_top hle_enn).trans_eq (ENNReal.toReal_ofReal (by positivity))
            -- Bound Terms 4, 5, 6 via `simTrace_g2_bad_bound` and Term 7 via `simTrace_dec_spread_bound`!
            have hT4 : simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                (fun G₂ r => ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁) ≤ (q₂ : ℝ) * ((2 : ℝ) / Fintype.card K) := by
              apply simTrace_g2_bad_bound P G₁ F Hrej k₀.1 k₁.1 ctStar
                (fun _ rk => rk.2 = s₀ ∨ rk.2 = s₁) (by positivity) _ _ q₂ (hq₂ ..)
              intro e
              have hprod : (∑ rk : R × K, if rk.2 = s₀ ∨ rk.2 = s₁ then (flat (R × K) rk).toReal else 0) =
                  ∑ k : K, if k = s₀ ∨ k = s₁ then (flat K k).toReal else 0 := by
                rw [Fintype.sum_prod_type_right]
                apply Finset.sum_congr rfl; intro k _
                by_cases hk : k = s₀ ∨ k = s₁
                · simp only [hk, ↓reduceIte, flat, PMF.uniformOfFintype_apply, Fintype.card_prod, Nat.cast_mul,
                    ENNReal.toReal_inv, ENNReal.toReal_mul, ENNReal.toReal_natCast, Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
                  have hR : (Fintype.card R : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                  rw [mul_inv, ← mul_assoc, mul_inv_cancel₀ hR, one_mul]
                · simp [hk]
              have hle2 : (∑ k : K, if ∃ x ∈ ([s₀, s₁] : List K), x = k then (flat K k).toReal else 0) ≤
                  (2 : ℝ) / Fintype.card K := by
                simpa using flat_card_mem_le ([s₀, s₁] : List K) (id : K → K)
              have hfin : (∑ rk : R × K, if rk.2 = s₀ ∨ rk.2 = s₁ then (flat (R × K) rk).toReal else 0) ≤
                  (2 : ℝ) / Fintype.card K := by
                rw [hprod]
                refine (Finset.sum_le_sum fun k _ => ?_).trans hle2
                by_cases h : k = s₀ ∨ k = s₁
                · rw [if_pos h, if_pos]
                  rcases h with h | h
                  · exact ⟨s₀, List.mem_cons_self, h.symm⟩
                  · exact ⟨s₁, List.mem_cons_of_mem _ List.mem_cons_self, h.symm⟩
                · rw [if_neg h]; split_ifs <;> simp [ENNReal.toReal_nonneg]
              convert hfin
            have hT5 : simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                (fun G₂ r => ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1) ≤
                (q₂ : ℝ) * wf0 := by
              apply simTrace_g2_bad_bound P G₁ F Hrej k₀.1 k₁.1 ctStar
                (fun e rk => e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 rk.1) ≠ e.2.1) hwf0_nn _ _ q₂ (hq₂ ..)
              intro e
              have hle : (∑ rk : R × K, if e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 rk.1) ≠ e.2.1 then (flat (R × K) rk).toReal else 0) ≤
                  ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 r) ≠ e.2.1 then (flat R r).toReal else 0 := by
                rw [Fintype.sum_prod_type]
                apply Finset.sum_le_sum; intro r _
                by_cases h1 : P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 r) ≠ e.2.1
                · by_cases h2 : e.1 = G₁ k₀.1
                  · simp only [h1, h2, true_and, ↓reduceIte, flat, PMF.uniformOfFintype_apply, Fintype.card_prod, Nat.cast_mul,
                      ENNReal.toReal_inv, ENNReal.toReal_mul, ENNReal.toReal_natCast, Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
                    have hK : (Fintype.card K : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                    exact le_of_eq (by rw [if_pos h1, if_pos h1, mul_inv, mul_comm (Fintype.card R : ℝ)⁻¹, ← mul_assoc, mul_inv_cancel₀ hK, one_mul])
                  · simp [h1, h2, ENNReal.toReal_nonneg]
                · simp [h1]
              convert hle.trans (Finset.le_sup' (f := fun m : M => ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0) (Finset.mem_univ e.2.1))
            have hT6 : simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                (fun G₂ r => ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1) ≤
                (q₂ : ℝ) * wf1 := by
              apply simTrace_g2_bad_bound P G₁ F Hrej k₀.1 k₁.1 ctStar
                (fun e rk => e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 rk.1) ≠ e.2.1) hwf1_nn _ _ q₂ (hq₂ ..)
              intro e
              have hle : (∑ rk : R × K, if e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 rk.1) ≠ e.2.1 then (flat (R × K) rk).toReal else 0) ≤
                  ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 r) ≠ e.2.1 then (flat R r).toReal else 0 := by
                rw [Fintype.sum_prod_type]
                apply Finset.sum_le_sum; intro r _
                by_cases h1 : P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 r) ≠ e.2.1
                · by_cases h2 : e.1 = G₁ k₁.1
                  · simp only [h1, h2, true_and, ↓reduceIte, flat, PMF.uniformOfFintype_apply, Fintype.card_prod, Nat.cast_mul,
                      ENNReal.toReal_inv, ENNReal.toReal_mul, ENNReal.toReal_natCast, Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
                    have hK : (Fintype.card K : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
                    exact le_of_eq (by rw [if_pos h1, if_pos h1, mul_inv, mul_comm (Fintype.card R : ℝ)⁻¹, ← mul_assoc, mul_inv_cancel₀ hK, one_mul])
                  · simp [h1, h2, ENNReal.toReal_nonneg]
                · simp [h1]
              convert hle.trans (Finset.le_sup' (f := fun m : M => ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 m r) ≠ m then (flat R r).toReal else 0) (Finset.mem_univ e.2.1))
            have hT7 := simTrace_dec_spread_bound P G₁ F Hrej k₀.1 k₀.2 k₁.1 k₁.2 ctStar heps0 hSpread
              (A k₀.1 k₁.1 ctStar ssStar) qD (hqD ..)
            -- Sum `hpt` over `(kStar, G₂)` and combine `hT2, hT4, hT5, hT6, hT7`!
            have hsum_le :
                (∑ kStar : K, (flat K kStar).toReal * ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
                  else (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                      TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                    simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) ≤
                (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (∑ kStar : K, (flat K kStar).toReal *
                    (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then
                      simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal)) +
                simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                  (fun G₂ r => ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁) +
                simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                  (fun G₂ r => ∃ e ∈ r.2.1, e.1 = G₁ k₀.1 ∧ P.decrypt k₀.2 (P.encrypt k₀.1 e.2.1 (G₂ e).1) ≠ e.2.1) +
                simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                  (fun G₂ r => ∃ e ∈ r.2.1, e.1 = G₁ k₁.1 ∧ P.decrypt k₁.2 (P.encrypt k₁.1 e.2.1 (G₂ e).1) ≠ e.2.1) +
                simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                  (fun G₂ r => ∃ d ∈ r.2.2.2,
                    let pk := if d.1 = 0 then k₀.1 else k₁.1
                    let sk := if d.1 = 0 then k₀.2 else k₁.2
                    let m := P.decrypt sk d.2.1.1
                    let addr : D × M × Salt := (G₁ pk, m, d.2.1.2)
                    addr ∉ d.2.2 ∧ P.encrypt pk m (G₂ addr).1 = d.2.1.1) +
                ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                  ((∑' r, if addrStar ∈ r.2.1 then μ r else 0).toReal +
                   (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
              have h1 := Finset.sum_le_sum (s := (Finset.univ : Finset K)) fun kStar _ => mul_le_mul_of_nonneg_left
                (Finset.sum_le_sum (s := (Finset.univ : Finset (D × M × Salt → R × K))) fun G₂ _ =>
                  mul_le_mul_of_nonneg_left (hpt kStar G₂) (ENNReal.toReal_nonneg (a := flat (D × M × Salt → R × K) G₂)))
                (ENNReal.toReal_nonneg (a := flat K kStar))
              refine h1.trans_eq ?_
              simp only [simTraceProb, mul_add, Finset.sum_add_distrib]
              simp only [← Finset.sum_mul, sum_flat_toReal, one_mul]
              -- Swap `kStar` and `G₂` in the `T2` sum only!
              have hswap :
                  (∑ kStar : K, (flat K kStar).toReal * ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                    (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then
                      simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) =
                  ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                    ∑ kStar : K, (flat K kStar).toReal *
                      (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then
                        simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
                simp_rw [Finset.mul_sum]; rw [Finset.sum_comm]
                apply Finset.sum_congr rfl; intro G₂ _; apply Finset.sum_congr rfl; intro kStar _; ring
              rw [hswap]; ring
            have hT2_avg :
                (∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  (∑ kStar : K, (flat K kStar).toReal *
                    (∑' r, if (ctStar.1, ctStar.2, kStar) ∈ r.2.2.1 then
                      simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal)) ≤
                (qF : ℝ) / Fintype.card K := by
              calc
                _ ≤ ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal * ((qF : ℝ) / Fintype.card K) :=
                  Finset.sum_le_sum fun G₂ _ => mul_le_mul_of_nonneg_left (hT2 G₂) ENNReal.toReal_nonneg
                _ = (qF : ℝ) / Fintype.card K := by rw [← Finset.sum_mul, sum_flat_toReal, one_mul]
            have hT4' : simTraceProb P G₁ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar)
                (fun G₂ r => ∃ e ∈ r.2.1, (G₂ e).2 = s₀ ∨ (G₂ e).2 = s₁) ≤ 2 * (q₂ : ℝ) / Fintype.card K := by
              refine hT4.trans_eq ?_; ring
            linarith
        -- Now apply `win_diff_bind_le` over `b, μ*, salt*, G₁`, plug in `hreal_reparam`, `hper_tuple`, and `hG1_coll`!
        refine (win_diff_bind_le PKE.coin _ _).trans ?_
        have hstep_b (b : Bool) :
            |win ((flat M).bind fun μStar => (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ =>
                realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
             win ((flat M).bind fun μStar => (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ =>
                simAt k₀ k₁ b μStar saltStar G₁)| ≤
            (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
            (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
            (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
            ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal *
            ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal *
            ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
              ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
               (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
          refine (win_diff_bind_le (flat M) _ _).trans ?_
          have hstep_m (μStar : M) :
              |win ((flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
               win ((flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁)| ≤
              (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
              (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
              (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
              ∑ saltStar : Salt, (flat Salt saltStar).toReal *
              ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
              ∑ rStar : R, (flat R rStar).toReal *
              ∑ ssStar : SS, (flat SS ssStar).toReal *
              ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
              ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
              ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                let pkB := if b then k₁.1 else k₀.1
                let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                 (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
            refine (win_diff_bind_le (flat Salt) _ _).trans ?_
            have hstep_s (saltStar : Salt) :
                |win ((flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
                 win ((flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁)| ≤
                (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
                (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
                (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
                ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
                ∑ rStar : R, (flat R rStar).toReal *
                ∑ ssStar : SS, (flat SS ssStar).toReal *
                ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                  let pkB := if b then k₁.1 else k₀.1
                  let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                  let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                  ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                   (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
              refine (win_diff_bind_le (flat (PK → D)) _ _).trans ?_
              have hG1_step (G₁ : PK → D) :
                  |win (realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) - win (simAt k₀ k₁ b μStar saltStar G₁)| ≤
                  (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) +
                  (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
                  (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
                  ∑ rStar : R, (flat R rStar).toReal *
                  ∑ ssStar : SS, (flat SS ssStar).toReal *
                  ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                  ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                  ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                    let pkB := if b then k₁.1 else k₀.1
                    let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                    let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                    ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                     (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
                refine (hreal_reparam k₀ k₁ s₀ s₁ hs b μStar saltStar G₁).trans ?_
                have hreorder (rStar : R) :
                    (∑ kStar : K, (flat K kStar).toReal *
                     ∑ ssStar : SS, (flat SS ssStar).toReal *
                     ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                     ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                     ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                       let pkB := if b then k₁.1 else k₀.1
                       let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                       let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
                       if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
                       else (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                           TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                         simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) ≤
                    (qF : ℝ) / Fintype.card K + 2 * (q₂ : ℝ) / Fintype.card K +
                    (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
                    ∑ ssStar : SS, (flat SS ssStar).toReal *
                    ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                    ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                    ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                      let pkB := if b then k₁.1 else k₀.1
                      let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                      let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                      ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                       (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
                  -- Pull `ssStar, F, Hrej` outside `(kStar, G₂)` and apply `hper_tuple`!
                  have heq_swap :
                      (∑ kStar : K, (flat K kStar).toReal *
                       ∑ ssStar : SS, (flat SS ssStar).toReal *
                       ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                       ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                       ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                         let pkB := if b then k₁.1 else k₀.1
                         let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                         let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
                         if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
                         else (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                             TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                           simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) =
                      ∑ ssStar : SS, (flat SS ssStar).toReal *
                      ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                      ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                      ∑ kStar : K, (flat K kStar).toReal *
                      ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                        let pkB := if b then k₁.1 else k₀.1
                        let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                        let addrStar : D × M × Salt := (G₁ pkB, μStar, saltStar)
                        if G₁ k₀.1 = G₁ k₁.1 ∨ kStar = s₀ ∨ kStar = s₁ then (0 : ℝ)
                        else (∑' r, if ¬ (kStar ≠ s₀ ∧ kStar ≠ s₁ ∧
                            TraceGood P G₁ G₂ k₀.1 k₀.2 s₀ k₁.1 k₁.2 s₁ ctStar addrStar kStar r.2.1 r.2.2.1 r.2.2.2) then
                          simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
                    simp_rw [Finset.mul_sum]
                    rw [Finset.sum_comm]
                    apply Finset.sum_congr rfl; intro ssStar _
                    conv_lhs => arg 2; ext kStar; rw [Finset.sum_comm]
                    rw [Finset.sum_comm]
                    apply Finset.sum_congr rfl; intro F _
                    conv_lhs => arg 2; ext kStar; rw [Finset.sum_comm]
                    rw [Finset.sum_comm]
                    apply Finset.sum_congr rfl; intro Hrej _
                    apply Finset.sum_congr rfl; intro kStar _
                    apply Finset.sum_congr rfl; intro G₂ _; ring
                  rw [heq_swap]
                  have hbound_inner := Finset.sum_le_sum (s := (Finset.univ : Finset SS)) fun ssStar _ => mul_le_mul_of_nonneg_left
                    (Finset.sum_le_sum (s := (Finset.univ : Finset (C × Salt × K → SS))) fun F _ => mul_le_mul_of_nonneg_left
                      (Finset.sum_le_sum (s := (Finset.univ : Finset (Fin 2 × (C × Salt) → SS))) fun Hrej _ => mul_le_mul_of_nonneg_left
                        (hper_tuple b μStar saltStar G₁ rStar ssStar F Hrej) (ENNReal.toReal_nonneg (a := flat (Fin 2 × (C × Salt) → SS) Hrej)))
                      (ENNReal.toReal_nonneg (a := flat (C × Salt × K → SS) F)))
                    (ENNReal.toReal_nonneg (a := flat SS ssStar))
                  refine hbound_inner.trans_eq ?_
                  simp_rw [sum_add_const_left _ sum_flat_toReal]
                  congr 1
                  apply Finset.sum_congr rfl; intro ssStar _; congr 1
                  conv_lhs => arg 2; ext F; rw [sum_comm_mul]
                  rw [sum_comm_mul]
                have hr_sum := Finset.sum_le_sum (s := (Finset.univ : Finset R)) fun rStar _ =>
                  mul_le_mul_of_nonneg_left (hreorder rStar) (ENNReal.toReal_nonneg (a := flat R rStar))
                rw [sum_add_const_left _ sum_flat_toReal] at hr_sum
                have hadd : (2 : ℝ) / Fintype.card K + (qF : ℝ) / Fintype.card K + 2 * (q₂ : ℝ) / Fintype.card K =
                    (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K := by ring
                linarith
              have hG1_sum := Finset.sum_le_sum (s := (Finset.univ : Finset (PK → D))) fun G₁ _ =>
                mul_le_mul_of_nonneg_left (hG1_step G₁) (ENNReal.toReal_nonneg (a := flat (PK → D) G₁))
              have hG1_eq : ∀ (C : ℝ) (f : (PK → D) → ℝ),
                  (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * ((if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) + C + f G₁)) =
                  (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0)) + C +
                  ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * f G₁ := fun C f => by
                simp_rw [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_flat_toReal, one_mul]
              have hG1_sum' :
                  (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * |win (realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) - win (simAt k₀ k₁ b μStar saltStar G₁)|) ≤
                  (∑ G₁ : PK → D, (flat (PK → D) G₁).toReal * (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0)) +
                  ((2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K + (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread) +
                  ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
                    ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
                    ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                    ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                    ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                      let pkB := if b then k₁.1 else k₀.1
                      let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                      let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                      ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                       (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) := by
                refine hG1_sum.trans_eq ?_
                have hreg : ∀ G₁ : PK → D,
                    (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) + (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
                    (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
                    (∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
                      ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                      ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                      ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                        let pkB := if b then k₁.1 else k₀.1
                        let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                        let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                        ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                         (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal)) =
                    (if G₁ k₀.1 = G₁ k₁.1 then (1 : ℝ) else 0) +
                    ((2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K + (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread) +
                    (∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
                      ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
                      ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
                      ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
                        let pkB := if b then k₁.1 else k₀.1
                        let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
                        let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
                        ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
                         (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal)) := fun _ => by ring
                simp_rw [hreg]; exact hG1_eq _ _
              linarith
            have hs_sum := Finset.sum_le_sum (s := (Finset.univ : Finset Salt)) fun saltStar _ =>
              mul_le_mul_of_nonneg_left (hstep_s saltStar) (ENNReal.toReal_nonneg (a := flat Salt saltStar))
            rw [sum_add_const_left _ sum_flat_toReal] at hs_sum
            exact hs_sum
          have hm_sum := Finset.sum_le_sum (s := (Finset.univ : Finset M)) fun μStar _ =>
            mul_le_mul_of_nonneg_left (hstep_m μStar) (ENNReal.toReal_nonneg (a := flat M μStar))
          rw [sum_add_const_left _ sum_flat_toReal] at hm_sum
          exact hm_sum
        have hb_sum := Finset.sum_le_sum (s := (Finset.univ : Finset Bool)) fun b _ =>
          mul_le_mul_of_nonneg_left (hstep_b b) (ENNReal.toReal_nonneg (a := PKE.coin b))
        rw [sum_add_const_left _ (sum_pmf_toReal PKE.coin)] at hb_sum
        exact hb_sum
    -- Now average `hsStep` over `(s₀, s₁)`!
    -- Notice: `Pr[s₀ = s₁] = 1 / |K|`, and `Pr_{s₀, s₁}[∃ x ∈ fl, x.2.2 = s₀ ∨ x.2.2 = s₁] ≤ 2 qF / |K|`!
    have hs_total :
        (∑ s₀ : K, (flat K s₀).toReal *
          |win ((flat K).bind fun s₁ => PKE.coin.bind fun b => (flat M).bind fun μStar =>
              (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
           win ((flat K).bind fun _s₁ => PKE.coin.bind fun b => (flat M).bind fun μStar =>
              (flat Salt).bind fun saltStar => (flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁)|) ≤
        (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
        (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
        (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
        win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat R).bind fun rStar =>
          (flat Salt).bind fun saltStar => (flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
          (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
          (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
            let pkB := if b then k₁.1 else k₀.1
            let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
            (simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
              (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1))) := by
      have h1 : (∑ s₀ : K, (flat K s₀).toReal * _) ≤
          ∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal *
            |win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
                (flat (PK → D)).bind fun G₁ => realAt k₀ k₁ s₀ s₁ b μStar saltStar G₁) -
             win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat Salt).bind fun saltStar =>
                (flat (PK → D)).bind fun G₁ => simAt k₀ k₁ b μStar saltStar G₁)| :=
        Finset.sum_le_sum fun s₀ _ => mul_le_mul_of_nonneg_left (win_diff_bind_le (flat K) _ _) ENNReal.toReal_nonneg
      refine h1.trans ?_
      have h2 := Finset.sum_le_sum (s := (Finset.univ : Finset K)) fun s₀ _ => mul_le_mul_of_nonneg_left
        (Finset.sum_le_sum (s := (Finset.univ : Finset K)) fun s₁ _ =>
          mul_le_mul_of_nonneg_left (hsStep s₀ s₁) (ENNReal.toReal_nonneg (a := flat K s₁)))
        (ENNReal.toReal_nonneg (a := flat K s₀))
      -- Bound `∑ s₀, ∑ s₁, (if s₀ = s₁ then 1 else 0) = 1 / |K|`!
      have hsEq : (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal * (if s₀ = s₁ then (1 : ℝ) else 0)) =
          1 / Fintype.card K := by
        have hinner (s₀ : K) : (∑ s₁ : K, (flat K s₁).toReal * (if s₀ = s₁ then (1 : ℝ) else 0)) = 1 / Fintype.card K := by
          rw [Finset.sum_eq_single s₀]
          · simp [flat, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast, one_div]
          · intro s₁ _ hs1; simp [hs1.symm]
          · intro h; exact absurd (Finset.mem_univ _) h
        simp_rw [hinner, ← Finset.sum_mul, sum_flat_toReal, one_mul]
      -- Bound `∑ s₀, ∑ s₁, Pr[∃ x ∈ fl, x.2.2 = s₀ ∨ x.2.2 = s₁] ≤ 2 qF / |K|` for every fixed trace `μ`!
      have hT3 (b : Bool) (μStar : M) (saltStar : Salt) (G₁ : PK → D) (rStar : R) (ssStar : SS)
          (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS) :
          let pkB := if b then k₁.1 else k₀.1
          let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
          let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
          (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal *
            (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal) ≤
          2 * (qF : ℝ) / Fintype.card K := by
        intro pkB ctStar μ
        have hsep (s₀ s₁ : K) :
            (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal ≤
            (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ then μ r else 0).toReal +
            (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₁ then μ r else 0).toReal := by
          have hm := trace_prob_mono μ
            (E₁ := fun r => ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁)
            (E₂ := fun r => (∃ x ∈ r.2.2.1, x.2.2 = s₀) ∨ (∃ x ∈ r.2.2.1, x.2.2 = s₁))
            (fun r ⟨x, hx, h⟩ => h.elim (fun h0 => Or.inl ⟨x, hx, h0⟩) (fun h1 => Or.inr ⟨x, hx, h1⟩))
          have hu := trace_prob_union μ (fun r => ∃ x ∈ r.2.2.1, x.2.2 = s₀) (fun r => ∃ x ∈ r.2.2.1, x.2.2 = s₁)
          convert hm.trans (by convert hu)
        have hone : (∑ s : K, (flat K s).toReal * (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0).toReal) ≤
            (qF : ℝ) / Fintype.card K := by
          have hcomm : (∑ s : K, (flat K s).toReal * (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0).toReal) =
              (∑' r, μ r * ∑ s : K, if ∃ x ∈ r.2.2.1, x.2.2 = s then flat K s else 0).toReal := by
            have hne (s : K) : (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0) ≠ ⊤ :=
              ne_top_of_le_ne_top ENNReal.one_ne_top ((ENNReal.tsum_le_tsum fun _ => by split_ifs <;> simp).trans_eq (PMF.tsum_coe μ))
            simp_rw [← ENNReal.toReal_mul]
            rw [← ENNReal.toReal_sum (fun s _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (hne s))]
            congr 1
            calc
              ∑ s : K, flat K s * ∑' r, (if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0)
                  = ∑ s : K, ∑' r, flat K s * (if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0) := by
                    apply Finset.sum_congr rfl; intro s _; exact ENNReal.tsum_mul_left.symm
              _ = ∑' r, ∑ s : K, flat K s * (if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0) := (ennreal_tsum_finset_sum Finset.univ _).symm
              _ = ∑' r, μ r * ∑ s : K, if ∃ x ∈ r.2.2.1, x.2.2 = s then flat K s else 0 := by
                    apply tsum_congr; intro r; rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro s _
                    split_ifs <;> ring
          rw [hcomm]
          have hle_enn : (∑' r, μ r * ∑ s : K, if ∃ x ∈ r.2.2.1, x.2.2 = s then flat K s else 0) ≤
              ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by
            calc
              _ ≤ ∑' r, μ r * ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by
                apply ENNReal.tsum_le_tsum; intro r
                by_cases hmem : r ∈ μ.support
                · apply mul_le_mul_left'
                  have hlen : r.2.2.1.length ≤ qF := by
                    have := simTrace_log_lengths P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar
                      (A k₀.1 k₁.1 ctStar ssStar) q₂ qF (hq₂ ..) (hqF ..) [] [] [] r hmem
                    simpa using this.2
                  have hr : (∑ s : K, if ∃ x ∈ r.2.2.1, x.2.2 = s then flat K s else 0).toReal ≤
                      (qF : ℝ) / Fintype.card K := by
                    rw [ENNReal.toReal_sum (fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                    have hsum : (∑ s : K, (if ∃ x ∈ r.2.2.1, x.2.2 = s then flat K s else 0).toReal) =
                        ∑ s : K, if ∃ x ∈ r.2.2.1, x.2.2 = s then (flat K s).toReal else 0 := by
                      apply Finset.sum_congr rfl; intro s _; split_ifs <;> simp
                    rw [hsum]
                    exact (flat_card_mem_le r.2.2.1 (fun x => x.2.2)).trans
                      (div_le_div_of_nonneg_right (Nat.cast_le.mpr hlen) (Nat.cast_nonneg _))
                  rw [← ENNReal.ofReal_toReal (ENNReal.sum_ne_top.mpr fun _ _ => by split_ifs <;> simp [PMF.apply_ne_top])]
                  exact ENNReal.ofReal_le_ofReal hr
                · have hz : μ r = 0 := (PMF.mem_support_iff ..).not.mp hmem |> not_not.mp
                  simp [hz]
              _ = (∑' r, μ r) * ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := ENNReal.tsum_mul_right
              _ = ENNReal.ofReal ((qF : ℝ) / Fintype.card K) := by rw [PMF.tsum_coe, one_mul]
          exact (ENNReal.toReal_mono ENNReal.ofReal_ne_top hle_enn).trans_eq (ENNReal.toReal_ofReal (by positivity))
        calc
          _ ≤ ∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal *
                ((∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ then μ r else 0).toReal +
                 (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₁ then μ r else 0).toReal) :=
            Finset.sum_le_sum fun s₀ _ => mul_le_mul_of_nonneg_left
              (Finset.sum_le_sum fun s₁ _ => mul_le_mul_of_nonneg_left (hsep s₀ s₁) ENNReal.toReal_nonneg) ENNReal.toReal_nonneg
          _ = 2 * ∑ s : K, (flat K s).toReal * (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s then μ r else 0).toReal := by
            simp only [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_flat_toReal, one_mul, ← Finset.mul_sum]; ring
          _ ≤ 2 * ((qF : ℝ) / Fintype.card K) := mul_le_mul_of_nonneg_left hone (by norm_num)
          _ = 2 * (qF : ℝ) / Fintype.card K := by ring
      -- Identify the `addrStar ∈ r.2.1` average with `win (...)`!
      have hT1_eq :
          (∑ b : Bool, (PKE.coin b).toReal *
           ∑ μStar : M, (flat M μStar).toReal *
           ∑ saltStar : Salt, (flat Salt saltStar).toReal *
           ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
           ∑ rStar : R, (flat R rStar).toReal *
           ∑ ssStar : SS, (flat SS ssStar).toReal *
           ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
           ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
           ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
             let pkB := if b then k₁.1 else k₀.1
             let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
             (∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then
               simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) =
          win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat R).bind fun rStar =>
            (flat Salt).bind fun saltStar => (flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
            (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
            (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              (simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
                (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1))) := by
        simp only [win_bind_real]
        apply Finset.sum_congr rfl; intro b _; congr 1
        apply Finset.sum_congr rfl; intro μStar _; congr 1
        -- Reorder `(saltStar, G₁, rStar, ssStar)` vs `(rStar, saltStar, ssStar, G₁)` on RHS!
        have hmap_win (G₁ : PK → D) (rStar : R) (saltStar : Salt) (ssStar : SS)
            (G₂ : D × M × Salt → R × K) (F : C × Salt × K → SS) (Hrej : Fin 2 × (C × Salt) → SS) :
            let pkB := if b then k₁.1 else k₀.1
            let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
            win ((simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
              (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1))) =
            (∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then
              simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal := by
          intro pkB ctStar; unfold win; rw [PMF.map_apply]
          congr 1; apply tsum_congr; intro r
          by_cases h : (G₁ pkB, μStar, saltStar) ∈ r.2.1 <;> simp [h]
        simp_rw [hmap_win]
        -- Swap `(saltStar, G₁, rStar, ssStar)` → `(rStar, saltStar, ssStar, G₁)` cleanly via `sum_comm_mul`!
        conv_lhs => arg 2; ext saltStar; rw [sum_comm_mul]
        rw [sum_comm_mul]
        apply Finset.sum_congr rfl; intro rStar _; congr 1
        apply Finset.sum_congr rfl; intro saltStar _; congr 1
        rw [sum_comm_mul]
      -- Combine `h2`, `hsEq`, `hT3`, and `hT1_eq`!
      refine h2.trans ?_
      have hsplit_inner : ∀ s₀ s₁ : K,
          (∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
              ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
               (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal)) =
          (∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              (∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then
                simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] [] r else 0).toReal) +
          (∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then
                simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
                  (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) [] [] [] r else 0).toReal) := by
        intro s₀ s₁
        have hlin : ∀ {α : Type} [Fintype α] (w f g : α → ℝ),
            (∑ a : α, w a * (f a + g a)) = (∑ a : α, w a * f a) + ∑ a : α, w a * g a := fun w f g => by
          simp_rw [mul_add, Finset.sum_add_distrib]
        simp_rw [hlin]
      have hK_expand : ∀ (C : ℝ) (f : K → K → ℝ),
          (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal *
            ((if s₀ = s₁ then (1 : ℝ) else 0) + C + f s₀ s₁)) =
          (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal * (if s₀ = s₁ then (1 : ℝ) else 0)) + C +
          ∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal * f s₀ s₁ := fun C f => by
        simp only [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_flat_toReal, one_mul]
      have hreg2 : ∀ s₀ s₁ : K,
          (if s₀ = s₁ then (1 : ℝ) else 0) +
          (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
          (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
          (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
          (∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              let μ := simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []
              ((∑' r, if (G₁ pkB, μStar, saltStar) ∈ r.2.1 then μ r else 0).toReal +
               (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then μ r else 0).toReal)) =
          (if s₀ = s₁ then (1 : ℝ) else 0) +
          ((if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) +
           (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K +
           (q₂ : ℝ) * wf0 + (q₂ : ℝ) * wf1 + (qD : ℝ) * epsSpread +
           win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat R).bind fun rStar =>
            (flat Salt).bind fun saltStar => (flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
            (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
            (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
              let pkB := if b then k₁.1 else k₀.1
              let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
              (simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
                (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)))) +
          (∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then
                simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
                  (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) [] [] [] r else 0).toReal) := by
        intro s₀ s₁; rw [hsplit_inner s₀ s₁, hT1_eq]; ring
      have hreg2_sum := Finset.sum_congr (s₁ := (Finset.univ : Finset K)) rfl fun s₀ _ =>
        congrArg ((flat K s₀).toReal * ·) (Finset.sum_congr (s₁ := (Finset.univ : Finset K)) rfl fun s₁ _ =>
          congrArg ((flat K s₁).toReal * ·) (hreg2 s₀ s₁))
      rw [hreg2_sum, hK_expand]
      -- Swap `s₀, s₁` inside the `T3` sum and apply `hT3`!
      have hT3_total :
          (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal *
            ∑ b : Bool, (PKE.coin b).toReal * ∑ μStar : M, (flat M μStar).toReal *
            ∑ saltStar : Salt, (flat Salt saltStar).toReal * ∑ G₁ : PK → D, (flat (PK → D) G₁).toReal *
            ∑ rStar : R, (flat R rStar).toReal * ∑ ssStar : SS, (flat SS ssStar).toReal *
            ∑ G₂ : D × M × Salt → R × K, (flat (D × M × Salt → R × K) G₂).toReal *
            ∑ F : C × Salt × K → SS, (flat (C × Salt × K → SS) F).toReal *
            ∑ Hrej : Fin 2 × (C × Salt) → SS, (flat (Fin 2 × (C × Salt) → SS) Hrej).toReal *
              (∑' r, if ∃ x ∈ r.2.2.1, x.2.2 = s₀ ∨ x.2.2 = s₁ then
                simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
                  (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) [] [] [] r else 0).toReal) ≤
          2 * (qF : ℝ) / Fintype.card K := by
        -- Pull `(b, μ*, salt*, G₁, r*, ss*, G₂, F, Hrej)` outside `(s₀, s₁)`!
        let fT3 (s₀ s₁ : K) (x : Bool × M × Salt × (PK → D) × R × SS × (D × M × Salt → R × K) × (C × Salt × K → SS) × (Fin 2 × (C × Salt) → SS)) : ℝ :=
          let ⟨b, μStar, saltStar, G₁, rStar, ssStar, G₂, F, Hrej⟩ := x
          (∑' r, if ∃ e ∈ r.2.2.1, e.2.2 = s₀ ∨ e.2.2 = s₁ then
            simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar)
              (A k₀.1 k₁.1 (P.encrypt (if b then k₁.1 else k₀.1) μStar rStar, saltStar) ssStar) [] [] [] r else 0).toReal
        have hswap_gen : ∀ {α : Type} [Fintype α] (w : α → ℝ) (g : K → K → α → ℝ),
            (∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal * ∑ a : α, w a * g s₀ s₁ a) =
            ∑ a : α, w a * ∑ s₀ : K, (flat K s₀).toReal * ∑ s₁ : K, (flat K s₁).toReal * g s₀ s₁ a := by
          intro α _ w g
          simp_rw [Finset.mul_sum]
          conv_lhs => arg 2; ext s₀; rw [Finset.sum_comm]
          rw [Finset.sum_comm]
          apply Finset.sum_congr rfl; intro a _
          apply Finset.sum_congr rfl; intro s₀ _
          apply Finset.sum_congr rfl; intro s₁ _; ring
        -- Rewrite the nested 9-fold sum cleanly using `hswap_gen` recursively!
        rw [hswap_gen]; refine (Finset.sum_le_sum fun b _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_pmf_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun μStar _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun saltStar _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun G₁ _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun rStar _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun ssStar _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun G₂ _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun F _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        rw [hswap_gen]; refine (Finset.sum_le_sum fun Hrej _ => mul_le_mul_of_nonneg_left ?_ ENNReal.toReal_nonneg).trans (by rw [← Finset.sum_mul, sum_flat_toReal, one_mul])
        exact hT3 b μStar saltStar G₁ rStar ssStar G₂ F Hrej
      have harith : (1 : ℝ) / Fintype.card K + (2 + (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K + 2 * (qF : ℝ) / Fintype.card K =
          (3 + 3 * (qF : ℝ) + 2 * (q₂ : ℝ)) / Fintype.card K := by ring
      linarith
    exact hs_total
  -- Finally average `hper_k01` over `k₀, k₁ ← keygen`!
  have hk0_step (k₀ : PK × SK) :=
    (win_diff_bind_le keygen _ _).trans (Finset.sum_le_sum fun k₁ _ => mul_le_mul_of_nonneg_left (hper_k01 k₀ k₁) ENNReal.toReal_nonneg)
  have hfinal := Finset.sum_le_sum (s := (Finset.univ : Finset (PK × SK))) fun k₀ _ =>
    mul_le_mul_of_nonneg_left (hk0_step k₀) (ENNReal.toReal_nonneg (a := keygen k₀))
  simp only [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_pmf_toReal, one_mul] at hfinal
  -- Bound each of the 4 keygen-averaged pieces:
  -- 1. `if k₀.1 = k₁.1 then 1 else 1/|D|` ≤ `pkColl + 1/|D|`
  have hpk_avg :
      (∑ k₀ : PK × SK, (keygen k₀).toReal * ∑ k₁ : PK × SK, (keygen k₁).toReal *
        (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D)) ≤ pkColl + 1 / Fintype.card D := by
    have hpt (k₀ k₁ : PK × SK) :
        (if k₀.1 = k₁.1 then (1 : ℝ) else 1 / Fintype.card D) ≤ (if k₀.1 = k₁.1 then (1 : ℝ) else 0) + 1 / Fintype.card D := by
      by_cases h : k₀.1 = k₁.1
      · rw [if_pos h, if_pos h]; exact le_add_of_nonneg_right (by positivity)
      · simp [h]
    calc
      _ ≤ ∑ k₀ : PK × SK, (keygen k₀).toReal * ∑ k₁ : PK × SK, (keygen k₁).toReal *
            ((if k₀.1 = k₁.1 then (1 : ℝ) else 0) + 1 / Fintype.card D) :=
        Finset.sum_le_sum fun k₀ _ => mul_le_mul_of_nonneg_left
          (Finset.sum_le_sum fun k₁ _ => mul_le_mul_of_nonneg_left (hpt k₀ k₁) ENNReal.toReal_nonneg) ENNReal.toReal_nonneg
      _ = (∑ k₀ : PK × SK, (keygen k₀).toReal * ∑ k₁ : PK × SK, if k₀.1 = k₁.1 then (keygen k₁).toReal else 0) + 1 / Fintype.card D := by
        simp only [mul_add, Finset.sum_add_distrib, ← Finset.sum_mul, sum_pmf_toReal, one_mul, mul_ite, mul_one, mul_zero]
      _ ≤ pkColl + 1 / Fintype.card D := add_le_add_left hpkColl _
  -- 2. `q₂ * wf0` + `q₂ * wf1` averages to `≤ 2 * q₂ * delta1`
  have hwf0_avg :
      (∑ k₀ : PK × SK, (keygen k₀).toReal * ((q₂ : ℝ) *
        Finset.univ.sup' Finset.univ_nonempty fun m : M =>
          ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0)) ≤
      (q₂ : ℝ) * delta1 := by
    have h1 : (∑ k₀ : PK × SK, (keygen k₀).toReal * ((q₂ : ℝ) *
        Finset.univ.sup' Finset.univ_nonempty fun m : M =>
          ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0)) =
        (q₂ : ℝ) * ∑ k₀ : PK × SK, (keygen k₀).toReal *
          Finset.univ.sup' Finset.univ_nonempty fun m : M =>
            ∑ r : R, if P.decrypt k₀.2 (P.encrypt k₀.1 m r) ≠ m then (flat R r).toReal else 0 := by
      rw [Finset.mul_sum]; apply Finset.sum_congr rfl; intro k₀ _; ring
    rw [h1]; exact mul_le_mul_of_nonneg_left hDelta (Nat.cast_nonneg _)
  have hwf1_avg :
      (∑ k₀ : PK × SK, (keygen k₀).toReal * ∑ k₁ : PK × SK, (keygen k₁).toReal * ((q₂ : ℝ) *
        Finset.univ.sup' Finset.univ_nonempty fun m : M =>
          ∑ r : R, if P.decrypt k₁.2 (P.encrypt k₁.1 m r) ≠ m then (flat R r).toReal else 0)) ≤
      (q₂ : ℝ) * delta1 := by
    simp only [← Finset.sum_mul, sum_pmf_toReal, one_mul]
    exact hwf0_avg
  -- 3. `win (...)` averaged over `(k₀, k₁)` is literally `win (indChalDetect P keygen A m₀ true)`!
  have hind_eq :
      (∑ k₀ : PK × SK, (keygen k₀).toReal * ∑ k₁ : PK × SK, (keygen k₁).toReal *
        win (PKE.coin.bind fun b => (flat M).bind fun μStar => (flat R).bind fun rStar =>
          (flat Salt).bind fun saltStar => (flat SS).bind fun ssStar => (flat (PK → D)).bind fun G₁ =>
          (flat (D × M × Salt → R × K)).bind fun G₂ => (flat (C × Salt × K → SS)).bind fun F =>
          (flat (Fin 2 × (C × Salt) → SS)).bind fun Hrej =>
            let pkB := if b then k₁.1 else k₀.1
            let ctStar : C × Salt := (P.encrypt pkB μStar rStar, saltStar)
            (simTrace P G₁ G₂ F Hrej k₀.1 k₁.1 ctStar (A k₀.1 k₁.1 ctStar ssStar) [] [] []).map
              (fun r => decide ((G₁ pkB, μStar, saltStar) ∈ r.2.1)))) =
      win (indChalDetect P keygen A m₀ true) := by
    unfold indChalDetect
    rw [win_bind_real]
    apply Finset.sum_congr rfl; intro k₀ _; congr 1
    rw [win_bind_real]
    apply Finset.sum_congr rfl; intro k₁ _; congr 1
  have hind_bd : win (indChalDetect P keygen A m₀ true) ≤
      indChalAdv P keygen A m₀ + (q₂ : ℝ) / Fintype.card M := by
    have hf := indChalDetect_false_le P keygen A m₀ q₂ qF hq₂ hqF
    have ha : win (indChalDetect P keygen A m₀ true) - win (indChalDetect P keygen A m₀ false) ≤
        indChalAdv P keygen A m₀ := le_abs_self _
    linarith
  linarith

end KEMAnoCCA

end
end Frodo.Security.Section73.Anonymity
