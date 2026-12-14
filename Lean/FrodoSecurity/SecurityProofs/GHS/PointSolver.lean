import SecurityProofs.GHS.PointLaw
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UQueryExtraction

/-! A point-query OW solver reads one coin per registered user. It fills
the other coordinates from a single independent private table, shared
across all queries. This bounds public queries in the finite game. The
cost of sampling the private table is outside this accounting. -/

namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec USimulation STCoinReplace UChallenge
open scoped Classical
noncomputable section

section
open DeferredSampling

variable {PK M S R : Type} {u : ℕ} [DecidableEq PK]

/-- Use the original oracle for registered keys and an independent table
for all other public keys. Repeated keys select the same coordinate. -/
def mix (pub : Fin u → PK) (g f : M × S → PK → R) : M × S → PK → R :=
  fun ms p => if p ∈ List.ofFn pub then g ms p else f ms p

/-- Exchanging all coordinates outside the public-key list is an involution
on pairs of tables, so the resulting first table is uniform. -/
theorem mix_mean [Fintype PK] [Fintype M] [Fintype S] [Fintype R]
    [DecidableEq M] [DecidableEq S] [Nonempty R]
    (pub : Fin u → PK) (test : (M × S → PK → R) → ℝ) :
    mean (fun g => mean (fun f => test (mix pub g f))) = mean test := by
  let Table := M × S → PK → R
  let exchange := fun z : Table × Table => (mix pub z.1 z.2, mix pub z.2 z.1)
  have twice : Function.Involutive exchange := by
    intro z
    apply Prod.ext <;> funext ms p <;> by_cases hp : p ∈ List.ofFn pub <;>
      simp only [exchange, mix, hp, ite_true, ite_false]
  let e : Equiv.Perm (Table × Table) := ⟨exchange, exchange, twice, twice⟩
  let score := fun z : Table × Table => test z.1
  calc
    _ = mean (fun z => score (e z)) := (mean_prod _).symm
    _ = mean score := by unfold mean; rw [Equiv.sum_comp e]
    _ = mean test := by rw [mean_prod]; simp [score]

end

abbrev RowAttack (u : ℕ) (PK M S C R : Type) :=
  (Fin u → PK) → OracleComp (Full u M S (PK × C) (PK → R)) (Fin u × M)

variable {PK SK C M S R α β : Type} {u cap : ℕ} [DecidableEq PK]

def draw (d : ProbComp β) (k : β → OracleComp (Source u PK M S C R) α) :
    OracleComp (Source u PK M S C R) α :=
  d.construct' k (fun n t _ next =>
    OracleComp.lift (query (spec := Source u PK M S C R) (.inl (.inl n)) t) >>= next) failure

omit [DecidableEq PK] in
theorem draw_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (free : ∀ n, w (.inl (.inl n)) = 0) (d : ProbComp β)
    (k : β → OracleComp (Source u PK M S C R) α) (q : ℕ) (hk : ∀ y, Within w (k y) q) :
    Within w (draw d k) q := by
  induction d using OracleComp.inductionOn with
  | pure y => exact hk y
  | failure => trivial
  | query_bind n t a ih =>
    refine ⟨?_, fun y => ?_⟩
    · exact (free n).le.trans (Nat.zero_le _)
    · rw [free, Nat.sub_zero]
      exact ih y

/-- Request each listed public-key coordinate and pass the assembled
coin row to the continuation. -/
private def fetch (ms : M × S) (k : (PK → R) → OracleComp (Source u PK M S C R) α) :
    List PK → (PK → R) → OracleComp (Source u PK M S C R) α
  | [], row => k row
  | pk :: rest, row => do
      let v ← OracleComp.lift (query (spec := Source u PK M S C R)
        (.inl (.inr ())) ((pk, ms.1), ms.2))
      fetch ms k rest (Function.update row pk v)

private def points (pub : Fin u → PK) (f : M × S → PK → R)
    (a : OracleComp (Full u M S (PK × C) (PK → R)) α) :
    OracleComp (Source u PK M S C R) α :=
  a.construct' pure (fun i x _ next => match i, x, next with
    | .inl (.inl n), t, k =>
        OracleComp.lift (query (spec := Source u PK M S C R) (.inl (.inl n)) t) >>= k
    | .inl (.inr ()), ms, k =>
        fetch ms k (List.ofFn pub) (f ms)
    | .inr (.inl ()), j, k => do
        let (c,s) ← OracleComp.lift (query (spec := Source u PK M S C R) (.inr (.inl ())) j)
        k ((pub j,c),s)
    | .inr (.inr ()), (j,m,(pk,c),s), k =>
        if pk = pub j then
          OracleComp.lift (query (spec := Source u PK M S C R) (.inr (.inr ())) (j,m,c,s)) >>= k
        else k false) failure

private theorem fetch_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (ms : M × S) (k : (PK → R) → OracleComp (Source u PK M S C R) α)
    (keys : List PK) (row : PK → R) (n : ℕ) (hk : ∀ rs, Within w (k rs) n) :
    Within w (fetch ms k keys row) (keys.length * w (.inl (.inr ())) + n) := by
  induction keys generalizing row with
  | nil => simpa [fetch] using hk row
  | cons pk keys ih =>
    rw [fetch, List.length_cons, Nat.succ_mul]
    refine ⟨by omega, fun y => ?_⟩
    exact (ih (Function.update row pk y)).mono (by omega)

private theorem points_pco (pub : Fin u → PK) (f : M × S → PK → R)
    (a : OracleComp (Full u M S (PK × C) (PK → R)) α)
    (q : ℕ) (h : Within pcoCost a q) : Within pcoCost (points pub f a) q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := h
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · exact ⟨hq, fun y => ih y _ (hk y)⟩
    · apply Within.mono (fetch_budget pcoCost x (fun y => points pub f (k y))
        (List.ofFn pub) (f x) q (fun y => ih y q (hk y)))
      simp [pcoCost]
    · exact ⟨hq, fun y => ih ((pub x, y.1), y.2) _ (hk _)⟩
    · rcases x with ⟨j,m,⟨pk,c⟩,s⟩
      change Within pcoCost (if pk = pub j then _ >>= _ else points pub f (k false)) q
      split
      · exact ⟨hq, fun y => ih y _ (hk y)⟩
      · exact (ih false _ (hk false)).mono (Nat.sub_le _ _)

private theorem points_g (pub : Fin u → PK) (f : M × S → PK → R)
    (a : OracleComp (Full u M S (PK × C) (PK → R)) α)
    (q : ℕ) (h : Within STEventTrace.hashCost a q) :
    Within STEventTrace.hashCost (points pub f a) (u * q) := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := h
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _, fun y => ih y q (hk y)⟩
    · change 1 ≤ q at hq
      apply Within.mono (fetch_budget STEventTrace.hashCost x (fun y => points pub f (k y))
        (List.ofFn pub) (f x) (u * (q-1))
        (fun y => ih y _ (hk y)))
      simp only [List.length_ofFn, STEventTrace.hashCost, ← Nat.mul_add]
      exact Nat.mul_le_mul_left _ (by omega)
    · exact ⟨Nat.zero_le _, fun y => ih ((pub x, y.1), y.2) q (hk _)⟩
    · rcases x with ⟨j,m,⟨pk,c⟩,s⟩
      change Within STEventTrace.hashCost
        (if pk = pub j then _ >>= _ else points pub f (k false)) _
      split
      · exact ⟨Nat.zero_le _, fun y => ih y q (hk y)⟩
      · exact ih false q (hk false)

section Solver
variable [Fintype PK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq M] [DecidableEq S] [Nonempty R]

/-- Draw the missing coordinates once, so repeated reads agree. -/
def pointSolver (B : RowAttack u PK M S C R) : Attack u PK M S C R :=
  fun pub => draw (Games.uniform (M × S → PK → R)) fun f => points pub f (B pub)

/-- One plaintext check in the row game needs at most one point-game check.
A malformed internal public-key tag is rejected locally. -/
theorem pointSolver_pco (B : RowAttack u PK M S C R) (pub : Fin u → PK)
    (q : ℕ) (h : Within pcoCost (B pub) q) :
    Within pcoCost (pointSolver B pub) q :=
  draw_budget _ (fun _ => rfl) _ _ _ (fun f => points_pco pub f _ q h)

/-- Each row read needs at most one public read per user. -/
theorem pointSolver_g (B : RowAttack u PK M S C R) (pub : Fin u → PK)
    (q : ℕ) (h : Within STEventTrace.hashCost (B pub) q) :
    Within STEventTrace.hashCost (pointSolver B pub) (u * q) :=
  draw_budget _ (fun _ => rfl) _ _ _ (fun f => points_g pub f _ q h)

end Solver

private theorem mix_user (pub : Fin u → PK) (g f : M × S → PK → R) (ms : M × S) (j : Fin u) :
    mix pub g f ms (pub j) = g ms (pub j) :=
  ite_eq_left (List.mem_ofFn.mpr ⟨j, rfl⟩)

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [DecidableEq M] [DecidableEq C]

theorem draw_fixed (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (h : Hist u cap M) (g : M × S → PK → R) (d : ProbComp β)
    (k : β → OracleComp (Source u PK M S C R) (Fin u × M)) :
    fixed g (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) (draw d k)) h) =
    (d >>= fun y => fixed g (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) (k y)) h)) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n t a ih =>
    cases t
    change fixed g (coin n () >>= _) =
      ((OracleComp.lift (query (spec := unifSpec) n ()) >>= a) >>= _)
    rw [MixedROM.fixed_coin, bind_assoc]
    congr 1
    exact funext ih

private theorem fetch_fixed (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (h : Hist u cap M) (g : M × S → PK → R) (ms : M × S)
    (k : (PK → R) → OracleComp (Source u PK M S C R) (Fin u × M))
    (keys : List PK) (row target : PK → R)
    (registered : ∀ p, p ∈ keys → g ms p = target p)
    (ready : ∀ p, p ∉ keys → row p = target p) :
    fixed g (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) (fetch ms k keys row)) h) =
    fixed g (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) (k target)) h) := by
  induction keys generalizing row with
  | nil =>
    have eq : row = target := funext fun p => ready p (by simp)
    rw [fetch,eq]
  | cons pk rest ih =>
    rw [fetch]
    change fixed g (read ms >>= _) = _
    rw [MixedROM.fixed_read]
    apply ih (Function.update row pk (g ms pk))
    · exact fun p hp => registered p (List.mem_cons_of_mem _ hp)
    intro p hp
    by_cases e : p = pk
    · subst p
      rw [Function.update_self]
      exact registered pk (by simp)
    · rw [Function.update_of_ne e]
      exact ready p (by simp [e,hp])

private theorem points_fixed (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (h : Hist u cap M) (g f : M × S → PK → R)
    (a : OracleComp (Full u M S (PK × C) (PK → R)) (Fin u × M)) :
    fixed (mix (fun j => (ks j).1) g f) (STSecret.play (tagged P) true ks a h) =
    fixed g (STSecret.play (tagged P) true ks
      (encodeAt (fun j => (ks j).1) (points (fun j => (ks j).1) f a)) h) := by
  induction a using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · cases x
      change fixed _ (coin n () >>= _) = fixed g (coin n () >>= _)
      rw [MixedROM.fixed_coin,MixedROM.fixed_coin]
      congr 1; funext y; exact ih y h
    · change fixed _ (read x >>= _) = _
      rw [MixedROM.fixed_read]
      let pub := fun j => (ks j).1
      exact (ih _ h).trans (fetch_fixed P ks h g x
        (fun rs => points pub f (k rs)) (List.ofFn pub) (f x) (mix pub g f x)
        (fun p hp => (ite_eq_left hp).symm) (fun p hp => (ite_eq_right hp).symm)).symm
    · change fixed _ (if w : (h.entries x).length < cap then _ else failure) =
        fixed g (if w : (h.entries x).length < cap then _ else failure)
      by_cases room : (h.entries x).length < cap
      · rw [dite_eq_left room, dite_eq_left room]
        change fixed _ (liftM (Games.uniform M) >>= _) = fixed _ (liftM (Games.uniform M) >>= _)
        rw [UQueryExtraction.fixed_draw, UQueryExtraction.fixed_draw]
        congr 1; funext m
        change fixed _ (liftM (Games.uniform S) >>= _) = fixed _ (liftM (Games.uniform S) >>= _)
        rw [UQueryExtraction.fixed_draw, UQueryExtraction.fixed_draw]
        congr 1; funext s
        change fixed _ (read (m,s) >>= _) = fixed _ (read (m,s) >>= _)
        rw [MixedROM.fixed_read, MixedROM.fixed_read]
        simp only [tagged, STU.Base.enc, STU.Base.dec, mix_user]
        exact ih _ _
      · simp [room, fixed]
    · rcases x with ⟨j,m,⟨pk,c⟩,s⟩
      change fixed _ (read (m,s) >>= _) =
        fixed g (STSecret.play _ _ _ (encodeAt _
          (if pk = (ks j).1 then _ >>= _ else points _ f (k false))) h)
      by_cases eq : pk = (ks j).1
      · rw [ite_eq_left eq]
        subst pk
        change _ = fixed g (read (m,s) >>= _)
        rw [MixedROM.fixed_read, MixedROM.fixed_read]
        simp only [tagged, STU.Base.enc, STU.Base.dec, mix_user]
        exact ih _ h
      · rw [ite_eq_right eq, MixedROM.fixed_read]
        simp only [tagged, STU.Base.enc, STU.Base.dec, Prod.mk.injEq, eq, false_and, decide_false, Bool.false_and]
        exact ih false h

private theorem keys_first {X Y : Type} [Fintype X] [Nonempty X] (d : ProbComp Y)
    (k : X → Y → ProbComp Bool) :
    DeferredSampling.mean (fun g => (probOutput (d >>= k g) true).toReal) =
      (probOutput (d >>= fun y => Games.uniform X >>= fun g => k g y) true).toReal := by
  rw [← UCCAAverage.uniform_mass (fun g => d >>= k g) true, STChance.output_comm]

variable [Fintype PK] [Fintype R] [Nonempty R] [DecidableEq S]

/-- Condition on the key tuple. The public and private tables agree with
one uniform table after exchanging their off-list coordinates. -/
theorem pointSolver_law [SelectableType (PK → R)]
    (P : STU.Base PK SK C M R) (cap : ℕ) (B : RowAttack u PK M S C R) :
    searchAdvantage (runROM (STSecret.game (tagged P) true u cap B)) =
    searchAdvantage (runROM (STSecret.game (tagged P) true u cap (encode (pointSolver B)))) := by
  unfold searchAdvantage
  refine (MixedROM.runROM_as_mean (STSecret.game (tagged P) true u cap B) true).trans
    (Eq.trans ?_ (MixedROM.runROM_as_mean
      (STSecret.game (tagged P) true u cap (encode (pointSolver B))) true).symm)
  simp only [STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw]
  rw [keys_first, keys_first]
  apply congrArg ENNReal.toReal
  rw [probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
  apply tsum_congr
  intro ks
  apply congrArg (_ * ·)
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  simp only [encode, pointSolver, draw_fixed, ← points_fixed, UCCAAverage.uniform_mass]
  exact (mix_mean (fun j => (ks j).1) (fun g => (probOutput
    (fixed g (STSecret.play (tagged P) true ks (B (fun j => (ks j).1))
      (Hist.empty : Hist u cap M))) true).toReal)).symm

/-- The ordinary point-query OW-PCA solver achieves the row solver's exact
success probability, with the same users and per-user challenge limit. -/
theorem pointSolver_ow [SelectableType R] [SelectableType (PK → R)]
    (P : STU.Base PK SK C M R) (cap : ℕ) (B : RowAttack u PK M S C R) :
    searchAdvantage (runROM (STSecret.game (tagged P) true u cap B)) =
      searchAdvantage (runROM (Games.owPCA (st P) u cap (pointSolver B))) :=
  (pointSolver_law P cap B).trans (game_law P cap (pointSolver B)).symm

end
end Frodo.Security.GHS.Theorem7
