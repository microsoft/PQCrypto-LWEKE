import SecurityProofs.Figure5.SimReveal

/-! A public implementation of the postchallenge observer (including a
transcript-based decapsulator) gives a single ordinary list-testing IND-CPA
adversary. The base challenger supplies no oracle or secret key. -/
namespace Frodo.Security.Figure5SimReveal
open OracleComp OracleSpec Games Figure5Public Figure5Split Figure5Reveal USimulation DeferredSampling
open Figure5DecapGuessCCA (setup)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1100000
variable {PK SK C S M Z D R K SS X Y : Type}
abbrev After (PK C S Z D R K SS : Type) := PK → Z → D → (C×S) → SS → Prog D R K SS Bool
variable [Fintype M] [Nonempty M] [DecidableEq M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)]

def exposed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (A : After PK C S Z D R K SS)
    (pk : PK) (fb : Z) (m : M) (s : S) : Prog D R K SS Bool := do
  let d ← hquery .G₁ (w.pk pk)
  let (r,_) ← hquery .G₂ (addr w m s d)
  let z ← liftM (Games.uniform SS)
  Figure5SimReveal.watch (addr w m s d) (A pk fb d (P.encrypt pk m r,s) z)

def game (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (A : After PK C S Z D R K SS) :
    ProbComp Bool := do
  let (keys,fb,m,s) ← Figure5DecapGuessCCA.setup P S Z
  runROM (exposed P w A keys.1 fb m s)

/-- Base challenge ciphertext is used verbatim. The reduction samples its
own public salt, digest, fallback and displayed session key. -/
def list (w : Wire PK C M S D K Z) (decode : Bits → Option M) (A : After PK C S Z D R K SS)
    (pk : PK) (c : C) : ProbComp (List M) := do
  let fb ← Games.uniform Z
  let s ← Games.uniform S
  let d ← $ᵗ D
  let z ← Games.uniform SS
  let xs ← record (A pk fb d (c,s) z) ((∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d) []
  pure (xs.filterMap (parse w decode d s))

private theorem close_coins (c : Cache D R K SS) (p : ProbComp X) (k : X → Prog D R K SS Y) :
    JointROM.close c ((liftM p) >>= k) = (p >>= fun x => JointROM.close c (k x)) := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp [JointROM.close,StateT.run'_eq,StateT.run_failure']
  | query_bind n t f ih =>
    simp only [monadLift_bind,bind_assoc]
    change JointROM.close c ((liftM (query (spec:=PublicOracles (H D R K SS)) (.inl n) t) : Prog D R K SS _) >>=
      fun y => (liftM (f y) : Prog D R K SS X) >>= k) = _
    rw [JointROM.private_step c n t]
    exact congrArg _ (funext ih)

private theorem fixed_hit (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (pk : PK) (d : D) (rk : R×K) (m : M) (s : S)
    (p : Prog D R K SS X) (q : ℕ) (budget : Within Figure5SimReveal.cost p q) :
    probOutput (JointROM.close (initial (w.pk pk) (addr w m s d) d rk) (Figure5SimReveal.watch (addr w m s d) p)) true ≤
      probOutput (record p ((∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d) [] >>= fun xs =>
        pure (decide (m ∈ (xs.filterMap (parse w decode d s)).take q))) true := by
  apply (seeded_capture _ _ _ _ _).trans
  simp only [probEvent_eq_tsum_ite,probOutput_bind_eq_tsum]
  apply ENNReal.tsum_le_tsum; intro ys
  by_cases hit : addr w m s d ∈ ys
  · rw [if_pos hit]
    by_cases hs : ys ∈ (record p ((∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d) []).support
    · have len : ys.length ≤ q := by simpa using record_length p _ [] q budget ys hs
      have len' := (List.length_filterMap_le (parse w decode d s) ys).trans len
      have hm : m ∈ ys.filterMap (parse w decode d s) := List.mem_filterMap.mpr
        ⟨addr w m s d,hit,parse_addr w decode left d m s⟩
      simp [List.take_of_length_le len',hm]
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp hs]
  · simp [hit]

private def point (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (A : After PK C S Z D R K SS) (q : ℕ) (pk : PK) (m : M) (fb : Z) (s : S) (d : D) (r : R) : ℝ :=
  Pr (Games.uniform SS >>= fun z =>
    record (A pk fb d (P.encrypt pk m r,s) z) ((∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d) [] >>= fun xs =>
      pure (decide (m ∈ (xs.filterMap (parse w decode d s)).take q)))

private theorem given (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (A : After PK C S Z D R K SS) (q : ℕ)
    (budget : ∀ pk fb d ct z, Within Figure5SimReveal.cost (A pk fb d ct z) q)
    (pk : PK) (fb : Z) (m : M) (s : S) : Pr (runROM (exposed P w A pk fb m s)) ≤
      mean (fun d => mean (point P w decode A q pk m fb s d)) := by
  let a := addr w m s
  change Pr (JointROM.close ∅ (OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) (.inr .G₁) (w.pk pk)) >>= _)) ≤ _
  erw [JointROM.miss_step (H:=H D R K SS) ∅ .G₁ (w.pk pk) (by rfl)]
  rw [Pr,uniform_then]; apply mean_le; intro d
  let cache := (∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d
  change Pr (JointROM.close cache (OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) (.inr .G₂) (a d)) >>= _)) ≤ _
  erw [JointROM.miss_step (H:=H D R K SS) cache .G₂ (a d) (by simp [cache,QueryCache.cacheQuery,Function.update]; rfl)]
  change Pr (($ᵗ (R×K)) >>= fun v =>
    JointROM.close (initial (w.pk pk) (a d) d v) ((liftM (Games.uniform SS)) >>= fun z =>
      Figure5SimReveal.watch (a d) (A pk fb d (P.encrypt pk m v.1,s) z))) ≤ _
  simp only [close_coins]
  rw [Pr,fresh_pair_law (fun r k => Games.uniform SS >>= fun z =>
    JointROM.close (initial (w.pk pk) (a d) d (r,k)) (Figure5SimReveal.watch (a d) (A pk fb d (P.encrypt pk m r,s) z))) true,uniform_then]
  apply mean_le; intro r
  rw [uniform_then]
  apply (mean_le _ (fun _ : K => point P w decode A q pk m fb s d r) _).trans_eq (mean_const _)
  intro k; simp only [point,Pr,UCCAAverage.uniform_mass]
  exact mean_le _ _ fun z => ENNReal.toReal_mono probOutput_ne_top
    (fixed_hit w decode left pk d (r,k) m s _ q (budget _ _ _ _ _))

private theorem for_key (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (A : After PK C S Z D R K SS) (q : ℕ)
    (budget : ∀ pk fb d ct z, Within Figure5SimReveal.cost (A pk fb d ct z) q)
    (pk : PK) : Pr (Games.uniform Z >>= fun fb => Games.uniform M >>= fun m => Games.uniform S >>= fun s =>
      runROM (exposed P w A pk fb m s)) ≤
      Pr (Games.uniform M >>= fun m => ($ᵗ R) >>= fun r => list w decode A pk (P.encrypt pk m r) >>= fun ys =>
        pure (decide (m ∈ ys.take q))) := by
  simp only [Pr,UCCAAverage.uniform_mass]
  rw [mean_comm]; apply mean_le; intro m
  apply (mean_le _ _ (fun fb => mean_le _ _ (fun s => given P w decode left A q budget pk fb m s))).trans_eq
  rw [swap_four (fun fb s d r => point P w decode A q pk m fb s d r)]
  simp only [list,point,Pr,bind_assoc,pure_bind,uniform_then,UCCAAverage.uniform_mass]

theorem to_list (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (A : After PK C S Z D R K SS) (q : ℕ)
    (budget : ∀ pk fb d ct z, Within Figure5SimReveal.cost (A pk fb d ct z) q) :
    Pr (game P w A) ≤ searchAdvantage (Figure5RevealListIND.recover q P (list w decode A)) := by
  apply ENNReal.toReal_mono probOutput_ne_top
  simp only [game,Figure5DecapGuessCCA.setup,Figure5RevealListIND.recover,bind_assoc,pure_bind]
  rw [probOutput_bind_eq_tsum,probOutput_bind_eq_tsum]
  apply ENNReal.tsum_le_tsum
  rintro ⟨pk,sk⟩; apply mul_le_mul_left'
  exact (ENNReal.toReal_le_toReal probOutput_ne_top probOutput_ne_top).mp
    (for_key P w decode left A q budget pk)

theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (dummy : M) (A : After PK C S Z D R K SS) (q : ℕ)
    (budget : ∀ pk fb d ct z, Within Figure5SimReveal.cost (A pk fb d ct z) q) :
    Pr (game P w A) ≤
      indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (Figure5RevealListIND.adversary dummy q (list w decode A))))
        (Figure5RevealListIND.complete P total dummy q _) + (q:ℝ)/Fintype.card M :=
  (to_list P w decode left A q budget).trans (Figure5RevealListIND.to_indCPA P total dummy q _)

end
end Frodo.Security.Figure5SimReveal
