import SecurityProofs.Classical.Figure5.CoeffOneCCA

/-! Cached single-challenge decapsulation simulator. Re-encryption scans
memoize encryption expansion rows by seed across all decapsulation queries,
reducing the simulator's encryption-row budget from `e + d * g` to
`e + (if d = 0 then 0 else g)` while remaining observationally identical
under every fixed expansion table `T`. -/
namespace Frodo.Security.Figure5CoeffSimCached
open OracleSpec OracleComp Games AdaptiveNoise Figure5Profile USimulation SampleBudget
open Figure5CoeffSim (Rows decode freeze freeze_left freeze_right rowCost gCost fCost dCost Observer)
open Figure5Expansion (Table tableLaw primitives table4 seedMass exceptionBits)
open Figure5CoeffRecovery (ListProg recover rawSuccess)
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open scoped Classical
noncomputable section
set_option maxHeartbeats 1200000

abbrev Cache (p : Profile) := Seed p → Option (EncSlot p.n → ℤ)

def CacheValid (p : Profile) (T : NoiseTape.Tables p) (cache : Cache p) : Prop :=
  ∀ s noise, cache s = some noise → noise = T .enc s

def emptyCache (p : Profile) : Cache p := fun _ => none

theorem emptyCache_valid (p : Profile) (T : NoiseTape.Tables p) :
    CacheValid p T (emptyCache p) := fun _ _ h => by cases h

def missing (p : Profile) (rows : Rows p) (cache : Cache p) : ℕ :=
  (rows.filter fun r => (cache r.2.1).isNone).length

private theorem missing_update_le (p : Profile) (rows : Rows p) (cache : Cache p)
    (s : Seed p) (v : EncSlot p.n → ℤ) :
    missing p rows (Function.update cache s (some v)) ≤ missing p rows cache := by
  unfold missing
  induction rows with
  | nil => simp
  | cons r rs ih =>
    by_cases h : r.2.1 = s
    · subst h
      cases hc : cache r.2.1 <;> simp [List.filter, Function.update_self, hc] <;> omega
    · simp [List.filter, Function.update_of_ne h]
      cases (cache r.2.1).isNone <;> simp <;> omega

private theorem missing_update_lt (p : Profile) (rows : Rows p) (cache : Cache p)
    (s : Seed p) (v : EncSlot p.n → ℤ)
    (hmem : ∃ r ∈ rows, r.2.1 = s) (hnone : cache s = none) :
    missing p rows (Function.update cache s (some v)) + 1 ≤ missing p rows cache := by
  unfold missing
  induction rows with
  | nil => rcases hmem with ⟨_, hm, _⟩; simp at hm
  | cons r rs ih =>
    rcases hmem with ⟨r₀, hr₀, hs₀⟩
    rcases List.mem_cons.mp hr₀ with rfl | htail
    · subst hs₀
      have le := missing_update_le p rs cache r₀.2.1 v
      unfold missing at le
      simp [List.filter, Function.update_self, hnone]
      omega
    · have ih' := ih ⟨r₀, htail, hs₀⟩
      by_cases eq : r.2.1 = s
      · subst eq
        simp [List.filter, Function.update_self, hnone]
        omega
      · simp [List.filter, Function.update_of_ne eq]
        cases (cache r.2.1).isNone <;> simp <;> omega

def scanCached (p : Profile) (base : Primitives) (pk : Pub p) (d : Field p)
    (ct : Body p × Salt p) : Rows p → Cache p →
    OracleComp (Figure5CoeffSim.Target p) (Option (Field p × Field p) × Cache p)
  | [], cache => pure (none, cache)
  | row :: rs, cache =>
    match Figure5Reveal.parse (wire p) (decode p) d ct.2 row.1 with
    | none => scanCached p base pk d ct rs cache
    | some m =>
      if row.1 = Figure5Public.addr (wire p) m ct.2 d then
        match cache row.2.1 with
        | some noise =>
          if ct.1 = Figure5CoeffPKE.encAt p base pk m noise then pure (some (m, row.2.2), cache)
          else scanCached p base pk d ct rs cache
        | none => do
          let noise ← OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inr .enc) row.2.1)
          let cache' := Function.update cache row.2.1 (some noise)
          if ct.1 = Figure5CoeffPKE.encAt p base pk m noise then pure (some (m, row.2.2), cache')
          else scanCached p base pk d ct rs cache'
      else scanCached p base pk d ct rs cache

theorem fixed_scanCached (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (pk : Pub p) (d : Field p) (ct : Body p × Salt p) (rows : Rows p) (cache : Cache p)
    (hval : CacheValid p T cache) :
    ∃ cache', CacheValid p T cache' ∧
      freeze T (scanCached p base pk d ct rows cache) =
        pure (rows.findSome? (Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T)
          (wire p) (decode p) pk d ct), cache') := by
  induction rows generalizing cache with
  | nil => exact ⟨cache, hval, rfl⟩
  | cons row rs ih =>
    cases parsed : Figure5Reveal.parse (wire p) (decode p) d ct.2 row.1 with
    | none =>
      obtain ⟨c', hc', heq⟩ := ih cache hval
      refine ⟨c', hc', ?_⟩
      simpa [scanCached, Figure5SimDec.candidate, List.findSome?, parsed] using heq
    | some m =>
      by_cases addr : row.1 = Figure5Public.addr (wire p) m ct.2 d
      · have cand : Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T)
            (wire p) (decode p) pk d ct row =
            (if ct.1 = Figure5CoeffPKE.encAt p base pk m (T .enc row.2.1)
             then some (m, row.2.2) else none) := by
          unfold Figure5SimDec.candidate
          rw [parsed]
          change (if _ ∧ _ then _ else _) = _
          simp only [and_iff_right addr]
          rfl
        cases hc : cache row.2.1 with
        | some noise =>
          have hn : noise = T .enc row.2.1 := hval row.2.1 noise hc
          subst hn
          by_cases hit : ct.1 = Figure5CoeffPKE.encAt p base pk m (T .enc row.2.1)
          · refine ⟨cache, hval, ?_⟩
            rw [scanCached, parsed]; dsimp only
            rw [if_pos addr, hc]; dsimp only
            rw [if_pos hit, List.findSome?, cand, if_pos hit]
            rfl
          · obtain ⟨c', hc', heq⟩ := ih cache hval
            refine ⟨c', hc', ?_⟩
            rw [scanCached, parsed]; dsimp only
            rw [if_pos addr, hc]; dsimp only
            rw [if_neg hit, List.findSome?, cand, if_neg hit]
            exact heq
        | none =>
          let cache' := Function.update cache row.2.1 (some (T .enc row.2.1))
          have hval' : CacheValid p T cache' := by
            intro s v hsv
            by_cases hs : s = row.2.1
            · subst hs; simp [cache', Function.update_self] at hsv; exact hsv.symm
            · simp [cache', Function.update_of_ne hs] at hsv; exact hval s v hsv
          by_cases hit : ct.1 = Figure5CoeffPKE.encAt p base pk m (T .enc row.2.1)
          · refine ⟨cache', hval', ?_⟩
            rw [scanCached, parsed]; dsimp only
            rw [if_pos addr, hc]; dsimp only
            rw [freeze_right, if_pos hit, List.findSome?, cand, if_pos hit]
            rfl
          · obtain ⟨c', hc', heq⟩ := ih cache' hval'
            refine ⟨c', hc', ?_⟩
            rw [scanCached, parsed]; dsimp only
            rw [if_pos addr, hc]; dsimp only
            rw [freeze_right, if_neg hit, List.findSome?, cand, if_neg hit]
            exact heq
      · obtain ⟨c', hc', heq⟩ := ih cache hval
        refine ⟨c', hc', ?_⟩
        simpa [scanCached, parsed, addr, List.findSome?, Figure5SimDec.candidate] using heq

theorem scanCached_budget {X : Type} (p : Profile) (base : Primitives) (pk : Pub p) (d : Field p)
    (ct : Body p × Salt p) (rows all : Rows p) (cache : Cache p) (k e m : ℕ)
    (hsub : ∀ r ∈ rows, r ∈ all)
    (cont : Option (Field p × Field p) → Cache p → OracleComp (Figure5CoeffSim.Target p) X)
    (hcont : ∀ res cache', missing p all cache' ≤ missing p all cache →
      Within (rowCost k e) (cont res cache') (m + missing p all cache' * e)) :
    Within (rowCost k e)
      (scanCached p base pk d ct rows cache >>= fun res => cont res.1 res.2)
      (m + missing p all cache * e) := by
  induction rows generalizing cache with
  | nil =>
    simpa [scanCached] using hcont none cache le_rfl
  | cons row rs ih =>
    have hsub_rs : ∀ r ∈ rs, r ∈ all := fun r hr => hsub r (List.mem_cons_of_mem row hr)
    cases parsed : Figure5Reveal.parse (wire p) (decode p) d ct.2 row.1 with
    | none =>
      simpa [scanCached, parsed] using ih cache hsub_rs hcont
    | some msg =>
      by_cases addr : row.1 = Figure5Public.addr (wire p) msg ct.2 d
      · cases hc : cache row.2.1 with
        | some noise =>
          rw [scanCached, parsed]; dsimp only
          rw [if_pos addr, hc]; dsimp only
          by_cases hit : ct.1 = Figure5CoeffPKE.encAt p base pk msg noise
          · rw [if_pos hit, pure_bind]; exact hcont (some (msg, row.2.2)) cache le_rfl
          · rw [if_neg hit]; exact ih cache hsub_rs hcont
        | none =>
          rw [scanCached, parsed]
          dsimp only
          rw [if_pos addr, hc]
          dsimp only
          rw [bind_assoc]
          have hdec (v : EncSlot p.n → ℤ) :
              missing p all (Function.update cache row.2.1 (some v)) + 1 ≤ missing p all cache :=
            missing_update_lt p all cache row.2.1 v ⟨row, hsub row List.mem_cons_self, rfl⟩ hc
          have hpos : 1 ≤ missing p all cache := by
            have := hdec (fun _ => 0); omega
          have hcost : e ≤ m + missing p all cache * e := by
            have : 1 * e ≤ missing p all cache * e := Nat.mul_le_mul_right e hpos
            omega
          refine ⟨hcost, fun noise => ?_⟩
          let cache' := Function.update cache row.2.1 (some noise)
          have hstep : missing p all cache' + 1 ≤ missing p all cache := hdec noise
          have hbud : m + missing p all cache' * e ≤ m + missing p all cache * e - e := by
            have : (missing p all cache' + 1) * e ≤ missing p all cache * e :=
              Nat.mul_le_mul_right e hstep
            rw [Nat.add_mul, one_mul] at this
            omega
          change Within (rowCost k e)
            ((if ct.1 = Figure5CoeffPKE.encAt p base pk msg noise
              then pure (some (msg, row.2.2), cache')
              else scanCached p base pk d ct rs cache') >>= fun res => cont res.1 res.2)
            (m + missing p all cache * e - e)
          by_cases hit : ct.1 = Figure5CoeffPKE.encAt p base pk msg noise
          · rw [if_pos hit, pure_bind]
            exact (hcont (some (msg, row.2.2)) cache' (by omega)).mono hbud
          · rw [if_neg hit]
            exact (ih cache' hsub_rs (fun res c'' hle =>
              hcont res c'' (hle.trans (by omega)))).mono hbud
      · simpa [scanCached, parsed, addr] using ih cache hsub_rs hcont

def runCached {X : Type} (p : Profile) (base : Primitives) (pk : Pub p) (d fb : Field p)
    (h : Hist 1 cap (Body p × Salt p)) (A : OracleComp (Figure5CoeffSim.Source p) X) :
    Rows p → Cache p → OracleComp (Figure5CoeffSim.Target p) X :=
  A.construct' (fun y _ _ => pure y) (fun i x _ next rows cache => match i, x, next with
    | .inl (.inl i), x, f =>
      OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inl i) x) >>=
        fun v => f v (Figure5SimDec.extend i x v rows) cache
    | .inl (.inr (.inl ())), _, _ => failure
    | .inl (.inr (.inr ())), (j, ct), f =>
      if ct ∈ h.entries j then f none rows cache else do
        let res ← scanCached p base pk d ct rows cache
        let address := Figure5DecapExclusion.finish (wire p) ct (match res.1 with
          | some (_, k) => Sum.inl k | none => Sum.inr fb)
        let z ← OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inl (.inr .F)) address)
        f (some z) rows res.2
    | .inr dom, s, f =>
      OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inr dom) s) >>=
        fun v => f v rows cache) (fun _ _ => failure)

open private Figure5CoeffSim.decap_step from SecurityProofs.Classical.Figure5.CoeffSim

theorem fixed_runCached {X : Type} (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (pk : Pub p) (d fb : Field p) (h : Hist 1 cap (Body p × Salt p))
    (A : OracleComp (Figure5CoeffSim.Source p) X) (rows : Rows p) (cache : Cache p)
    (hval : CacheValid p T cache) :
    freeze T (runCached p base pk d fb h A rows cache) =
      Figure5SimDec.run (Figure5CoeffPKE.frozen p base T) (wire p) (decode p) pk d fb h
        (freeze T A) rows := by
  induction A using OracleComp.inductionOn generalizing rows cache with
  | pure | failure => rfl
  | query_bind i x f ih =>
    rcases i with (i | (⟨⟩ | ⟨⟩)) | dom
    · change freeze T (OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inl i) x) >>= _) = _
      rw [freeze_left]
      exact congrArg (fun cont => OracleComp.lift (query (spec := Figure5CoeffSim.Public p) i x) >>= cont)
        (funext fun v => ih v _ cache hval)
    · rfl
    · obtain ⟨j, ct⟩ := x
      erw [freeze_left (O := Figure5CoeffSim.Original p) T (.inr (.inr ())) (j, ct) f]
      erw [Figure5CoeffSim.decap_step]
      change freeze T (if ct ∈ h.entries j then _ else _) = _
      by_cases blocked : ct ∈ h.entries j
      · simp only [if_pos blocked]
        exact ih none rows cache hval
      · simp only [if_neg blocked]
        obtain ⟨cache', hval', hscan⟩ := fixed_scanCached p base T pk d ct rows cache hval
        rw [Figure5CoeffSim.freeze_bind, hscan, pure_bind, freeze_left]
        dsimp only [Figure5SimDec.endAddress, hquery]
        congr 1
        · cases List.findSome? (Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T) (wire p)
              (decode p) pk d ct) rows with
          | none => rfl
          | some pair => cases pair; rfl
        · exact funext (fun v => ih (some v) rows cache' hval')
    · change freeze T (OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inr dom) x) >>= _) = _
      rw [freeze_right]
      exact ih (T dom x) rows cache hval

theorem runCached_budget {X : Type} (p : Profile) (base : Primitives) (pk : Pub p) (d fb : Field p)
    (h : Hist 1 cap (Body p × Salt p)) (A : OracleComp (Figure5CoeffSim.Source p) X)
    (rows : Rows p) (cache : Cache p) (k e n g decap : ℕ)
    (bn : Within (rowCost k e) A n) (bg : Within gCost A g) (bd : Within dCost A decap) :
    Within (rowCost k e) (runCached p base pk d fb h A rows cache)
      (n + if decap = 0 then 0 else (missing p rows cache + g) * e) := by
  induction A using OracleComp.inductionOn generalizing rows cache n g decap with
  | pure | failure => trivial
  | query_bind i x f ih =>
    obtain ⟨nc, nf⟩ := bn
    obtain ⟨gc, gf⟩ := bg
    obtain ⟨dc, df⟩ := bd
    rcases i with ((s | (⟨⟩ | ⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)) | dom
    · exact ⟨Nat.zero_le _, fun v => ih v rows cache n g decap (nf v) (gf v) (df v)⟩
    · exact ⟨Nat.zero_le _, fun v => ih v rows cache n g decap (nf v) (gf v) (df v)⟩
    · change 1 ≤ g at gc
      refine ⟨Nat.zero_le _, fun v => ?_⟩
      have bound := ih v ((x, v) :: rows) cache n (g - 1) decap (nf v) (gf v) (df v)
      apply bound.mono
      have hmiss : missing p ((x, v) :: rows) cache ≤ missing p rows cache + 1 := by
        unfold missing; simp [List.filter]; cases (cache v.1).isNone <;> simp
      change n + (if decap = 0 then 0 else (missing p ((x, v) :: rows) cache + (g - 1)) * e) ≤
        n + (if decap = 0 then 0 else (missing p rows cache + g) * e) - 0
      split
      · omega
      · have : missing p ((x, v) :: rows) cache + (g - 1) ≤ missing p rows cache + g := by omega
        have := Nat.mul_le_mul_right e this
        omega
    · exact ⟨Nat.zero_le _, fun v => ih v rows cache n g decap (nf v) (gf v) (df v)⟩
    · trivial
    · obtain ⟨j, ct⟩ := x
      change 1 ≤ decap at dc
      have hne : decap ≠ 0 := by omega
      simp only [if_neg hne]
      change Within _ (if ct ∈ h.entries j then _ else _) _
      split
      · exact (ih none rows cache n g (decap - 1) (nf _) (gf _) (df _)).mono (by
          split <;> omega)
      · have heq : n + (missing p rows cache + g) * e = (n + g * e) + missing p rows cache * e := by
          rw [Nat.add_mul]; omega
        rw [heq]
        let cont : Option (Field p × Field p) → Cache p → OracleComp (Figure5CoeffSim.Target p) X :=
          fun res cache' => do
            let address := Figure5DecapExclusion.finish (wire p) ct (match res with
              | some (_, k) => Sum.inl k | none => Sum.inr fb)
            let z ← OracleComp.lift (query (spec := Figure5CoeffSim.Target p) (.inl (.inr .F)) address)
            runCached p base pk d fb h (f (some z)) rows cache'
        change Within (rowCost k e) (scanCached p base pk d ct rows cache >>= fun res => cont res.1 res.2) _
        apply scanCached_budget p base pk d ct rows rows cache k e (n + g * e) (fun _ hr => hr) cont
        intro res cache' _
        refine ⟨Nat.zero_le _, fun z => ?_⟩
        exact (ih (some z) rows cache' n g (decap - 1) (nf _) (gf _) (df _)).mono (by
          change n + (if decap - 1 = 0 then 0 else (missing p rows cache' + g) * e) ≤
            n + g * e + missing p rows cache' * e - 0
          split
          · omega
          · rw [Nat.add_mul]; omega)
    · cases dom <;> first
      | exact ⟨nc.trans (Nat.le_add_right _ _), fun v =>
          (ih v rows cache (n - k) g decap (nf v) (gf v) (df v)).mono (by
            change k ≤ n at nc
            change n - k + _ ≤ n + _ - k
            omega)⟩
      | exact ⟨nc.trans (Nat.le_add_right _ _), fun v =>
          (ih v rows cache (n - e) g decap (nf v) (gf v) (df v)).mono (by
            change e ≤ n at nc
            change n - e + _ ≤ n + _ - e
            omega)⟩

def observerCached (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (fb d : Field p)
    (ct : Body p × Salt p) (z : Field p) : OracleComp (Figure5CoeffSim.Target p) Bool :=
  runCached p base pk d fb (Figure5DecapGuessROMGame.logged ct) (A pk ct z) [] (emptyCache p)

theorem fixed_observerCached (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (A : Observer p) (pk : Pub p) (fb d : Field p) (ct : Body p × Salt p) (z : Field p) :
    freeze T (observerCached p base A pk fb d ct z) =
      Figure5SimDec.observer (Figure5CoeffPKE.frozen p base T) (wire p) (decode p)
        (fun pk ct z => freeze T (A pk ct z)) pk fb d ct z :=
  fixed_runCached p base T pk d fb _ _ [] (emptyCache p) (emptyCache_valid p T)

theorem observerCached_budget (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p)
    (fb d : Field p) (ct : Body p × Salt p) (z : Field p) (k e q g decap : ℕ)
    (bn : Within (rowCost k e) (A pk ct z) q) (bg : Within gCost (A pk ct z) g)
    (bd : Within dCost (A pk ct z) decap) :
    Within (rowCost k e) (observerCached p base A pk fb d ct z)
      (q + if decap = 0 then 0 else g * e) := by
  simpa [observerCached, missing] using
    runCached_budget p base pk d fb (Figure5DecapGuessROMGame.logged ct) (A pk ct z) []
      (emptyCache p) k e q g decap bn bg bd

def simListCached (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (c : Body p) :
    OracleComp (profileOracle p) (List (Field p)) :=
  Figure5CoeffList.list p (observerCached p base A) pk c

theorem fixed_simListCached_raw (p : Profile) (base : Primitives) (raw : Table p)
    (A : Observer p) (pk : Pub p) (c : Body p) :
    let T := Figure5CoeffOneCCA.rows p raw
    NoiseTape.fixed T (simListCached p base A pk c) =
      Figure5Profile.simList p (primitives p base raw)
        (fun pk ct z => freeze T (A pk ct z)) pk c := by
  dsimp only
  simp only [simListCached, Figure5CoeffList.fixed_list, fixed_observerCached]
  unfold Figure5CoeffOneCCA.rows
  rw [Figure5CoeffPKE.frozen_raw]
  rfl

def listCached (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) : ListProg p :=
  simListCached p base (Figure5CoeffForm.observer p A)

theorem fixed_listCached (p : Profile) (base : Primitives) (T : Table p)
    (A : Figure5CoeffForm.Attacker p) (pk : Pub p) (body : Body p) :
    NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (listCached p base A pk body) =
      Figure5Profile.simList p (primitives p base T)
        (Figure5MaskReplay.observer (Figure5OneChallengeForm.pre (Figure5CoeffOneCCA.frozen p A T))
          (Figure5OneChallengeForm.post (Figure5CoeffOneCCA.frozen p A T))) pk body := by
  unfold listCached Figure5CoeffOneCCA.frozen
  rw [fixed_simListCached_raw]
  simp only [Figure5CoeffForm.fixed_observer]

theorem listCached_budget (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p)
    (pk : Pub p) (body : Body p) (k e q g d : ℕ)
    (hq : ∀ pub, Within (rowCost k e) (A pub) q)
    (hg : ∀ pub, Within gCost (A pub) g) (hd : ∀ pub, Within dCost (A pub) d) :
    Within (NoiseTape.weight k e) (listCached p base A pk body) (q + if d = 0 then 0 else g * e) :=
  Figure5CoeffList.list_budget p _ pk body k e _ fun fb d' s z =>
    observerCached_budget p base _ pk fb d' (body, s) z k e q g d
      (Figure5CoeffForm.budget p A _ q hq pk _ _)
      (Figure5CoeffForm.budget p A _ g hg pk _ _)
      (Figure5CoeffForm.budget p A _ d hd pk _ _)

theorem raw_one_cached (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p)
    (g f d : ℕ) (hg : ∀ pub, Within gCost (A pub) g) (hf : ∀ pub, Within fCost (A pub) f)
    (hd : ∀ pub, Within dCost (A pub) d)
    (ok : Figure5CoeffOneCCA.game p base A none = 0) :
    Figure5MixtureSecurity.advantage (Figure5CoeffOneCCA.game p base A) ok ≤
      rawSuccess p base g (listCached p base A) +
      searchCorrection p g f d (table4 p) (seedMass p) +
      (if d = 0 then 0 else 1 / (2 : ℝ)^exceptionBits p) := by
  have hfix (T : Table p) :
      NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (recover p base g (listCached p base A)) =
      NoiseTape.fixed (Figure5CoeffOneCCA.rows p T) (recover p base g (Figure5CoeffOneCCA.list p base A)) := by
    rw [Figure5CoeffRecovery.fixed_recover, Figure5CoeffRecovery.fixed_recover]
    congr 1; funext pk; funext c
    exact (fixed_listCached p base T A pk c).trans (Figure5CoeffOneCCA.fixed_list p base T A pk c).symm
  have heq : rawSuccess p base g (listCached p base A) =
      rawSuccess p base g (Figure5CoeffOneCCA.list p base A) := by
    unfold rawSuccess NoiseMixture.mixture
    apply congrArg (fun D : PMF (Option Bool) => (D (some true)).toReal)
    apply congrArg (Figure5Expansion.tableLaw p).bind; funext T
    exact congrArg (fun q => (evalDist q).run) (hfix T)
  rw [heq]
  exact Figure5CoeffOneCCA.raw_one p base A g f d hg hf hd ok

end
end Frodo.Security.Figure5CoeffSimCached
