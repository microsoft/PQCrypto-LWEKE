import SecurityProofs.Figure5.SimCorrectGame

/-! Do not charge the initial honest G₂ row to correctness. Its only listed
re-encryption under this digest and salt is the blacklisted ciphertext. -/
namespace Frodo.Security.Figure5SimCorrect
open Games OracleComp OracleSpec Figure5SimDec Figure5DecapGuess USimulation DeferredSampling
open Figure5Public (addr initial)
open Figure5DecapGuessCCA (Observer)
open Figure5DecapGuessROMGame (logged)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 650000
set_option maxRecDepth 4500
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K SS Z : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS] [Fintype D] [Nonempty D]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS] [SelectableType R] [SelectableType K]

private def seeded (bad : List Bool → R → Prop) (a : List Bool) (r : R) (x : List Bool) (t : R) : Prop :=
  if x=a then t ≠ r else bad x t

private theorem safeSeed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (binding : Figure5DecapPatch.bindsDerivation w)
    (msg : List Bool → Option M) (left : ∀ d m s, msg (addr w m s d) = some m)
    (pk : PK) (sk : SK) (d : D) (m : M) (s : S) (r : R) (rows : Rows R K)
    (good : cleanLog (seeded (badRow P (pk,sk) msg) (addr w m s d) r) rows)
    (j : Fin 1) (ct : C×S) (permitted : ct ∉ (logged (P.encrypt pk m r,s)).entries j) :
    ¬ListedWrong P w pk sk d ct rows := by
  rintro ⟨n,v,mem,enc,fail⟩
  have ok := good _ v mem
  by_cases eq : addr w n ct.2 d = addr w m s d
  · have same := binding d (a₁:=(n,ct.2)) (a₂:=(m,s)) eq
    have er : v.1 = r := by simpa [seeded,eq] using ok
    obtain ⟨sameM,sameS⟩ := Prod.mk.inj same
    have ct_eq : ct = (P.encrypt pk m r,s) :=
      Prod.ext (enc.trans (by rw [sameM,er])) sameS
    have user : j=0 := Subsingleton.elim _ _
    exact permitted (by
      rw [ct_eq,user]
      change _ ∈ [_]
      exact List.mem_cons_self)
  · have no : ¬ badRow P (pk,sk) msg (addr w n ct.2 d) v.1 := by simpa [seeded,eq] using ok
    exact no ⟨n,left ..,enc ▸ fail⟩

open private Figure5SimReveal.close_coins from SecurityProofs.Figure5.SimRevealIND
open private put_other put_good from SecurityProofs.Figure5.SimCorrect

/-- The setup row has fixed coins before any adversarial queries. Its
revisits need no failure charge, even for an imperfect base PKE. -/
theorem listed_round_sharp (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (binding : Figure5DecapPatch.bindsDerivation w) (decode msg : List Bool → Option M)
    (left : ∀ d m s, msg (addr w m s d) = some m) (A : Observer PK D R K SS C S) (q : ℕ)
    (bd : ∀ pk ct z, Within gCost (A pk ct z) q)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) :
    (probOutput (runROM (auditRound P w decode A (listedTest P w) pk sk fb m s)) true).toReal ≤
      (q:ℝ)*(keyRisk P (pk,sk)).toReal := by
  let bad := badRow P (pk,sk) msg
  let ε := (keyRisk P (pk,sk)).toReal
  let a := addr w m s
  have nn : 0 ≤ (q:ℝ)*ε := mul_nonneg (Nat.cast_nonneg q) ENNReal.toReal_nonneg
  change (probOutput (JointROM.close ∅ (hquery .G₁ (w.pk pk) >>= _)) true).toReal ≤ _
  erw [JointROM.miss_step (H:=Raw D R K SS) ∅ .G₁ (w.pk pk) (by rfl)]
  apply STChance.bounded_continuation _ _ _ nn
  intro d
  let c := (∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d
  change (probOutput (JointROM.close c (hquery .G₂ (a d) >>= _)) true).toReal ≤ _
  erw [JointROM.miss_step (H:=Raw D R K SS) c .G₂ (a d) (by simp [c,QueryCache.cacheQuery,Function.update]; rfl)]
  change (probOutput (($ᵗ (R×K)) >>= fun v => JointROM.close (initial (w.pk pk) (a d) d v)
    ((liftM (Games.uniform SS)) >>= fun z => detect (listedTest P w pk sk d) (compile P w decode pk d fb
      (logged (P.encrypt pk m v.1,s)) (A pk (P.encrypt pk m v.1,s) z) []))) true).toReal ≤ _
  apply STChance.bounded_continuation _ _ _ nn
  intro v
  rw [Figure5SimReveal.close_coins]
  apply STChance.bounded_continuation _ _ _ nn
  intro z
  let ct := (P.encrypt pk m v.1,s)
  let check := seeded bad (a d) v.1
  let cache : Cache D R K SS := initial (w.pk pk) (a d) d v
  apply (ENNReal.toReal_mono probOutput_ne_top (listed_le_of_clean P w decode check pk sk d fb (logged ct)
    (A pk ct z) [] (by simp [cleanLog]) cache (safeSeed P w binding msg left pk sk d m s v.1))).trans
  have clean : Clean check c := put_other check ∅ (by intro a v h; cases h) .G₁ (by decide) _ _
  apply watch_bound_fresh check ε ENNReal.toReal_nonneg _ cache
    (put_good check c clean (a d) v (by simp [check,seeded])) q
  · exact run_budget P w decode pk d fb (logged ct) (A pk ct z) [] q (bd ..)
  · intro x miss
    have ne : x ≠ a d := by rintro rfl; simp [cache,initial,QueryCache.cacheQuery] at miss
    simpa [check,seeded,ne] using risk_bound P (pk,sk) msg x

theorem listed_game_sharp [Fintype PK] [Fintype SK] (P : ExplicitPKE PK SK C M R)
    (total : probFailure P.keygen = 0) (w : Wire PK C M S D K Z)
    (binding : Figure5DecapPatch.bindsDerivation w) (decode msg : List Bool → Option M)
    (left : ∀ d m s, msg (addr w m s d) = some m) (A : Observer PK D R K SS C S) (q : ℕ)
    (bd : ∀ pk ct z, Within gCost (A pk ct z) q) :
    (probOutput (auditGame P w decode A (listedTest P w)) true).toReal ≤
      (q:ℝ)*(STSecret.oneKeyFailure (STU.ofFrodo P) total).toReal :=
  listed_of_round P total w decode A q (listed_round_sharp P w binding decode msg left A q bd)

attribute [local instance] Figure5Profile.bytesSampler Figure5Profile.finitePub Figure5Profile.finiteSK
open private Figure5Profile.key_total from SecurityProofs.Figure5.ProfilePublic

theorem profile_sharp (p : Profile) (h : Frodo.Ietf.Primitives) (A : Figure5Profile.DecapObserver p)
    (q : ℕ) (bd : ∀ pk ct z, Within gCost (A pk ct z) q) :
    (probOutput (auditGame (Figure5Profile.pke p h) (Figure5Profile.wire p) (Figure5Wire.decodeField p.secBytes) A
      (listedTest (Figure5Profile.pke p h) (Figure5Profile.wire p))) true).toReal ≤
      (q:ℝ)*(STSecret.oneKeyFailure (STU.ofFrodo (Figure5Profile.pke p h)) (Figure5Profile.key_total p h)).toReal := by
  have result := listed_game_sharp (Figure5Profile.pke p h) (Figure5Profile.key_total p h) (Figure5Profile.wire p)
    (Figure5G2Collision.profile_separated p) (Figure5Wire.decodeField p.secBytes) (message p) (message_addr p) A q bd
  have same : (fun a b : Figure5Profile.Field p => Classical.propDecidable (a=b)) =
      (fun a b : Figure5Profile.Field p => (inferInstance : Decidable (a = b))) := Subsingleton.elim _ _
  rw [same] at result
  exact result

end
end Frodo.Security.Figure5SimCorrect
