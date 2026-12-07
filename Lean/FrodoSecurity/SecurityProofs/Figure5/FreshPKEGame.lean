import SecurityProofs.Figure5.FreshPKE
import SecurityProofs.AppendixC.NoiseOWGaussian

/-! Ordinary one-challenge IND-CPA with a private simulator for the list
program. The simulator only sees the public key, its state and the ciphertext.
Its random rows can be sampled lazily, including for an infinite-support law. -/
namespace Frodo.Security.Figure5FreshPKE
open Frodo Ietf Games OracleComp Figure5Profile SampleBudget AdaptiveNoise
open Figure5CoeffRecovery (ListProg)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
variable {X Y St : Type}

structure Tester (p : Profile) (St : Type) where
  choose : Pub p → PMF (Field p × Field p × St)
  guess : St → Body p → PMF Bool

def indBranch (p : Profile) (base : Primitives) (μ : PMF ℤ) (A : Tester p St) (b : Bool) : PMF Bool :=
  (keygen p base μ).bind fun k =>
    (A.choose k.1).bind fun t =>
      (encrypt p base μ k.1 (if b then t.2.1 else t.1)).bind (A.guess t.2.2)

def indGame (p : Profile) (base : Primitives) (μ : PMF ℤ) (A : Tester p St) : PMF Bool :=
  (PMF.uniformOfFintype Bool).bind fun b => (indBranch p base μ A b).map fun v => v == b

def tester (p : Profile) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) : Tester p (Pub p × Field p) where
  choose pk := (PMF.uniformOfFintype (Field p)).map fun m => (Vector.replicate p.secBytes 0,m,(pk,m))
  guess st c := (AdaptiveNoise.game (profileSeed p) (slots p.n) μ (B st.1 c)).map fun xs =>
    decide (st.2 ∈ (xs.getD []).take g)

def advantage (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) : ℝ :=
  |((indBranch p base μ (tester p μ g B) true) true).toReal -
    ((indBranch p base μ (tester p μ g B) false) true).toReal|

private theorem fair_score (f : Bool → PMF Bool) :
    Hybrid.win ((PMF.uniformOfFintype Bool).bind fun b => (f b).map (fun v => v == b)) =
      ((f false false).toReal + (f true true).toReal)/2 := by
  unfold Hybrid.win
  rw [PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum]
  · simp [PMF.map_apply,PMF.pure_apply,tsum_fintype,Fintype.sum_bool,ENNReal.toReal_mul]
    ring
  · intro i _
    exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- Definition 7 normalization for a fair hidden bit in the ordinary PKE
experiment. Both stages, including repair of a failed list, are total. -/
theorem ind_normalized (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) :
    advantage p base μ g B = 2 * |Hybrid.win (indGame p base μ (tester p μ g B)) - 1/2| := by
  let f := indBranch p base μ (tester p μ g B)
  change |(f true true).toReal - (f false true).toReal| = _
  rw [indGame,fair_score,← abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2),← abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2)]
  have norm := (AdaptiveNoise.mass_sum (f false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at norm
  change _ = 2 * (((f false false).toReal+(f true true).toReal)/2-1/2)
  linarith

private theorem eval_uniform [Fintype X] [Nonempty X] (f : X → ProbComp Y) :
    (evalDist (Games.uniform X >>= f)).run =
      (PMF.uniformOfFintype X).bind fun x => (evalDist (f x)).run := by
  classical
  rw [evalDist_bind,Games.uniform,evalDist_uniformSelectFinset,dif_pos Finset.univ_nonempty]
  simp [OptionT.bind,OptionT.lift,OptionT.mk,OptionT.run,bind,pure,PMF.bind_bind,PMF.pure_bind,Function.comp_def,
    PMF.uniformOfFintype]

private theorem eval_coin (n : ℕ) (k : Fin (n+1) → ProbComp X) :
    (evalDist (($[0..n]) >>= k)).run = (PMF.uniformOfFintype (Fin (n+1))).bind (fun v => (evalDist (k v)).run) := by
  rw [evalDist_bind,evalDist_uniformFin]
  simp [OptionT.bind,OptionT.lift,OptionT.mk,OptionT.run,bind,pure,PMF.bind_bind,PMF.pure_bind,Function.comp_def]

private theorem repair_eval (d : X) (f : X → Y) (q : ProbComp X) :
    (evalDist (Figure5RevealIND.repair d q >>= fun x => pure (f x))).run =
      (evalDist q).run.map (fun v => some (f (v.getD d))) := by
  induction q using OracleComp.inductionOn with
  | pure x =>
    change (evalDist (pure (f x) : ProbComp Y)).run = _
    rw [evalDist_pure,evalDist_pure]
    exact (PMF.pure_map (fun v : Option X => some (f (v.getD d))) (some x)).symm
  | failure =>
    change (evalDist (pure (f d) : ProbComp Y)).run = _
    rw [evalDist_pure,evalDist_failure]
    exact (PMF.pure_map (fun v : Option X => some (f (v.getD d))) none).symm
  | query_bind n t k ih =>
    cases t
    change (evalDist ((($[0..n]) >>= fun x => Figure5RevealIND.repair d (k x)) >>= _)).run = _
    rw [bind_assoc,eval_coin,eval_coin,PMF.map_bind]
    exact congrArg _ (funext ih)

private theorem atRows_eval (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) (T : NoiseTape.Tables p) :
    (evalDist (atRows p base g B b x y T)).run =
      (PMF.uniformOfFintype (Bytes 16)).bind fun z => (PMF.uniformOfFintype (Field p)).bind fun m =>
        let pk := (Figure5CoeffPKE.keyAt p base z x).1
        let c := Figure5CoeffPKE.encAt p base pk (if b then m else Vector.replicate p.secBytes 0) y
        (evalDist (NoiseTape.fixed T (B pk c))).run.map fun v => some (decide (m ∈ (v.getD []).take g)) := by
  simp only [atRows,eval_uniform,repair_eval]

private theorem rotate {A B C R : Type} (a : PMF A) (b : PMF B) (c : PMF C) (f : A → B → C → PMF R) :
    (a.bind fun i => b.bind fun j => c.bind (f i j)) = c.bind fun k => a.bind fun i => b.bind fun j => f i j k := by
  conv_lhs => arg 2; ext i; rw [PMF.bind_comm b c]
  exact PMF.bind_comm a c _

/-- Full equality of distributions, with the same lower-level implementation
of the list computation in both experiments. The table is the tester's own
randomness and is independent of both honest noise blocks. -/
theorem fresh_eq_ind (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (b : Bool) :
    freshBranch p base μ g B b = (indBranch p base μ (tester p μ g B) b).map some := by
  simp only [freshBranch,atRows_eval,indBranch,keygen,encrypt,tester,PMF.bind_bind,PMF.bind_map,
    PMF.map_bind,PMF.map_comp,Function.comp_def,← NoiseFull.profile_game]
  let K := NoiseFull.blockLaw (slots p.n) μ .key
  let E := NoiseFull.blockLaw (slots p.n) μ .enc
  let T := NoiseFull.profileLaw p μ
  let Z := PMF.uniformOfFintype (Bytes 16)
  let M := PMF.uniformOfFintype (Field p)
  rw [PMF.bind_comm Z K]
  apply congrArg K.bind; funext x
  rw [rotate E T Z]
  apply congrArg Z.bind; funext z
  exact rotate E T M _

theorem advantage_eq (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) :
    advantage p base μ g B =
      |((freshBranch p base μ g B true) (some true)).toReal -
        ((freshBranch p base μ g B false) (some true)).toReal| := by
  rw [fresh_eq_ind,fresh_eq_ind]
  simp [advantage,PMF.map_apply,PMF.pure_apply,tsum_fintype,Fintype.sum_bool]

private theorem fixed_dummy (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (x : KeySlot p.n → ℤ) (y : EncSlot p.n → ℤ) (T : NoiseTape.Tables p) :
    (probOutput (atRows p base g B false x y T) true).toReal ≤ (g:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  unfold atRows
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro z
  let pk := (Figure5CoeffPKE.keyAt p base z x).1
  let c := Figure5CoeffPKE.encAt p base pk (Vector.replicate p.secBytes 0) y
  let guesses := Figure5RevealIND.repair [] (NoiseTape.fixed T (B pk c))
  change (probOutput (Games.uniform (Field p) >>= fun m => guesses >>= fun xs => pure (decide (m ∈ xs.take g))) true).toReal ≤ _
  rw [STChance.output_comm]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro xs
  rw [UCCAAverage.uniform_mass,← show (Fintype.card (Field p) : ℝ) = 2^(8*p.secBytes) by
    rw [Figure5Profile.keyspace,Nat.cast_pow,Nat.cast_ofNat]]
  unfold DeferredSampling.mean
  apply div_le_div_of_nonneg_right _ (by positivity)
  have count : (∑ m : Field p, (if m ∈ xs.take g then (1:ℝ) else 0)) = (xs.take g).toFinset.card := by
    rw [Finset.sum_boole]
    have eq : Finset.univ.filter (fun m => m ∈ xs.take g) = (xs.take g).toFinset := by ext; simp
    simp [eq]
  have bound : ((xs.take g).toFinset.card : ℝ) ≤ g := by
    exact_mod_cast (List.toFinset_card_le _).trans (List.length_take_le _ _)
  simpa only [probOutput_pure,eq_comm (a:=true),decide_eq_true_eq,apply_ite ENNReal.toReal,
    ENNReal.toReal_one,ENNReal.toReal_zero,count] using bound

private theorem bind_bounded (a : PMF X) (f : X → PMF Y) (v : Y) (r : ℝ) (hr : 0 ≤ r)
    (h : ∀ x, (f x v).toReal ≤ r) : ((a.bind f) v).toReal ≤ r := by
  rw [← ENNReal.le_ofReal_iff_toReal_le ((a.bind f).apply_ne_top v) hr,PMF.bind_apply]
  calc
    _ ≤ ∑' x, a x * ENNReal.ofReal r := ENNReal.tsum_le_tsum fun x =>
      mul_le_mul_left' ((ENNReal.le_ofReal_iff_toReal_le ((f x).apply_ne_top v) hr).mpr (h x)) _
    _ = _ := by rw [ENNReal.tsum_mul_right,a.tsum_coe,one_mul]

/-- The ciphertext encrypts the fixed zero message in this branch. The
tester's target stays independent of the entire list, even after averaging
over arbitrary honest noise and an auxiliary coefficient table. -/
theorem fresh_dummy (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) :
    ((freshBranch p base μ g B false) (some true)).toReal ≤ (g:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  unfold freshBranch
  apply bind_bounded _ _ _ _ (by positivity); intro x
  apply bind_bounded _ _ _ _ (by positivity); intro y
  apply bind_bounded _ _ _ _ (by positivity)
  exact fixed_dummy p base g B x y

/-- An integer-valued computation using only VCVio's finite, uniform coin
queries misses a positive-probability rounded Gaussian coefficient. The PMF
interpretation above admits the exact coefficient law. -/
theorem gaussian_outside_coin_support (s : ℝ) (pos : 0 < s) (q : ProbComp ℤ) :
    ∃ i : ℤ, probOutput q i = 0 ∧ 0 < NoiseOWGaussian.law s i := by
  classical
  obtain ⟨i,hi⟩ := Infinite.exists_notMem_finset q.finSupport
  exact ⟨i,(probOutput_eq_zero_iff' q i).mpr hi,NoiseOWGaussian.atom_pos s pos i⟩

end
end Frodo.Security.Figure5FreshPKE
