import SecurityProofs.Figure5.ExpansionLaw
import SecurityProofs.AppendixC.NoiseFullProfile
import SecurityProofs.AppendixC.NoiseOWGaussian

/-! Push the entire frozen raw-byte table through IETF sampling. Any
interactive noise oracle program has the same output distribution as
sampling a fresh block of independent Table 3 coefficients on a cache miss. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf AdaptiveNoise NoiseFullLaw OracleComp
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
open private Figure5Expansion.Address Figure5Expansion.FlatTable Figure5Expansion.flatLaw
  Figure5Expansion.byteLaw Figure5Expansion.swap_row from SecurityProofs.Figure5.ExpansionLaw

variable {X : Type}
private abbrev Assignment (p : Profile) := NoiseFullLaw.Assignment (profileSeed p) (slots p.n) ℤ

private def sampled (p : Profile) (T : Figure5Expansion.FlatTable p) : Assignment p :=
  fun a => readSlots p a.1 (T (a.1,a.2))

private theorem sampled_update (p : Profile) (T : Figure5Expansion.FlatTable p) (d : Domain) (s : Bytes p.seedSEBytes)
    (r : Row p d) :
    sampled p (Function.update T (d,s) r) = Function.update (sampled p T) ⟨d,s⟩ (readSlots p d r) := by
  funext a
  obtain ⟨e,t⟩ := a
  by_cases de : e = d
  · subst e
    by_cases ts : t = s
    · subst t; simp [sampled]
    · have hs : (⟨d,t⟩ : Sigma (profileSeed p)) ≠ ⟨d,s⟩ := by simpa
      simp [sampled,Function.update_of_ne hs,ts]
  · have hp : (e,t) ≠ (d,s) := fun eq => de (congrArg Prod.fst eq)
    have hs : (⟨e,t⟩ : Sigma (profileSeed p)) ≠ ⟨d,s⟩ := fun eq => de (congrArg Sigma.fst eq)
    simp [sampled,Function.update_of_ne hp,Function.update_of_ne hs]

private theorem sampled_swap (p : Profile) (a : Sigma (profileSeed p))
    (f : Assignment p → (slots p.n a.1 → ℤ) → PMF X) :
    ((Figure5Expansion.flatLaw p).map (sampled p)).bind (fun T => f T (T a)) =
      ((Hybrid.inds (Fintype.card (slots p.n a.1)) (fun _ => signedLaw p)).map (asSlots (slots p.n) a.1)).bind
        (fun z => ((Figure5Expansion.flatLaw p).map (sampled p)).bind (fun T => f (Function.update T a z) z)) := by
  obtain ⟨d,s⟩ := a
  rw [← ideal_buffer_law p d]
  simp only [PMF.bind_map,Function.comp_def]
  apply (Figure5Expansion.swap_row p (d,s) (fun T b => f (sampled p T) (readSlots p d b))).trans
  simp only [sampled_update,Figure5Expansion.byteLaw]

/-- Read every available tagged row into an accumulator. This is only used
to identify the law on complete coefficient tables, without enumerating
all possible integer coefficient values. -/
private def collect (p : Profile) : List (Sigma (profileSeed p)) → Assignment p →
    Program (profileSeed p) (slots p.n) ℤ (Assignment p)
  | [], t => .pure t
  | a::as, t => .roll (OracleSpec.query (spec:=profileOracle p) (.inl a.1) a.2)
      (fun r => collect p as (Function.update t a r))

private theorem collect_exact (p : Profile) (T : Assignment p) (ls : List (Sigma (profileSeed p)))
    (t : Assignment p) (done : ∀ i ∉ ls, t i = T i) :
    fixedTree (profileSeed p) (slots p.n) T (collect p ls t) = PMF.pure T := by
  induction ls generalizing t with
  | nil =>
    have same : t = T := funext (fun i => done i (by simp))
    subst t; rfl
  | cons a as ih =>
    apply ih
    intro i hi
    by_cases eq : i=a
    · subst i; simp
    · rw [Function.update_of_ne eq]
      exact done i (by simp [eq,hi])

/-- Exact pushforward of the *entire* raw SHAKE table under IETF signed
sampling. This transfers even statistics of several participants sharing
one fixed table, followed by arbitrary postprocessing. -/
theorem signed_table_law (p : Profile) :
    (tableLaw p).map (fun T d s => readSlots p d (T d s)) = NoiseFull.profileLaw p (signedLaw p) := by
  let ρ := (Figure5Expansion.flatLaw p).map (sampled p)
  let τ := NoiseFull.full (profileSeed p) (slots p.n) (signedLaw p)
  let ls := (Finset.univ : Finset (Sigma (profileSeed p))).toList
  let q := collect p ls (fun _ _ => 0)
  have run (T : Assignment p) : fixedTree (profileSeed p) (slots p.n) T q = PMF.pure T := by
    exact collect_exact p T _ _ (fun i hi => False.elim (hi (by simp [ls])))
  have raw : ρ.bind (fun T => fixedTree (profileSeed p) (slots p.n) T q) =
      runTree (profileSeed p) (slots p.n) (signedLaw p) q ∅ :=
    tree_law _ _ _ ρ (sampled_swap p) q ∅
  have ideal : τ.bind (fun T => fixedTree (profileSeed p) (slots p.n) T q) =
      runTree (profileSeed p) (slots p.n) (signedLaw p) q ∅ := NoiseFull.adaptive_full _ _ _ q
  have eq := raw.trans ideal.symm
  simp only [run,PMF.bind_pure] at eq
  have reshaped := congrArg (PMF.map (fun (T : Assignment p) d s => T ⟨d,s⟩)) eq
  simpa only [tableLaw,NoiseFull.profileLaw,ρ,τ,PMF.map_comp,Function.comp_def,sampled] using reshaped

/-- Full output equality, including aborts. Every raw SHAKE prefix is drawn
once per tagged seed; derived coefficients are reused adaptively. -/
theorem adaptive_game (p : Profile) (q : OracleComp (profileOracle p) X) :
    (tableLaw p).bind (fun T =>
      (evalDist (NoiseTape.fixed (fun d s => readSlots p d (T d s)) q)).run) =
      game (profileSeed p) (slots p.n) (signedLaw p) q := by
  simpa only [← signed_table_law,PMF.bind_map,Function.comp_def] using
    NoiseFull.profile_game p (signedLaw p) q

/-- Change an arbitrary bounded observer of the two signed noise interfaces
from a frozen raw-byte table to a single shared rounded-Gaussian table.
Fresh key and encryption seeds are charged according to their matrix sizes. -/
theorem gaussian_substitution (p : Profile) (q : OracleComp (profileOracle p) Bool)
    (keys encryptions : ℕ)
    (caps : FreshCaps (profileSeed p) (slots p.n) q.run ∅ (frodoCaps keys encryptions)) :
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let a := NoiseOWGaussian.order p
    (((tableLaw p).bind (fun T =>
      (evalDist (NoiseTape.fixed (fun d s => readSlots p d (T d s)) q)).run)) (some true)).toReal ≤
      ((((NoiseFull.profileLaw p Q).bind (fun T => (evalDist (NoiseTape.fixed T q)).run)) (some true)).toReal *
        Real.exp (((keys * (16*p.n) + encryptions * (16*p.n+64) : ℕ) : ℝ) *
          Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^ (1-1/a) := by
  dsimp only
  rw [adaptive_game,NoiseFull.profile_game]
  exact frodo_substitution p q _ keys encryptions caps _ (NoiseOWGaussian.order_gt_one p)
    (fun x hx => False.elim ((NoiseOWGaussian.mass_pos _ (NoiseOWGaussian.scale_pos p) x).ne' hx))
    (NoiseOWGaussian.moment_summable p _ _ (NoiseOWGaussian.order_gt_one p))

end
end Frodo.Security.Figure5Expansion
