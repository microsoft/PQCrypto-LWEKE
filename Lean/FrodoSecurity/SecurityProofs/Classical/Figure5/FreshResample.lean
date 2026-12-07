import SecurityProofs.AppendixC.NoiseFullProfile

/-! Reading the two tagged seed addresses of a complete product table has
the same joint law as sampling two fresh rows and overwriting those addresses.
The key and encryption addresses are distinct even when the seed strings agree. -/
namespace Frodo.Security.Figure5FreshResample
open NoiseFull AdaptiveNoise OracleComp
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X : Type}

abbrev KeyRow (p : Profile) := slots p.n .key → ℤ
abbrev EncRow (p : Profile) := slots p.n .enc → ℤ

def patch (p : Profile) (T : NoiseTape.Tables p) (j r : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) : NoiseTape.Tables p
  | .key => Function.update (T .key) j x
  | .enc => Function.update (T .enc) r y

@[simp] theorem patch_key (p : Profile) (T : NoiseTape.Tables p) (j r : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) : patch p T j r x y .key j = x := Function.update_self ..
@[simp] theorem patch_enc (p : Profile) (T : NoiseTape.Tables p) (j r : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) : patch p T j r x y .enc r = y := Function.update_self ..
theorem patch_key_other (p : Profile) (T : NoiseTape.Tables p) (j r s : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) (h : s ≠ j) : patch p T j r x y .key s = T .key s :=
  Function.update_of_ne h ..
theorem patch_enc_other (p : Profile) (T : NoiseTape.Tables p) (j r s : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) (h : s ≠ r) : patch p T j r x y .enc s = T .enc s :=
  Function.update_of_ne h ..

private abbrev Flat (p : Profile) := Rows (profileSeed p) (slots p.n) ℤ
private def curry (p : Profile) (T : Flat p) : NoiseTape.Tables p := fun d s => T ⟨d,s⟩

private theorem curry_updates (p : Profile) (T : Flat p) (j r : NoiseTape.Seed p)
    (x : KeyRow p) (y : EncRow p) :
    curry p (Function.update (Function.update T ⟨.enc,r⟩ y) ⟨.key,j⟩ x) =
      patch p (curry p T) j r x y := by
  funext d s
  cases d with
  | key =>
    have different : (⟨.key,s⟩ : Addr (profileSeed p)) ≠ ⟨.enc,r⟩ := by simp
    by_cases h : s=j
    · subst s; simp [curry,patch]
    · have ne : (⟨.key,s⟩ : Addr (profileSeed p)) ≠ ⟨.key,j⟩ := by simpa using h
      simp only [curry,patch,Function.update_of_ne h,Function.update_of_ne ne,Function.update_of_ne different]
  | enc =>
    have different : (⟨.enc,s⟩ : Addr (profileSeed p)) ≠ ⟨.key,j⟩ := by simp
    by_cases h : s=r
    · subst s; simp [curry,patch,Function.update_of_ne different]
    · have ne : (⟨.enc,s⟩ : Addr (profileSeed p)) ≠ ⟨.enc,r⟩ := by simpa using h
      simp only [curry,patch,Function.update_of_ne h,Function.update_of_ne ne,Function.update_of_ne different]

/-- Equality of joint distributions, tested by any PMF-valued continuation
that can inspect both answers and the entire final table. -/
theorem pair_law (p : Profile) (μ : PMF ℤ) (j r : NoiseTape.Seed p)
    (k : NoiseTape.Tables p → KeyRow p → EncRow p → PMF X) :
    (profileLaw p μ).bind (fun T => k T (T .key j) (T .enc r)) =
      (blockLaw (slots p.n) μ .key).bind fun x =>
      (blockLaw (slots p.n) μ .enc).bind fun y =>
      (profileLaw p μ).bind fun T => k (patch p T j r x y) x y := by
  let ρ := full (profileSeed p) (slots p.n) μ
  have sep : (⟨.enc,r⟩ : Addr (profileSeed p)) ≠ ⟨.key,j⟩ := by simp
  simp only [profileLaw,PMF.bind_map,Function.comp_def]
  change (ρ.bind fun T => k (curry p T) (T ⟨.key,j⟩) (T ⟨.enc,r⟩)) = _
  apply (full_swap (profileSeed p) (slots p.n) μ ⟨.key,j⟩
    (fun T x => k (curry p T) x (T ⟨.enc,r⟩))).trans
  simp only [Function.update_of_ne sep]
  apply congrArg (blockLaw (slots p.n) μ .key).bind
  funext x
  apply (full_swap (profileSeed p) (slots p.n) μ ⟨.enc,r⟩
    (fun T y => k (curry p (Function.update T ⟨.key,j⟩ x)) x y)).trans
  simp only [curry_updates]
  rfl

/-- The two addresses may be sampled before the test from any independent
law of address pairs. The fresh rows and the auxiliary full table can be
drawn first. No independence between the two addresses is required. -/
theorem addresses_law (p : Profile) (μ : PMF ℤ)
    (a : PMF (NoiseTape.Seed p × NoiseTape.Seed p))
    (k : NoiseTape.Seed p × NoiseTape.Seed p → NoiseTape.Tables p → KeyRow p → EncRow p → PMF X) :
    (profileLaw p μ).bind (fun T => a.bind fun s => k s T (T .key s.1) (T .enc s.2)) =
      (blockLaw (slots p.n) μ .key).bind fun x =>
      (blockLaw (slots p.n) μ .enc).bind fun y =>
      (profileLaw p μ).bind fun T => a.bind fun s => k s (patch p T s.1 s.2 x y) x y := by
  rw [PMF.bind_comm (profileLaw p μ) a]
  simp_rw [pair_law]
  rw [PMF.bind_comm a (blockLaw (slots p.n) μ .key)]
  apply congrArg (blockLaw (slots p.n) μ .key).bind; funext x
  rw [PMF.bind_comm a (blockLaw (slots p.n) μ .enc)]
  apply congrArg (blockLaw (slots p.n) μ .enc).bind; funext y
  rw [PMF.bind_comm a (profileLaw p μ)]

/-- Independent uniform seed draws in the order used by the seeded key
generation and encryption games. -/
theorem uniform_law (p : Profile) (μ : PMF ℤ)
    (k : NoiseTape.Seed p → NoiseTape.Seed p → NoiseTape.Tables p → KeyRow p → EncRow p → PMF X) :
    (profileLaw p μ).bind (fun T =>
      (PMF.uniformOfFintype (NoiseTape.Seed p)).bind fun j =>
      (PMF.uniformOfFintype (NoiseTape.Seed p)).bind fun r => k j r T (T .key j) (T .enc r)) =
      (blockLaw (slots p.n) μ .key).bind fun x =>
      (blockLaw (slots p.n) μ .enc).bind fun y =>
      (profileLaw p μ).bind fun T =>
      (PMF.uniformOfFintype (NoiseTape.Seed p)).bind fun j =>
      (PMF.uniformOfFintype (NoiseTape.Seed p)).bind fun r => k j r (patch p T j r x y) x y := by
  let U := PMF.uniformOfFintype (NoiseTape.Seed p)
  let a := U.bind fun j => U.map fun r => (j,r)
  have h := addresses_law p μ a (fun s => k s.1 s.2)
  simpa only [a,U,PMF.bind_bind,PMF.bind_map,Function.comp_def] using h

/-- Probabilistic programs can branch on the entire modified table. The
identity includes their failure mass as well as each successful output. -/
theorem pair_eval (p : Profile) (μ : PMF ℤ) (j r : NoiseTape.Seed p)
    (test : NoiseTape.Tables p → KeyRow p → EncRow p → ProbComp X) :
    (profileLaw p μ).bind (fun T => (evalDist (test T (T .key j) (T .enc r))).run) =
      (blockLaw (slots p.n) μ .key).bind fun x =>
      (blockLaw (slots p.n) μ .enc).bind fun y =>
      (profileLaw p μ).bind fun T => (evalDist (test (patch p T j r x y) x y)).run :=
  pair_law p μ j r (fun T x y => (evalDist (test T x y)).run)

end
end Frodo.Security.Figure5FreshResample
