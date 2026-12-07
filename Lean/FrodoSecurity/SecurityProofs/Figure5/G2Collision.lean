import SecurityProofs.Figure5.ProfilePublic

/-! The honest G₂ address is digest || message || salt. Its fresh message
and salt are independent of the current history even for repeated keys.
The final F input has different fields. -/
namespace Frodo.Security.Figure5G2Collision
open OracleComp OracleSpec Games DeferredSampling Figure5Profile
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K SS Z α : Type}

/-- The exact G₂ address, the ciphertext, and the honest final key from one
encapsulation at fixed raw oracle tables. -/
def point (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (H : Tables D R K SS)
    (pk : PK) (m : M) (s : S) : ((C × S) × SS) × List Bool :=
  let a := Figure5Public.addr w m s (H.G₁ (w.pk pk))
  let rk := H.G₂ a
  let c := P.encrypt pk m rk.1
  (((c,s),H.F (w.ct c ++ w.salt s ++ w.key rk.2)),a)

theorem point_enc (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (H : Tables D R K SS)
    (pk : PK) (m : M) (s : S) :
    fixedTable H (sfoEncAt P w pk m s) = pure (point P w H pk m s).1 := by
  simp only [sfoEncAt,fixed_bind,fixed_g1,pure_bind,fixed_g2,fixed_f,fixed_pure]
  rfl

theorem profile_pair_eq (p : Profile) {d d' : Field p} {m m' : Field p} {s s' : Salt p}
    (h : Figure5Public.addr (wire p) m s d = Figure5Public.addr (wire p) m' s' d') :
    (m,s) = (m',s') :=
  congrArg Prod.snd (Figure5Wire.derivation_address_inj p (a₁:=(d,m,s)) (a₂:=(d',m',s')) h)

/-- The digest may be identical for every user. Injectivity within each
digest suffices to bound a hit on any finite set of prior raw addresses. -/
def Separated (w : Wire PK C M S D K Z) :=
  ∀ d, Function.Injective (fun x : M × S => Figure5Public.addr w x.1 x.2 d)

theorem profile_separated (p : Profile) : Separated (wire p) := by
  intro d x y eq
  exact profile_pair_eq p eq

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private abbrev win (p : ProbComp Bool) := (probOutput p true).toReal

theorem risk (w : Wire PK C M S D K Z) (ok : Separated w) (d : D) (old : Finset (List Bool)) :
    mean (fun m => mean (fun s => if Figure5Public.addr w m s d ∈ old then (1:ℝ) else 0)) ≤
      (old.card:ℝ) / ((Fintype.card M:ℝ)*Fintype.card S) := by
  let f := fun z : M × S => Figure5Public.addr w z.1 z.2 d
  let src := Finset.univ.filter (fun z => f z ∈ old)
  have subset : src.image f ⊆ old := by
    intro x hx
    obtain ⟨v,hv,rfl⟩ := Finset.mem_image.mp hx
    exact (Finset.mem_filter.mp hv).2
  have card := Finset.card_le_card subset
  rw [Finset.card_image_of_injective _ (ok d)] at card
  rw [← mean_prod (fun z : M × S => if f z ∈ old then (1:ℝ) else 0)]
  have eq : mean (fun z : M × S => if f z ∈ old then (1:ℝ) else 0) =
      (src.card:ℝ) / ((Fintype.card M:ℝ)*Fintype.card S) := by
    simp [mean,src,← Finset.sum_filter,Fintype.card_prod]
  rw [eq]
  exact div_le_div_of_nonneg_right (by exact_mod_cast card) (by positivity)

private theorem uniform_mean {X : Type} [Fintype X] [Nonempty X] (f : X → ProbComp Bool) :
    win (Games.uniform X >>= f) = mean (fun x => win (f x)) := by
  letI := STChallenge.finiteSampler X
  exact uniform_then f true

private theorem uniform_fixed (H : Tables D R K SS) (q : ProbComp α) :
    fixedTable H (liftM q : PublicComp (hashSpec D R K SS) α) = q :=
  UChallengeGame.unif_forward _ _

/-- Erasing the logged G₂ address gives the original honest Figure 5
encapsulation, including the real final-hash output. -/
theorem honest_step [DecidableEq C] [Fintype Z] [Nonempty Z]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (H : Tables D R K SS)
    (pk : PK) : fixedTable H ((saltedFO P w).encaps pk) =
      (do let m ← Games.uniform M; let s ← Games.uniform S; return (point P w H pk m s).1) := by
  simp only [saltedFO,fixed_bind,uniform_fixed,point_enc]

/-- For any transcript before this call, any chosen user, and arbitrary
fixed shared hashes, the address hits one of h previous inputs with
probability at most h/(|M| |S|). -/
theorem honest_hit (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (ok : Separated w) (H : Tables D R K SS) (pk : PK) (old : Finset (List Bool)) :
    win (do let m ← Games.uniform M; let s ← Games.uniform S
            return decide ((point P w H pk m s).2 ∈ old)) ≤
      (old.card:ℝ) / ((Fintype.card M:ℝ)*Fintype.card S) := by
  rw [uniform_mean]
  simp_rw [uniform_mean]
  simpa [win,point,probOutput_pure,apply_ite ENNReal.toReal] using risk w ok (H.G₁ (w.pk pk)) old

end
end Frodo.Security.Figure5G2Collision
