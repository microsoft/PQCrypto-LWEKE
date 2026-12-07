import SecurityProofs.Correctness.HonestBytes

/-! Definition 8 for the ideal-byte honest FrodoPKE experiment. For each fixed
key and encryption noise draw, translating by an encoded symbol translates the
decoded symbol by exactly that symbol. -/
namespace Frodo.Security.WorstMessage
open HonestBytes AdaptiveNoise SampleBudget CorrectnessBudget
open scoped Classical ENNReal
open Frodo.KEM (Profile)
noncomputable section
abbrev MatA (p : Profile) := Frodo.Algebraic.Mat (matrixWidth p) p.n p.n
abbrev MatB (p : Profile) := Frodo.Algebraic.Mat (matrixWidth p) p.n 8

/-- With the public matrix represented by its value, these are A, B and S. -/
abbrev Key (p : Profile) := MatA p × MatB p × MatB p

private instance (p : Profile) : Fintype (MatA p) := inferInstanceAs (Fintype (Fin p.n → Fin p.n → _))
private instance (p : Profile) : Fintype (MatB p) := inferInstanceAs (Fintype (Fin p.n → Fin 8 → _))
private instance (p : Profile) : Fintype (Symbols p) := inferInstanceAs (Fintype (Fin 8 → Fin 8 → ZMod (2^symbolBits p)))

abbrev Buffer (p : Profile) (d : Domain) := Frodo.Ietf.Bytes (2 * Fintype.card (slots p.n d))
def draw (p : Profile) (d : Domain) := SeededEncryption.coins (2 * Fintype.card (slots p.n d))

def material (p : Profile) (A : MatA p) (buf : Buffer p .key) : Key p :=
  let o := operations p A (readSlots p .key buf) (fun _ => 0)
  let keys := Frodo.Algebraic.pkeKeygen o () ()
  (A,keys.1.B,keys.2)

def keyLaw (p : Profile) (mat : PMF (MatA p)) : PMF (Key p) :=
  mat.bind fun A => (draw p .key).map (material p A)

def recover (p : Profile) (keys : Key p) (m : Symbols p) (buf : Buffer p .enc) : Symbols p :=
  let o := operations p keys.1 (fun _ => 0) (readSlots p .enc buf)
  let body := Frodo.Algebraic.encrypt o ⟨(),keys.2.1⟩ m ()
  Frodo.Algebraic.decrypt o keys.2.2 body

theorem recover_material (p : Profile) (A : MatA p) (m : Symbols p) (k : Buffer p .key) (e : Buffer p .enc) :
    recover p (material p A k) m e = roundTrip p A m (readSlots p .key k) (readSlots p .enc e) := rfl

/-- The entire failure event is identical for arbitrary messages and public
matrices on the same two fixed sampled noise buffers. -/
theorem failure_iff (p : Profile) (A A' : MatA p) (m m' : Symbols p) (k : Buffer p .key) (e : Buffer p .enc) :
    recover p (material p A k) m e ≠ m ↔ recover p (material p A' k) m' e ≠ m' := by
  simp only [recover_material,roundTrip_eq]
  let z := combined p (readSlots p .key k) (readSlots p .enc e)
  have zero (x : Symbols p) : recovered p x z = x ↔ ∀ i j,
      Decoding.dc (matrixWidth p) (symbolBits p) ((z i j).val:ℤ) = 0 := by
    change (fun i j => _) = (fun i j => x i j) ↔ _
    simp only [funext_iff,recovered, Decoding.dc_translate,Int.cast_natCast,ZMod.natCast_zmod_val,add_eq_right]
  exact not_congr ((zero m).trans (zero m').symm)

/-- Conditional failure probability for a fixed public/secret key pair. -/
def fail (p : Profile) (k : Key p) (m : Symbols p) : ℝ≥0∞ :=
  (draw p .enc).toOuterMeasure {e | recover p k m e ≠ m}

theorem worst_fixed (p : Profile) (A A' : MatA p) (k : Buffer p .key) (m : Symbols p) :
    worstMessage (fail p) (material p A k) = fail p (material p A' k) m := by
  have same (x : Symbols p) : fail p (material p A k) x = fail p (material p A' k) m :=
    congrArg (draw p .enc).toOuterMeasure (Set.ext fun e => failure_iff p A A' x m k e)
  unfold worstMessage
  rw [show (fail p (material p A k)) = (fun _ => fail p (material p A' k) m) from funext same]
  exact Finset.sup_const Finset.univ_nonempty _

private theorem mean_map {X Y : Type} [Fintype X] [Fintype Y] (q : PMF X) (f : X → Y) (w : Y → ℝ≥0∞) :
    mean (q.map f) w = mean q (fun x => w (f x)) := by
  simp only [mean,PMF.map_apply,tsum_fintype,Finset.sum_mul]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro x _
  simp [ite_mul]

private theorem mean_bind {X Y : Type} [Fintype X] [Fintype Y] (q : PMF X) (f : X → PMF Y) (w : Y → ℝ≥0∞) :
    mean (q.bind f) w = mean q (fun x => mean (f x) w) := by
  simp only [mean,PMF.bind_apply,tsum_fintype,Finset.sum_mul,Finset.mul_sum,mul_assoc]
  rw [Finset.sum_comm]

private theorem mean_const {X : Type} [Fintype X] (q : PMF X) (a : ℝ≥0∞) : mean q (fun _ => a) = a := by
  rw [mean, ← Finset.sum_mul, ← tsum_fintype (L := SummationFilter.unconditional _), q.tsum_coe, one_mul]

private theorem one_user (p : Profile) (q : PMF (Key p)) :
    multiUserFailure q (fail p) 1 = mean q (worstMessage (fail p)) := by
  unfold multiUserFailure
  have once (ks : Fin 1 → Key p) :
      Finset.univ.sup (fun i => worstMessage (fail p) (ks i)) = worstMessage (fail p) (ks 0) := by
    rw [show (Finset.univ : Finset (Fin 1)) = {0} by decide, Finset.sup_singleton]
  simp only [once]
  rw [← mean_map (sampleKeys q 1) (fun ks => ks 0) (worstMessage (fail p)),sampleKeys_marginal]

private instance bufferFintype (n : ℕ) : Fintype (Frodo.Ietf.Bytes n) :=
  Fintype.ofEquiv _ (SeededEncryption.bytesEquiv n)

/-- Equality between the one-user expected worst-message probability and the
two-query failure event for any fixed test matrix and message. -/
theorem one_user_eq (p : Profile) (mat : PMF (MatA p)) (A : MatA p) (m : Symbols p)
    (sk se : Frodo.Ietf.Bytes p.seedSEBytes) :
    multiUserFailure (keyLaw p mat) (fail p) 1 =
      (byteTree p (queries p sk se (roundTrip p A m)) ∅).toOuterMeasure {m' | m' ≠ m} := by
  rw [one_user,keyLaw,mean_bind]
  have hk (a : MatA p) : mean ((draw p .key).map (material p a)) (worstMessage (fail p)) =
      mean (draw p .key) (fun k => fail p (material p A k) m) := by
    rw [mean_map]
    exact congrArg (mean (draw p .key)) (funext fun k => worst_fixed p a A k m)
  change mean mat (fun a => mean ((draw p .key).map (material p a)) (worstMessage (fail p))) = _
  simp_rw [hk]
  rw [mean_const]
  have direct : byteTree p (queries p sk se (roundTrip p A m)) ∅ =
      (draw p .key).bind fun k => (draw p .enc).map (recover p (material p A k) m) := by
    simp only [queries,byteTree,byteQuery]
    apply congrArg (draw p .key).bind
    funext k
    have fresh : (OracleSpec.QueryCache.cacheQuery (∅ : Cache (profileSeed p) (slots p.n) ℤ)
        Domain.key sk (readSlots p .key k)) .enc se = none := by
      simp [show Domain.enc ≠ Domain.key by intro h; cases h]; rfl
    rw [fresh]
    rfl
  rw [direct,PMF.toOuterMeasure_bind_apply,tsum_fintype]
  simp only [PMF.toOuterMeasure_map_apply,mean,fail]
  rfl

abbrev tableBound (p : Profile) : ℝ := (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10)

/-- The one-user quantity is the probability of an honest fixed-message
round trip. Strictness in the user-scaled real bound needs a nonzero user count. -/
theorem multi_user (p : Profile) (mat : PMF (MatA p)) (u : ℕ) :
    (multiUserFailure (keyLaw p mat) (fail p) u).toReal ≤
      (u:ℝ)*(multiUserFailure (keyLaw p mat) (fail p) 1).toReal ∧
    (0 < u → (multiUserFailure (keyLaw p mat) (fail p) u).toReal < (u:ℝ)*tableBound p) := by
  let A : MatA p := fun _ _ => 0
  let m : Symbols p := fun _ _ => 0
  let seed : Frodo.Ietf.Bytes p.seedSEBytes := Vector.replicate _ 0
  let q := byteTree p (queries p seed seed (roundTrip p A m)) ∅
  have eq1 := one_user_eq p mat A m seed seed
  have hn : multiUserFailure (keyLaw p mat) (fail p) 1 ≠ ⊤ := by
    rw [eq1]
    change q.toOuterMeasure _ ≠ ⊤
    have h : q.toOuterMeasure Set.univ = 1 := by
      simpa only [PMF.toOuterMeasure_apply,Set.indicator_univ] using q.tsum_coe
    have htop : q.toOuterMeasure Set.univ < ⊤ := by rw [h]; simp
    exact ((q.toOuterMeasure.mono (Set.subset_univ _)).trans_lt htop).ne
  have h := multiUserFailure_le (keyLaw p mat) (fail p) u _ (one_user p (keyLaw p mat)).ge
  have hr := ENNReal.toReal_mono (ENNReal.mul_ne_top (by simp) hn) h
  rw [ENNReal.toReal_mul,ENNReal.toReal_natCast] at hr
  refine ⟨hr,?_⟩
  intro hu
  apply hr.trans_lt
  apply mul_lt_mul_of_pos_left _ (by exact_mod_cast hu)
  rw [eq1]
  exact roundTrip_failure p A m seed seed

end
end Frodo.Security.WorstMessage
