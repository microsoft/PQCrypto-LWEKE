import SecurityProofs.Shared.PMFLaws
import SecurityProofs.Shared.AdaptiveNoise
import SecurityProofs.Correctness.FailureBounds

/-! Honest decryption under fresh, domain-separated ideal expansion buffers. -/
namespace Frodo.Security.HonestBytes
open AdaptiveNoise SampleBudget FailureLaw Spreadness CorrectnessBudget
open scoped Classical ENNReal BigOperators
noncomputable section

private def pair (p : PMF X) (q : PMF Y) := p.bind fun x => q.map (Prod.mk x)

private theorem pair_atom (p : PMF X) (q : PMF Y) (x : X) (y : Y) :
    pair p q (x,y) = p x * q y := by
  rw [pair,PMF.bind_apply,tsum_eq_single x]
  · rw [PMF.map_apply,tsum_eq_single y]
    · simp
    · intro a ha; simp [Ne.symm ha]
  · intro z hz
    simp [PMF.map_apply,hz,Ne.symm hz]

private theorem map_equiv_mass (a : PMF X) (e : X ≃ Y) (y : Y) :
    a.map e y = a (e.symm y) := PMFLaws.map_equiv_apply e a y

private theorem draws_ind (p : PMF X) (n : ℕ) : Draws p n = Hybrid.inds n (fun _ => p) := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [Draws,sampleKeys,Hybrid.inds] at ih ⊢; rw [ih]

private abbrev Block (n : ℕ) (X : Type) := Fin 8 → Fin n → X
private abbrev blocks (p : PMF X) (n : ℕ) := Draws (Draws p n) 8

private theorem blocks_atom (p : PMF X) (n : ℕ) (a : Block n X) :
    blocks p n a = ∏ i, ∏ j, p (a i j) := by
  simp only [blocks,draws_ind,Hybrid.inds_apply]

private def packK {n : ℕ} : (Block n X × Block n X) ≃ (KeySlot n → X) where
  toFun v
    | .inl (h,j) => v.1 j h
    | .inr (h,j) => v.2 j h
  invFun k := (fun j h => k (keyS h j),fun j h => k (keyE h j))
  left_inv _ := rfl
  right_inv _ := by funext t; rcases t with ⟨h,j⟩ | ⟨h,j⟩ <;> rfl

private def packE {n : ℕ} : (Block n X × Block n X × Block 8 X) ≃ (EncSlot n → X) where
  toFun v
    | .inl (i,h) => v.1 i h
    | .inr (.inl (i,h)) => v.2.1 i h
    | .inr (.inr (i,j)) => v.2.2 i j
  invFun e := (fun i h => e (encS' i h),fun i h => e (encE' i h),fun i j => e (encE'' i j))
  left_inv _ := rfl
  right_inv _ := by funext t; rcases t with ⟨i,h⟩ | ⟨i,h⟩ | ⟨i,j⟩ <;> rfl

private abbrev tuple (p : PMF X) (n : ℕ) (d : Domain) :=
  (Hybrid.inds (Fintype.card (slots n d)) (fun _ => p)).map (asSlots (slots n) d)

private theorem key_law (p : PMF X) (n : ℕ) :
    tuple p n .key = (pair (blocks p n) (blocks p n)).map packK := by
  ext y
  rw [typed_atom,map_equiv_mass]
  change _ = pair _ _ (fun j h => y (keyS h j),fun j h => y (keyE h j))
  rw [pair_atom,blocks_atom,blocks_atom]
  simp only [slots,KeySlot,Fintype.prod_sum_type,Fintype.prod_prod_type,keyS,keyE]
  congr 1 <;> apply Finset.prod_comm

private theorem enc_law (p : PMF X) (n : ℕ) :
    tuple p n .enc = (pair (blocks p n) (pair (blocks p n) (blocks p 8))).map packE := by
  ext y
  rw [typed_atom,map_equiv_mass]
  change _ = pair _ _ ((fun i h => y (encS' i h)),((fun i h => y (encE' i h)),(fun i j => y (encE'' i j))))
  rw [pair_atom,pair_atom,blocks_atom,blocks_atom,blocks_atom]
  simp only [slots,EncSlot,Fintype.prod_sum_type,Fintype.prod_prod_type,encS',encE',encE'']

/-- The accumulated ring noise using the five fields of the typed expansions. -/
def noise {R : Type} [CommRing R] (k : KeySlot n → R) (e : EncSlot n → R) : Square R :=
  fun i j => (∑ h, e (encS' i h) * k (keyE h j)) + e (encE'' i j) - (∑ h, e (encE' i h) * k (keyS h j))

theorem noise_law {R : Type} [CommRing R] (p : PMF R) (n : ℕ) :
    mix noise (tuple p n .key) (tuple p n .enc) = law p n := by
  rw [key_law,enc_law]
  simp only [law,products,errors,mix,pair,PMF.bind_map,PMF.map_bind,PMF.map_comp,PMF.bind_bind,Function.comp_def]
  set b := blocks p n
  set sq := blocks p 8
  change (b.bind fun s => b.bind fun e => b.bind fun se => b.bind fun ee => sq.map fun es =>
      noise (packK (s,e)) (packE (se,ee,es))) = _
  -- Put the S′, E and E″ draws before E′ and S, as in FailureLaw.law.
  conv_lhs =>
    enter [2,s]
    rw [PMF.bind_comm b b]
  rw [PMF.bind_comm b b]
  apply congrArg b.bind
  funext se
  rw [PMF.bind_comm b b]
  apply congrArg b.bind
  funext e
  change (b.bind fun s => b.bind fun ee => sq.bind fun es =>
      PMF.pure (noise (packK (s,e)) (packE (se,ee,es)))) = _
  conv_lhs =>
    enter [2,s]
    rw [PMF.bind_comm b sq]
  rw [PMF.bind_comm b sq]
  apply congrArg sq.bind
  funext es
  rw [PMF.bind_comm b b]
  rfl

private theorem tuple_map (p : PMF X) (f : X → Y) (n : ℕ) (d : Domain) :
    (tuple p n d).map (fun k i => f (k i)) = tuple (p.map f) n d := by
  rw [tuple,PMF.map_comp,tuple,← Hybrid.inds_map _ (fun _ => p) (fun _ => f),PMF.map_comp]
  rfl

/-- The key and encryption seeds may even have the same bytes. Their tags differ. -/
def queries (p : Frodo.KEM.Profile) (sk se : Frodo.Ietf.Bytes p.seedSEBytes)
    (f : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → X) :
    Program (profileSeed p) (slots p.n) ℤ X :=
  .roll (OracleSpec.query (spec:=profileOracle p) (Sum.inl Domain.key) sk) fun k =>
  .roll (OracleSpec.query (spec:=profileOracle p) (Sum.inl Domain.enc) se) fun e => .pure (f k e)

theorem two_buffers (p : Frodo.KEM.Profile) (sk se : Frodo.Ietf.Bytes p.seedSEBytes)
    (f : (KeySlot p.n → ℤ) → (EncSlot p.n → ℤ) → X) :
    byteTree p (queries p sk se f) ∅ = mix f (tuple (signedLaw p) p.n .key) (tuple (signedLaw p) p.n .enc) := by
  rw [byteTree_eq]
  simp only [queries,runTree,runQuery,mix,tuple,PMF.bind_map,PMF.map_comp]
  apply congrArg (Hybrid.inds _ _).bind
  funext k
  have fresh : (OracleSpec.QueryCache.cacheQuery (∅ : Cache (profileSeed p) (slots p.n) ℤ)
      Domain.key sk (asSlots (slots p.n) .key k)) .enc se = none := by
    simp [show Domain.enc ≠ Domain.key by intro h; cases h]; rfl
  rw [fresh]
  rfl

private theorem size (p : Frodo.KEM.Profile) : dimension (SamplerLaw.level p) = p.n := by
  rcases p with ⟨l,v,g⟩; cases l <;> rfl

private local instance finPowCommRing (d : ℕ) : CommRing (Fin (2 ^ d)) :=
  Fin.instCommRing (2 ^ d)

def combined (p : Frodo.KEM.Profile) (k : KeySlot p.n → ℤ) (e : EncSlot p.n → ℤ) :
    Square (RingElt (SamplerLaw.level p)) :=
  noise (fun i => (k i : RingElt (SamplerLaw.level p))) (fun i => (e i : RingElt (SamplerLaw.level p)))

theorem combined_law (p : Frodo.KEM.Profile) (sk se : Frodo.Ietf.Bytes p.seedSEBytes) :
    byteTree p (queries p sk se (combined p)) ∅ = law (errorLaw (SamplerLaw.level p)) (dimension (SamplerLaw.level p)) := by
  rw [size,two_buffers,←noise_law]
  let cast := Int.castRingHom (RingElt (SamplerLaw.level p))
  have hc : (signedLaw p).map cast = errorLaw (SamplerLaw.level p) := FailureIntegral.noise_cast _
  rw [←hc,← tuple_map,← tuple_map]
  simp only [mix, PMF.bind_map,PMF.map_comp, Function.comp_def]
  rfl

/-- Probability that at least one of the 64 entries decodes incorrectly,
when the two actual typed ideal-byte oracle queries drive the five noise matrices. -/
theorem honest_failure (p : Frodo.KEM.Profile) (sk se : Frodo.Ietf.Bytes p.seedSEBytes)
    (msg : Fin 8 → Fin 8 → ℤ) :
    let l := SamplerLaw.level p
    ((byteTree p (queries p sk se (combined p)) ∅).toOuterMeasure {a | ∃ i j,
      Decoding.dc (width l) (messageBits l)
        (Decoding.ec (width l) (messageBits l) (msg i j) + ((a i j).val:ℤ)) ≠
          (msg i j : ZMod (2^messageBits l))}).toReal < (2:ℝ)^(-(FailureBounds.failureTenths l : ℝ)/10) := by
  intro l
  rw [combined_law]
  exact FailureBounds.every_profile_strict p msg

abbrev matrixWidth (p : Frodo.KEM.Profile) := width (SamplerLaw.level p)
abbrev symbolBits (p : Frodo.KEM.Profile) := messageBits (SamplerLaw.level p)
theorem profile_widths (p : Frodo.KEM.Profile) : matrixWidth p = p.d ∧ symbolBits p = p.b := by
  rcases p with ⟨l,v,g⟩; cases l <;> exact ⟨rfl,rfl⟩

abbrev Symbols (p : Frodo.KEM.Profile) := Square (ZMod (2^symbolBits p))

def domains (p : Frodo.KEM.Profile) : Frodo.Algebraic.Domains :=
  ⟨Unit,Unit,Unit,Symbols p,Unit,Unit,Unit⟩

/-- Algebraic PKE supplied with the two typed noise replies, the chosen public
matrix, and the Appendix B symbol encoder and decoder. -/
def operations (p : Frodo.KEM.Profile) (A : Frodo.Algebraic.Mat (matrixWidth p) p.n p.n)
    (k : KeySlot p.n → ℤ) (e : EncSlot p.n → ℤ) : Frodo.Algebraic.Ops (matrixWidth p) p.n (domains p) where
  matrixSeed _ := ()
  gen _ := A
  keyNoise _ := (fun i j => (k (keyS i j):RingElt (SamplerLaw.level p)),
                   fun i j => (k (keyE i j):RingElt (SamplerLaw.level p)))
  encNoise _ := (fun i j => (e (encS' i j):RingElt (SamplerLaw.level p)),
                   fun i j => (e (encE' i j):RingElt (SamplerLaw.level p)),
                   fun i j => (e (encE'' i j):RingElt (SamplerLaw.level p)))
  encode m i j := (Decoding.ec (matrixWidth p) (symbolBits p) (m i j).val : RingElt (SamplerLaw.level p))
  decode c i j := Decoding.dc (matrixWidth p) (symbolBits p) (c i j).val
  hashPK _ := ()
  derive _ _ _ := ((),())
  finish _ _ := ()

private theorem fold_sum {d : ℕ} (x y : Fin n → Fin (2^d)) :
    Fin.foldl n (fun z h => z+x h*y h) 0 = ∑ h, x h * y h := by
  induction n with
  | zero => simp
  | succ n ih => rw [Fin.foldl_succ_last,Fin.sum_univ_castSucc,ih]

private theorem same_residue {d b : ℕ} (hbd : b ≤ d) (x y : ℤ)
    (h : (x : Fin (2^d)) = (y : Fin (2^d))) : Decoding.dc d b x = Decoding.dc d b y := by
  have hmod := congrArg (ZMod.finEquiv (2^d)) h
  simp only [map_intCast] at hmod
  rcases (ZMod.intCast_eq_intCast_iff_dvd_sub x y _).mp hmod with ⟨t,ht⟩
  push_cast at ht
  have hy : y = x + t * (2:ℤ)^d := by linarith [mul_comm t ((2:ℤ)^d)]
  rw [hy,Decoding.dc_periodic hbd]

def recovered (p : Frodo.KEM.Profile) (m : Symbols p) (z : Square (RingElt (SamplerLaw.level p))) : Symbols p :=
  fun i j => Decoding.dc (matrixWidth p) (symbolBits p) (Decoding.ec (matrixWidth p) (symbolBits p) (m i j).val + ((z i j).val : ℤ))

/-- Actual keygen, encryption and decryption in the algebraic specification. -/
def roundTrip (p : Frodo.KEM.Profile) (A : Frodo.Algebraic.Mat (matrixWidth p) p.n p.n)
    (m : Symbols p) (k : KeySlot p.n → ℤ) (e : EncSlot p.n → ℤ) : Symbols p :=
  let o := operations p A k e
  let keys := Frodo.Algebraic.pkeKeygen o () ()
  Frodo.Algebraic.decrypt o keys.2 (Frodo.Algebraic.encrypt o keys.1 m ())

theorem roundTrip_eq (p : Frodo.KEM.Profile) (A : Frodo.Algebraic.Mat (matrixWidth p) p.n p.n)
    (m : Symbols p) (k : KeySlot p.n → ℤ) (e : EncSlot p.n → ℤ) :
    roundTrip p A m k e = recovered p m (combined p k e) := by
  refine (PKECorrectness.decrypt_eq_decode_noise (operations p A k e) () () () m).trans ?_
  funext i j
  have width_ok : symbolBits p ≤ matrixWidth p := by unfold symbolBits matrixWidth; cases SamplerLaw.level p <;> decide
  apply same_residue width_ok
  simp only [Int.cast_natCast,Fin.cast_val_eq_self,Int.cast_add]
  change (Decoding.ec (matrixWidth p) (symbolBits p) (m i j).val : RingElt (SamplerLaw.level p)) +
    (Fin.foldl p.n (fun z h => z + (e (encS' i h) : RingElt _) * (k (keyE h j):RingElt _)) 0 +
     (e (encE'' i j):RingElt _) -
      Fin.foldl p.n (fun z h => z + (e (encE' i h):RingElt _) * (k (keyS h j):RingElt _)) 0) = _
  simp only [fold_sum,combined,noise]

/-- A strict error bound at the algebraic PKE entry points, for arbitrary
public matrices, messages, and choices of the two domain-separated seeds. -/
theorem roundTrip_failure (p : Frodo.KEM.Profile) (A : Frodo.Algebraic.Mat (matrixWidth p) p.n p.n)
    (m : Symbols p) (sk se : Frodo.Ietf.Bytes p.seedSEBytes) :
    ((byteTree p (queries p sk se (roundTrip p A m)) ∅).toOuterMeasure {m' | m' ≠ m}).toReal <
      (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) := by
  have same : byteTree p (queries p sk se (roundTrip p A m)) ∅ =
      (byteTree p (queries p sk se (combined p)) ∅).map (recovered p m) := by
    rw [two_buffers,two_buffers]
    simp only [mix,PMF.map_bind,PMF.map_comp,Function.comp_def,roundTrip_eq]
  rw [same,PMF.toOuterMeasure_map_apply]
  have event : (recovered p m) ⁻¹' {m' | m' ≠ m} = {a | ∃ i j,
      Decoding.dc (matrixWidth p) (symbolBits p) (Decoding.ec (matrixWidth p) (symbolBits p) (m i j).val + ((a i j).val:ℤ)) ≠
        (((m i j).val:ℤ) : ZMod (2^symbolBits p))} := by
    ext z
    simp only [Set.mem_preimage,Set.mem_setOf_eq,Int.cast_natCast,ZMod.natCast_zmod_val]
    change (fun i j => _) ≠ m ↔ _
    simp [funext_iff,recovered]
  rw [event]
  exact honest_failure p sk se (fun i j => (m i j).val)

end
end Frodo.Security.HonestBytes
