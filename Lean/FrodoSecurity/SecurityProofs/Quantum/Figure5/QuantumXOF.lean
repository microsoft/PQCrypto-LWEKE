import SecurityProofs.Quantum.Figure5.QuantumIND

/-! A single ideal table of long XOF outputs on the actual serialized
transform addresses. G₁ and F return prefixes, while G₂ splits the long
output. The coherent interface asks the Figure 5 prescribed length; other
XOF addresses and other requested output lengths are outside this game. -/
namespace Frodo.Security.Figure5QuantumCPA
open Frodo Figure5Profile SHAKEMatrix Figure5Wire OracleComp
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 600000
set_option maxRecDepth 5000

def serialized (p : Profile) : Addr p → List Bool
  | .inl a => (wire p).pk a
  | .inr (.inl v) => (wire p).digest v.1 ++ (wire p).msg v.2.1 ++ (wire p).salt v.2.2
  | .inr (.inr v) => (wire p).ct v.1 ++ (wire p).salt v.2.1 ++ (wire p).key v.2.2

private theorem shapes (p : Profile) :
    8*p.secBytes+8*p.secBytes+8*p.saltBytes < 8*p.pkBytes ∧
      8*p.pkBytes < 8*(p.packedBytes 8 p.n+p.packedBytes 8 8)+8*p.saltBytes+8*p.secBytes := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

private theorem pk_len (p : Profile) (pk : Pub p) :
    (serialized p (.inl pk)).length = 8*p.pkBytes := field_length _

private theorem derive_len (p : Profile) (x : Derive p) :
    (serialized p (.inr (.inl x))).length = 8*p.secBytes+8*p.secBytes+8*p.saltBytes := by
  change (field x.1 ++ field x.2.1 ++ field x.2.2).length = _
  simp [Nat.add_assoc]

private theorem finish_len (p : Profile) (y : Final p) :
    (serialized p (.inr (.inr y))).length = 8*(p.packedBytes 8 p.n+p.packedBytes 8 8)+8*p.saltBytes+8*p.secBytes := by
  change (field _ ++ field y.2.1 ++ field y.2.2).length = _
  simp [Nat.add_assoc]

theorem serialized_injective (p : Profile) : Function.Injective (serialized p) := by
  rintro (pk | (x | y)) (pk' | (x' | y')) he
  · exact congrArg Sum.inl (pk_field_inj p he)
  · have h := congrArg List.length he
    rw [pk_len,derive_len] at h
    exact False.elim ((shapes p).1.ne h.symm)
  · have h := congrArg List.length he
    rw [pk_len,finish_len] at h
    exact False.elim ((shapes p).2.ne h)
  · have h := congrArg List.length he
    rw [derive_len,pk_len] at h
    exact False.elim ((shapes p).1.ne h)
  · exact congrArg (fun t => Sum.inr (Sum.inl t)) (derivation_address_inj p he)
  · have h := congrArg List.length he
    rw [derive_len,finish_len] at h
    exact False.elim (((shapes p).1.trans (shapes p).2).ne h)
  · have h := congrArg List.length he
    rw [finish_len,pk_len] at h
    exact False.elim ((shapes p).2.ne h.symm)
  · have h := congrArg List.length he
    rw [finish_len,derive_len] at h
    exact False.elim (((shapes p).1.trans (shapes p).2).ne h.symm)
  · exact congrArg (fun t => Sum.inr (Sum.inr t)) (finish_address_inj p he)

abbrev Input (p : Profile) := Set.range (serialized p)
def addrEquiv (p : Profile) : Addr p ≃ Input p := Equiv.ofInjective _ (serialized_injective p)
local instance inputFinite (p : Profile) : Fintype (Input p) := Fintype.ofEquiv _ (addrEquiv p)
abbrev Long (p : Profile) := Ietf.Bytes (p.secBytes+p.seedSEBytes)
abbrev Raw (p : Profile) := Input p → Long p

def splitBytes (n m : ℕ) : Ietf.Bytes (n+m) ≃ Ietf.Bytes n × Ietf.Bytes m where
  toFun := Ietf.splitAt
  invFun v := v.1 ++ v.2
  left_inv x := by
    apply Vector.ext; intro i hi
    by_cases h : i < n
    · simp [Vector.getElem_append,Ietf.splitAt,h]
    · simp [Vector.getElem_append,Ietf.splitAt,h,Nat.add_sub_of_le (Nat.le_of_not_lt h)]
  right_inv v := by
    apply Prod.ext <;> apply Vector.ext <;> intro i hi
    · simp [Ietf.splitAt,Vector.getElem_append,hi]
    · simp [Ietf.splitAt,Vector.getElem_append]

def short (p : Profile) (v : Long p) : Field p := (Ietf.splitAt v).1
def asPair (p : Profile) : Long p ≃ Pair p :=
  (Equiv.cast (congrArg Ietf.Bytes (Nat.add_comm p.secBytes p.seedSEBytes))).trans (splitBytes _ _)

def restrictions (p : Profile) (t : Raw p) : G₁ p × G₂ p × F p :=
  (fun pk => short p (t (addrEquiv p (.inl pk))),
   fun x => asPair p (t (addrEquiv p (.inr (.inl x)))),
   fun y => short p (t (addrEquiv p (.inr (.inr y)))))

open private Figure5FreshPKE.eval_uniform from SecurityProofs.Figure5.FreshPKEGame

open private SHAKEMatrix.flat_snd SHAKEMatrix.flat_pair SHAKEMatrix.map_table from SecurityProofs.Shared.SHAKEMatrix

private theorem short_law (p : Profile) : (flat (Long p)).map (short p) = flat (Field p) := by
  let e := (splitBytes p.secBytes p.seedSEBytes).trans (Equiv.prodComm _ _)
  change (flat (Long p)).map (Prod.snd ∘ e) = _
  rw [← PMF.map_comp,flat_equiv,SHAKEMatrix.flat_snd]

private def partition (p : Profile) : Raw p ≃ (Pub p → Long p) × (Derive p → Long p) × (Final p → Long p) :=
  (((addrEquiv p).symm.arrowCongr (Equiv.refl _)).trans (Equiv.sumArrowEquivProdArrow _ _ _)).trans
    (Equiv.prodCongr (Equiv.refl _) (Equiv.sumArrowEquivProdArrow _ _ _))

private theorem triple {A B C Y : Type} [Fintype A] [Nonempty A] [Fintype B] [Nonempty B]
    [Fintype C] [Nonempty C] (K : A → B → C → PMF Y) :
    (flat (A × B × C)).bind (fun u => K u.1 u.2.1 u.2.2) =
      (flat A).bind fun a => (flat B).bind fun b => (flat C).bind (K a b) := by
  rw [← SHAKEMatrix.flat_pair A (B × C),← SHAKEMatrix.flat_pair B C]
  simp [PMF.bind_bind,PMF.bind_map,Function.comp_def]

/-- One uniform table on wire bitstrings, with the long reply shortened at
the point of use, has exactly the joint law of the three ideal channels.
The continuation may run any coherent circuit against all its entries. -/
theorem xof_law (p : Profile) {Y : Type} (K : G₁ p → G₂ p → F p → PMF Y) :
    (flat (Raw p)).bind (fun t => let v := restrictions p t; K v.1 v.2.1 v.2.2) =
      (flat (G₁ p)).bind fun g => (flat (G₂ p)).bind fun h => (flat (F p)).bind (K g h) := by
  let k (g : Pub p → Long p) (h : Derive p → Long p) (f : Final p → Long p) :=
    K (fun x => short p (g x)) (fun x => asPair p (h x)) (fun x => short p (f x))
  change (flat (Raw p)).bind ((fun u => k u.1 u.2.1 u.2.2) ∘ partition p) = _
  rw [← PMF.bind_map,flat_equiv,triple]
  have one := SHAKEMatrix.map_table (I:=Pub p) (short p) (short_law p)
  have two := SHAKEMatrix.map_table (I:=Derive p) (asPair p) (flat_equiv (asPair p))
  have three := SHAKEMatrix.map_table (I:=Final p) (short p) (short_law p)
  rw [←one,←two,←three]
  simp only [PMF.bind_map,Function.comp_def,k]

variable {p : Profile} {W : Type} [Fintype W] {q : ℕ}

def xofGame (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
    (flat (Raw p)).bind fun t =>
      let v := restrictions p t
      let e := encaps p base v.1 v.2.1 v.2.2 pk m s
      let observe := fun z => readout (A pk e.1.1 s z) (oracle p v.1 v.2.1 v.2.2)
      if b then observe e.2 else (flat (Field p)).bind observe

theorem xof_game (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (b : Bool) :
    xofGame base keys A b = kemGame base keys A b := by
  unfold xofGame kemGame actual
  congr 1; funext pk; congr 1; funext m; congr 1; funext s
  exact xof_law p (fun g h f =>
    let e := encaps p base g h f pk m s
    let observe := fun z => readout (A pk e.1.1 s z) (oracle p g h f)
    if b then observe e.2 else (flat (Field p)).bind observe)

/-- The ordinary seeded key law here is the public-key marginal of the
existing profile game, including its original seed-generation coins. -/
theorem seeded_keys_eq (p : Profile) (base : Ietf.Primitives) :
    (evalDist (Prod.fst <$> (pke p base).keygen)).run = (seededKeys p base).map some := by
  let key (rs : Seed p × Ietf.Bytes 16) : Pub p × Algebraic.Mat p.d p.n 8 :=
    Algebraic.pkeKeygen (AlgebraicIetf.ops p base) ((AlgebraicIetf.ops p base).matrixSeed rs.2) rs.1
  rw [map_eq_bind_pure_comp]
  change (evalDist (((coins p) >>= fun rs => pure (key rs)) >>= fun k => pure k.1)).run = _
  simp only [coins, bind_assoc, pure_bind, Figure5FreshPKE.eval_uniform, evalDist_pure,
    seededKeys, PMF.map_bind]
  apply congrArg ((flat (Seed p)).bind)
  funext r
  erw [PMF.map_comp] <;> rfl

theorem xof_ind (base : Ietf.Primitives) (A : Attack p W q) (pos : 0 < q) :
    |Hybrid.win (xofGame base (seededKeys p base) A true) - Hybrid.win (xofGame base (seededKeys p base) A false)| ≤
      let δ := (Fintype.card (Field p) : ℝ)⁻¹
      2*q*(Real.sqrt (seededAdv base (seededKeys p base) (indTester (recover A pos true)) + δ) +
        Real.sqrt δ + Real.sqrt (seededAdv base (seededKeys p base) (indTester (recover A pos false)) + δ)) := by
  simpa only [xof_game] using single_target_ind base (seededKeys p base) A pos

end
end Frodo.Security.Figure5QuantumCPA
