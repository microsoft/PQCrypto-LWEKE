import SecurityProofs.Figure5.CoeffPKE

/-! Figure 5 with a shared public coefficient oracle. Freezing its answers
recovers the ordinary salted transform, with both final hashes in decapsulation. -/
namespace Frodo.Security.Figure5CoeffKEM
open Frodo Ietf Games OracleComp OracleSpec Figure5Profile AdaptiveNoise USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bytesSampler

abbrev Hash (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
abbrev Oracles (p : Profile) := Hash p ++ₒ NoiseTape.Expand p
abbrev Secret (p : Profile) := Figure5CoeffPKE.SK p × Pub p × Field p × Field p

private def hash (p : Profile) (i : HashIndex) (x : List Bool) :
    PublicComp (Oracles p) ((Hash p).range i) :=
  match i with
  | .G₁ => OracleComp.lift (query (spec:=PublicOracles (Oracles p)) (.inr (.inl HashIndex.G₁)) x)
  | .G₂ => OracleComp.lift (query (spec:=PublicOracles (Oracles p)) (.inr (.inl HashIndex.G₂)) x)
  | .F => OracleComp.lift (query (spec:=PublicOracles (Oracles p)) (.inr (.inl HashIndex.F)) x)

private def row (p : Profile) (d : Domain) (s : Seed p) :
    PublicComp (Oracles p) ((NoiseTape.Expand p).range d) :=
  OracleComp.lift (query (spec:=PublicOracles (Oracles p)) (.inr (.inr d)) s)

def K (p : Profile) (base : Primitives) :
    Games.KEM (Oracles p) (Pub p) (Secret p) (Body p × Salt p) (Field p) where
  keygen := do
    let (r,z) ← liftM (coins p)
    let t ← row p .key r
    let (pk,sk) := Figure5CoeffPKE.keyAt p base z t
    let s ← liftM (uniform (Field p))
    let d ← hash p .G₁ ((wire p).pk pk)
    return (pk,sk,pk,s,d)
  encaps pk := do
    let msg ← liftM (uniform (Field p))
    let salt ← liftM (uniform (Salt p))
    let d ← hash p .G₁ ((wire p).pk pk)
    let rk ← hash p .G₂ ((wire p).digest d ++ (wire p).msg msg ++ (wire p).salt salt)
    let t ← row p .enc rk.1
    let ct := Figure5CoeffPKE.encAt p base pk msg t
    let ss ← hash p .F ((wire p).ct ct ++ (wire p).salt salt ++ (wire p).key rk.2)
    return ((ct,salt),ss)
  decaps sk ct := do
    let (s,pk,fallback,d) := sk
    let (c,salt) := ct
    let msg := Algebraic.decrypt (AlgebraicIetf.ops p base) s c
    let rk ← hash p .G₂ ((wire p).digest d ++ (wire p).msg msg ++ (wire p).salt salt)
    let pre := (wire p).ct c ++ (wire p).salt salt
    let a ← hash p .F (pre ++ (wire p).key rk.2)
    let b ← hash p .F (pre ++ (wire p).fallback fallback)
    let t ← row p .enc rk.1
    return if c = Figure5CoeffPKE.encAt p base pk msg t then a else b

def fixPublic (p : Profile) (T : NoiseTape.Tables p) (A : PublicComp (Oracles p) X) :
    PublicComp (Hash p) X :=
  simulateQ (⟨fun | query (.inl n) x => OracleComp.lift (query (spec:=PublicOracles (Hash p)) (.inl n) x)
                   | query (.inr (.inl i)) x => OracleComp.lift (query (spec:=PublicOracles (Hash p)) (.inr i) x)
                   | query (.inr (.inr d)) s => pure (T d s)⟩ : QueryImpl _ _) A

private theorem fix_bind (p : Profile) (T : NoiseTape.Tables p) (A : PublicComp (Oracles p) X)
    (f : X → PublicComp (Oracles p) Y) :
    fixPublic p T (A >>= f) = (fixPublic p T A >>= fun x => fixPublic p T (f x)) := simulateQ_bind ..

private theorem fix_pure (p : Profile) (T : NoiseTape.Tables p) (x : X) :
    fixPublic p T (pure x) = pure x := simulateQ_pure ..

private theorem fix_coins (p : Profile) (T : NoiseTape.Tables p) (d : ProbComp X) :
    fixPublic p T (liftM d) = liftM d := by
  induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n x k ih =>
    change simulateQ _ (OracleComp.lift (query (spec:=PublicOracles (Oracles p)) (.inl n) x) >>= _) = _
    erw [simulateQ_query_bind]
    exact congrArg _ (funext ih)

private theorem fix_hash (p : Profile) (T : NoiseTape.Tables p) (i : HashIndex) (x : List Bool) :
    fixPublic p T (hash p i x) = hquery i x := by
  cases i <;> exact simulateQ_query _ _

private theorem fix_row (p : Profile) (T : NoiseTape.Tables p) (d : Domain) (s : Seed p) :
    fixPublic p T (row p d s) = pure (T d s) := simulateQ_query _ _

private theorem fix_key (p : Profile) (T : NoiseTape.Tables p) (s : Seed p) :
    fixPublic p T (row p .key s) = pure (T .key s) := fix_row p T .key s

private theorem fix_enc (p : Profile) (T : NoiseTape.Tables p) (s : Seed p) :
    fixPublic p T (row p .enc s) = pure (T .enc s) := fix_row p T .enc s

private theorem lift_bind (p : Profile) (d : ProbComp X) (f : X → ProbComp Y) :
    (liftM (d >>= f) : PublicComp (Hash p) Y) = (liftM d >>= fun x => liftM (f x)) :=
  OracleComp.liftComp_bind _ _ _

private theorem lift_pure (p : Profile) (x : X) :
    (liftM (pure x : ProbComp X) : PublicComp (Hash p) X) = pure x := rfl

theorem fixed_keygen (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) :
    fixPublic p T (K p base).keygen = (saltedFO (Figure5CoeffPKE.frozen p base T) (wire p)).keygen := by
  simp only [K,saltedFO,sfoKeyAt,Figure5CoeffPKE.frozen,lift_bind,bind_assoc,
    fix_bind,fix_coins,fix_hash,fix_key,fix_enc,fix_pure,lift_pure,pure_bind]
  apply congrArg _
  funext ⟨r,z⟩
  rfl

theorem fixed_encaps (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (pk : Pub p) :
    fixPublic p T ((K p base).encaps pk) =
      (saltedFO (Figure5CoeffPKE.frozen p base T) (wire p)).encaps pk := by
  simp only [K,saltedFO,sfoEncAt,Figure5CoeffPKE.frozen,fix_bind,fix_coins,fix_hash,fix_key,fix_enc,fix_pure,pure_bind]
  apply congrArg _; funext msg
  apply congrArg _; funext salt
  apply congrArg _; funext d
  apply congrArg _; funext ⟨r,k⟩
  rfl

theorem fixed_decaps (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (sk : Secret p) (ct : Body p × Salt p) :
    fixPublic p T ((K p base).decaps sk ct) =
      (saltedFO (Figure5CoeffPKE.frozen p base T) (wire p)).decaps sk ct := by
  simp only [K,saltedFO,sfoDecAt,Figure5CoeffPKE.frozen,fix_bind,fix_hash,fix_key,fix_enc,fix_pure,pure_bind]
  apply congrArg _
  funext ⟨r,k⟩
  rfl

def weight (k e g f : ℕ) : ℕ ⊕ (HashIndex ⊕ Domain) → ℕ
  | .inr (.inr .key) => k
  | .inr (.inr .enc) => e
  | .inr (.inl .G₂) => g
  | .inr (.inl .F) => f
  | _ => 0

private theorem coins_free (p : Profile) (k e g f : ℕ) (d : ProbComp X) :
    Within (weight k e g f) (liftM d : PublicComp (Oracles p) X) 0 := by
  induction d using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i t h ih => exact ⟨le_rfl,ih⟩

private theorem bind_coins (p : Profile) (k e g f : ℕ) (d : ProbComp X)
    (h : X → PublicComp (Oracles p) Y) (q : ℕ) (ok : ∀ x, Within (weight k e g f) (h x) q) :
    Within (weight k e g f) (liftM d >>= h) q := by
  simpa only [Nat.zero_add] using Within.bind (coins_free p k e g f d) ok

theorem keygen_budget (p : Profile) (base : Primitives) (k e g f : ℕ) :
    Within (weight k e g f) (K p base).keygen k := by
  unfold K
  apply bind_coins
  intro ⟨r,z⟩
  refine ⟨le_rfl,fun t => ?_⟩
  apply bind_coins
  exact fun _ => ⟨Nat.zero_le _,fun _ => trivial⟩

theorem encaps_budget (p : Profile) (base : Primitives) (pk : Pub p) (k e g f : ℕ) :
    Within (weight k e g f) ((K p base).encaps pk) (g+f+e) := by
  unfold K
  apply bind_coins; intro msg
  apply bind_coins; intro salt
  have hg : g ≤ g+f+e := by omega
  have he : e ≤ g+f+e-g := by omega
  have hf : f ≤ g+f+e-g-e := by omega
  exact ⟨Nat.zero_le _,fun _ => ⟨hg,fun _ => ⟨he,fun _ => ⟨hf,fun _ => trivial⟩⟩⟩⟩

theorem decaps_budget (p : Profile) (base : Primitives) (sk : Secret p) (ct : Body p × Salt p)
    (k e g f : ℕ) : Within (weight k e g f) ((K p base).decaps sk ct) (g+2*f+e) := by
  unfold K
  have hg : g ≤ g+2*f+e := by omega
  have hf₁ : f ≤ g+2*f+e-g := by omega
  have hf₂ : f ≤ g+2*f+e-g-f := by omega
  have he : e ≤ g+2*f+e-g-f-f := by omega
  exact ⟨hg,fun _ => ⟨hf₁,fun _ => ⟨hf₂,fun _ => ⟨he,fun _ => trivial⟩⟩⟩⟩

end
end Frodo.Security.Figure5CoeffKEM
