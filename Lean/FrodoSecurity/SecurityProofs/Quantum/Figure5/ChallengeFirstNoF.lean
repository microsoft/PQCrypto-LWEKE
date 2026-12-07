import SecurityProofs.Quantum.Figure5.QuantumXOF

/-! Exact one-user, one-challenge CCA security when the challenge comes first
and there is no direct F interface. The post-challenge view contains both G
tables and the entire real, challenge-excluding decapsulation function. -/
namespace Frodo.Security.Figure5ChallengeFirstNoF
open Frodo Figure5Profile Figure5QuantumCPA SHAKEMatrix Games
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6000
set_option maxHeartbeats 800000

abbrev Cipher (p : Profile) := Body p × Salt p
abbrev Secret (p : Profile) := Algebraic.Mat p.d p.n 8
abbrev Keypair (p : Profile) := Pub p × Secret p × Field p

/-- Both hashes are evaluated at the supplied ciphertext and salt. A failed
re-encryption selects the fallback secret exactly as in Figure 5. -/
def dec (base : Ietf.Primitives) (ks : Keypair p) (g : G₁ p) (h : G₂ p) (f : F p)
    (ct : Cipher p) : Field p :=
  let m := (pke p base).decrypt ks.2.1 ct.1
  let v := h (g ks.1,m,ct.2)
  let yes := f (ct.1,ct.2,v.2)
  let no := f (ct.1,ct.2,ks.2.2)
  if ct.1 = (pke p base).encrypt ks.1 m v.1 then yes else no

def allowed (base : Ietf.Primitives) (ks : Keypair p) (g : G₁ p) (h : G₂ p) (f : F p)
    (target ct : Cipher p) : Option (Field p) :=
  if ct = target then none else some (dec base ks g h f ct)

private def history (ct : Cipher p) : Hist 1 1 (Cipher p) := ⟨fun _ => [ct],fun _ => by simp⟩

/-- Agreement with the literal two-hash decapsulation of `saltedFO` and the
Figure 4 refusal rule, on every serialized table, key and queried ciphertext. -/
theorem fixed_allowed (base : Ietf.Primitives) (ks : Keypair p)
    (T : Tables (Field p) (Seed p) (Field p) (Field p)) (target ct : Cipher p) :
    let g := fun pk => T.G₁ (serialized p (.inl pk))
    let h := fun x => T.G₂ (serialized p (.inr (.inl x)))
    let f := fun x => T.F (serialized p (.inr (.inr x)))
    fixedTable T (allowedDecaps (saltedFO (pke p base) (wire p))
      (fun _ : Fin 1 => (ks.2.1,ks.1,ks.2.2,g ks.1)) (history target) 0 ct) =
      pure (allowed base ks g h f target ct) := by
  intro g h f
  simp only [allowedDecaps,history,List.mem_singleton,allowed]
  by_cases e : ct = target
  · simp only [e,if_pos,fixed_pure]
  · simp only [e,if_false,fixed_map]
    change some <$> fixedTable T (sfoDecAt (pke p base) (wire p) (_,_,_,_) ct) = _
    simp only [sfoDecAt,fixed_bind,fixed_g2,fixed_f,pure_bind,fixed_pure,map_pure]
    rfl

/-- Changing F at the encapsulation address has no effect even on the full
function that answers every permitted real decryption query. -/
theorem allowed_update (base : Ietf.Primitives) (ks : Keypair p)
    (g : G₁ p) (h : G₂ p) (f : F p) (c : Body p) (s : Salt p) (k z : Field p) :
    allowed base ks g h (Function.update f (c,s,k) z) (c,s) = allowed base ks g h f (c,s) := by
  funext ct
  by_cases banned : ct = (c,s)
  · simp [allowed,banned]
  · have off (v : Field p) : (ct.1,ct.2,v) ≠ (c,s,k) := by
      intro e
      exact banned (congrArg (fun x : Final p => (x.1,x.2.1)) e)
    simp only [allowed,banned,if_false,dec,Function.update_of_ne (off _)]

/-- Giving the continuation the complete oracle functions is sufficient for
arbitrarily many queries, adaptive choices, and quantum readout. No direct F
function is present. The first four arguments are public challenge data. -/
abbrev Continuation (p : Profile) (X : Type) :=
  Pub p → Body p → Salt p → Field p → G₁ p → G₂ p → (Cipher p → Option (Field p)) → PMF X

private def observer (base : Ietf.Primitives) (ks : Keypair p) (s : Salt p)
    (A : Continuation p X) : Observe p X :=
  fun g h f c z => A ks.1 c s z g h (allowed base ks g h f (c,s))

/-- The challenger samples one key pair, one plaintext, one salt, and three
independent transform oracles. The continuation starts after encapsulation. -/
def game (base : Ietf.Primitives) (keys : PMF (Keypair p)) (A : Continuation p X) (b : Bool) :=
  keys.bind fun ks => (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
    actual p base ks.1 m s b (observer base ks s A)

private theorem fixed_game (base : Ietf.Primitives) (ks : Keypair p) (m : Field p)
    (s : Salt p) (A : Continuation p X) :
    actual p base ks.1 m s true (observer base ks s A) = actual p base ks.1 m s false (observer base ks s A) := by
  have equal : programmed p base ks.1 m s true (observer base ks s A) =
      programmed p base ks.1 m s false (observer base ks s A) := by
    simp only [programmed,observer,if_true,Bool.false_eq_true,if_false,allowed_update]
  exact (actual_eq_programmed p base ks.1 m s true (observer base ks s A)).trans
    (equal.trans (actual_eq_programmed p base ks.1 m s false (observer base ks s A)).symm)

/-- Exact equality of the complete output distributions for every initial key
law and every continuation. No PKE hardness or correctness premise is needed. -/
theorem game_eq (base : Ietf.Primitives) (keys : PMF (Keypair p)) (A : Continuation p X) :
    game base keys A true = game base keys A false := by
  unfold game
  apply congrArg (PMF.bind keys); funext ks
  apply congrArg (PMF.bind (flat (Field p))); funext m
  apply congrArg (PMF.bind (flat (Salt p))); funext s
  exact fixed_game base ks m s A

/-- Real and ideal experiments using one table on the serialized, prescribed
XOF input/output interface, shared between encapsulation, G, and decapsulation. -/
def rawGame (base : Ietf.Primitives) (keys : PMF (Keypair p)) (A : Continuation p X) (b : Bool) :=
  keys.bind fun ks => (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
    (flat (Raw p)).bind fun t =>
      let o := restrictions p t
      let e := encaps p base o.1 o.2.1 o.2.2 ks.1 m s
      let after := observer base ks s A o.1 o.2.1 o.2.2 e.1.1
      if b then after e.2 else (flat (Field p)).bind after

theorem raw_law (base : Ietf.Primitives) (keys : PMF (Keypair p)) (A : Continuation p X) (b : Bool) :
    rawGame base keys A b = game base keys A b := by
  unfold rawGame game
  apply congrArg (PMF.bind keys); funext ks
  apply congrArg (PMF.bind (flat (Field p))); funext m
  apply congrArg (PMF.bind (flat (Salt p))); funext s
  exact xof_law p (fun g h f =>
    let e := encaps p base g h f ks.1 m s
    let after := observer base ks s A g h f e.1.1
    if b then after e.2 else (flat (Field p)).bind after)

theorem raw_game_eq (base : Ietf.Primitives) (keys : PMF (Keypair p)) (A : Continuation p X) :
    rawGame base keys A true = rawGame base keys A false := by
  simpa only [raw_law] using game_eq base keys A

/-- Seeded Figure 5 key generation with independent key noise, matrix seed,
and fallback, storing the public key and its matching decryption secret. -/
def honestKeys (p : Profile) (base : Ietf.Primitives) : PMF (Keypair p) :=
  (flat (Seed p)).bind fun r => (flat (Ietf.Bytes 16)).bind fun z => (flat (Field p)).map fun fb =>
    let o := AlgebraicIetf.ops p base
    let ks := Algebraic.pkeKeygen o (o.matrixSeed z) r
    (ks.1,ks.2,fb)

/-- The ordinary seeded public-key law is the public-key marginal. -/
theorem honest_public (p : Profile) (base : Ietf.Primitives) :
    (honestKeys p base).map Prod.fst = seededKeys p base := by
  simp only [honestKeys,seededKeys,PMF.map_bind,PMF.map_comp,Function.comp_def,PMF.map_const]
  simp only [PMF.map,PMF.bind_bind,PMF.pure_bind,Function.comp_apply,Function.comp_def,PMF.bind_const]
  rfl

/-- A shared address register for coherent access to G₁, G₂, and real
decapsulation. The refusal tag distinguishes the logged challenge from every
ordinary or implicitly rejected decryption. -/
abbrev QueryAddr (p : Profile) := Pub p ⊕ (Derive p ⊕ Cipher p)

def reply (g : G₁ p) (h : G₂ p) (d : Cipher p → Option (Field p)) :
    QueryAddr p → QROM.Word (width p+1)
  | .inl pk => pad _ (Figure5Wire.field (g pk))
  | .inr (.inl x) => pad _ (Figure5Wire.field (h x).1 ++ Figure5Wire.field (h x).2)
  | .inr (.inr ct) => match d ct with
    | none => pad _ [false]
    | some k => pad _ (true :: Figure5Wire.field k)

abbrev Gate (p : Profile) (W : Type) [Fintype W] :=
  let V := QROM.Ket (QueryAddr p) W (width p+1)
  V ≃ₗᵢ[ℂ] V

/-- The circuit can invoke its coherent shared oracle arbitrarily many times
on registers entangled with its workspace. Taking classical decapsulation
queries is a special case. The observed bit or transcript has the same law. -/
theorem coherent_eq {W : Type} [Fintype W] (base : Ietf.Primitives)
    (A : Pub p → Body p → Salt p → Field p → Gate p W → PMF X) :
    let run : Continuation p X := fun pk c s z g h d => A pk c s z (QROM.query (reply g h d))
    game base (honestKeys p base) run true = game base (honestKeys p base) run false :=
  game_eq base (honestKeys p base) _

end
end Frodo.Security.Figure5ChallengeFirstNoF
