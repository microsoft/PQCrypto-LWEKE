import SecurityProofs.Figure5.DecapExclusion
import SecurityProofs.Shared.NoiseTapeBudget

/-! Monitor a Figure 5 challenge whose complete ciphertext occurred in an
earlier permitted decapsulation, under any user. Keep all public ROM calls
and the Figure 4 cap and refusal rules. -/
namespace Frodo.Security.Figure5Earlier
open Games OracleSpec OracleComp Figure5Game
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M Salt D R K S SS α : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

def encBody (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) (m : M) (s : Salt) :
    PublicComp (hashSpec D R K SS) (C × SS) := do
  let digest ← hquery .G₁ (w.pk pk)
  let (r,k) ← hquery .G₂ (w.digest digest ++ w.msg m ++ w.salt s)
  let c := P.encrypt pk m r
  let v ← hquery .F (w.ct c ++ w.salt s ++ w.key k)
  return (c,v)

theorem body_enc (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) (m : M) (s : Salt) :
    (do let (c,v) ← encBody (SS:=SS) P w pk m s; return ((c,s),v)) =
      sfoEncAt P w pk m s := by
  simp only [encBody,sfoEncAt,bind_assoc,pure_bind]

def play (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (b : Bool)
    (ks : Keys u PK SK S D) (stop : Bool) (A : OracleComp (Source u D R K SS C Salt) α)
    (post : α → Bool) : Hist u cap (C × Salt) → List (C × Salt) → PublicComp (hashSpec D R K SS) Bool :=
  A.construct' (fun z _ _ => pure (post z)) (fun i x _ next h seen => match i,x,next with
    | .inl j,x,k => OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) j x) >>= fun y => k y h seen
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← liftM (uniform M)
        let s ← liftM (uniform Salt)
        let (c,v) ← encBody P w (ks j).1 m s
        if stop && decide ((c,s) ∈ seen) then return true
        let fresh ← liftM (uniform SS)
        k ((c,s),if b then fresh else v) (h.record j (c,s) room) seen
      else failure
    | .inr (.inr ()),(j,ct),k => do
        let z ← allowedDecaps (saltedFO P w) (fun i => (ks i).2) h j ct
        k z h (if ct ∈ h.entries j then seen else ct :: seen))
    (fun _ _ => failure)

def branch (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (u cap : ℕ)
    (b stop : Bool) (A : Attack u PK D R K SS C Salt) (post : Bool → Bool) :
    PublicComp (hashSpec D R K SS) Bool := do
  let ks ← drawKeys (saltedFO (SS:=SS) P w).keygen u
  play P w b ks stop (A fun j => (ks j).1) post (Hist.empty : Hist u cap (C × Salt)) []

/-- Passing the monitor excludes every F address that an earlier input
could produce on acceptance or rejection. Conversely a repeated complete
ciphertext permits the same serialized suffix. -/
theorem pass_iff (w : Wire PK C M Salt D K S) (binding : Figure5DecapExclusion.bindsCiphertext w)
    (seen : List (C × Salt)) (challenge : C × Salt) (k : K) :
    challenge ∉ seen ↔ ∀ ct ∈ seen, ∀ tail : K ⊕ S,
      Figure5DecapExclusion.finish w ct tail ≠ Figure5DecapExclusion.finish w challenge (.inl k) := by
  constructor
  · intro pass ct mem tail eq
    exact pass (binding ct challenge tail k eq ▸ mem)
  · intro safe mem
    exact safe challenge mem (.inl k) rfl

theorem profile_pass_iff (p : Frodo.KEM.Profile)
    (seen : List (Figure5Profile.Body p × Figure5Profile.Salt p))
    (challenge : Figure5Profile.Body p × Figure5Profile.Salt p) (k : Figure5Profile.Field p) :
    challenge ∉ seen ↔ ∀ ct ∈ seen, ∀ tail : Figure5Profile.Field p ⊕ Figure5Profile.Field p,
      Figure5DecapExclusion.finish (Figure5Profile.wire p) ct tail ≠
        Figure5DecapExclusion.finish (Figure5Profile.wire p) challenge (.inl k) :=
  pass_iff _ (Figure5DecapExclusion.profile_binds p) seen challenge k

def decapCost : ((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

end
end Frodo.Security.Figure5Earlier
