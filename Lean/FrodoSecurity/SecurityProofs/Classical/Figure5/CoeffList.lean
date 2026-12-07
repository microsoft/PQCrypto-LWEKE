import SecurityProofs.Classical.Figure5.CoeffSimCore
import SecurityProofs.Shared.NoiseTapeLaw

/-! Record the public G₂ transcript with the three transform hashes
sampled locally. Coefficient requests stay in the external expansion
oracle and therefore share its state with the recovery challenger. -/
namespace Frodo.Security.Figure5CoeffList
open Frodo Games OracleSpec OracleComp Figure5Profile AdaptiveNoise USimulation
open Figure5Public (Bits)
open Figure5Reveal (Cache parse)
open Figure5CoeffSim (Target freeze rowCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option maxHeartbeats 1200000
variable {X Y : Type}
open private Figure5SimReveal.logInput from SecurityProofs.Figure5.SimReveal
private abbrev log (p : Profile) := Figure5SimReveal.logInput (D:=Field p) (R:=Seed p) (K:=Field p) (SS:=Field p)

abbrev H (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
abbrev Memo (p : Profile) := (H p).QueryCache

private def fetch (p : Profile) (c : Memo p) (i : HashIndex) (x : (H p).domain i)
    (f : (H p).range i → Memo p → OracleComp (profileOracle p) Y) : OracleComp (profileOracle p) Y :=
  match c i x with
  | some y => f y c
  | none => NoiseTape.draw ($ᵗ ((H p).range i)) >>= fun y => f y (c.cacheQuery i x y)

def record (p : Profile) (q : OracleComp (Target p) X) :
    Memo p → List Bits → OracleComp (profileOracle p) (List Bits) :=
  q.construct' (fun _ _ xs => pure xs) (fun i x _ next c xs => match i,x,next with
    | .inl (.inl n),t,f => OracleComp.lift (query (spec:=profileOracle p) (.inr n) t) >>= fun y => f y c xs
    | .inl (.inr h),t,f => fetch p c h t (fun y c' =>
        f y c' (Figure5SimReveal.logInput (D:=Field p) (R:=Seed p) (K:=Field p) (SS:=Field p) h t xs))
    | .inr d,s,f => NoiseTape.sample d s >>= fun y => f y c xs) (fun _ xs => pure xs)

/-- Even on an aborted observer path the list includes its queries up to the
abort, as in the original Figure 5 transcript. -/
theorem fixed_record (p : Profile) (T : NoiseTape.Tables p) (q : OracleComp (Target p) X)
    (c : Memo p) (xs : List Bits) :
    NoiseTape.fixed T (record p q c xs) = Figure5SimReveal.record (freeze T q) c xs := by
  induction q using OracleComp.inductionOn generalizing c xs with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n|h)|d
    · cases x
      change NoiseTape.fixed T (OracleComp.lift (query (spec:=profileOracle p) (.inr n) ()) >>= _) =
        (OracleComp.lift (query (spec:=unifSpec) n ()) >>= _)
      rw [NoiseTape.fixed_bind]
      exact congrArg (fun cont => OracleComp.lift (query (spec:=unifSpec) n ()) >>= cont)
        (funext fun y => ih y c xs)
    · change NoiseTape.fixed T (fetch p c h x (fun v l => record p (k v) l (log p h x xs))) =
        Figure5Reveal.fetch c h x (fun v l => Figure5SimReveal.record (freeze T (k v)) l (log p h x xs))
      unfold fetch Figure5Reveal.fetch
      cases hc : c h x with
      | some v => exact ih v _ _
      | none =>
        rw [NoiseTape.fixed_bind,NoiseTape.fixed_draw]
        exact congrArg (($ᵗ ((H p).range h)) >>= ·) (funext fun y => ih y _ _)
    · change NoiseTape.fixed T (NoiseTape.sample d x >>= _) = Figure5SimReveal.record (freeze T (k (T d x))) c xs
      rw [NoiseTape.fixed_bind,NoiseTape.fixed_sample,pure_bind]
      exact ih _ c xs

theorem record_budget (p : Profile) (q : OracleComp (Target p) X) (c : Memo p)
    (xs : List Bits) (k e n : ℕ) (bound : Within (rowCost k e) q n) :
    Within (NoiseTape.weight k e) (record p q c xs) n := by
  induction q using OracleComp.inductionOn generalizing c xs n with
  | pure | failure => trivial
  | query_bind i x f ih =>
    obtain ⟨head,tail⟩ := bound
    rcases i with (b|h)|d
    · exact ⟨Nat.zero_le _,fun y => ih y c xs n (tail y)⟩
    · change Within (NoiseTape.weight k e) (fetch p c h x (fun v l => record p (f v) l (log p h x xs))) n
      unfold fetch
      cases hc : c h x with
      | some y => exact ih y _ _ n (tail y)
      | none => exact (Within.bind (NoiseTape.draw_budget _ k e) (fun y => ih y _ _ n (tail y))).mono (by omega)
    · cases d <;> exact ⟨head,fun y => ih y c xs _ (tail y)⟩

abbrev After (p : Profile) := Pub p → Field p → Field p → Body p × Salt p → Field p →
  OracleComp (Target p) Bool

/-- The external challenge supplies the public key and ciphertext body. The
fallback, salt, digest and displayed key are private randomness of the tester. -/
def list (p : Profile) (A : After p) (pk : Pub p) (c : Body p) :
    OracleComp (profileOracle p) (List (Field p)) := do
  let fb ← NoiseTape.draw (Games.uniform (Field p))
  let s ← NoiseTape.draw (Games.uniform (Salt p))
  let d ← NoiseTape.draw ($ᵗ (Field p))
  let z ← NoiseTape.draw (Games.uniform (Field p))
  let xs ← record p (A pk fb d (c,s) z) ((∅ : Memo p).cacheQuery .G₁ ((wire p).pk pk) d) []
  pure (xs.filterMap (parse (wire p) (Figure5Wire.decodeField p.secBytes) d s))

theorem fixed_list (p : Profile) (T : NoiseTape.Tables p) (A : After p) (pk : Pub p) (c : Body p) :
    NoiseTape.fixed T (list p A pk c) =
      Figure5SimReveal.list (wire p) (Figure5Wire.decodeField p.secBytes)
        (fun pk fb d ct z => freeze T (A pk fb d ct z)) pk c := by
  simp only [list,Figure5SimReveal.list,NoiseTape.fixed_bind,NoiseTape.fixed_draw,fixed_record]
  rfl

theorem list_budget (p : Profile) (A : After p) (pk : Pub p) (c : Body p) (k e n : ℕ)
    (bound : ∀ fb d s z, Within (rowCost k e) (A pk fb d (c,s) z) n) :
    Within (NoiseTape.weight k e) (list p A pk c) n := by
  unfold list
  repeat' apply (Within.bind (m:=n) (NoiseTape.draw_budget _ k e) (fun _ => ?_)).mono (by omega)
  apply (Within.bind (record_budget p _ _ _ k e n (bound _ _ _ _)) (m:=0) (fun _ => by trivial)).mono
  omega

end
end Frodo.Security.Figure5CoeffList
