import SecurityProofs.AppendixC.Lemma2Model
import SecurityProofs.Shared.DeferredSampling
import SecurityProofs.AppendixC.STChallenge

namespace Frodo.Security.Lemma2Model
open Games OracleSpec OracleComp SimOracle DeferredSampling
noncomputable section
variable {Salt : Type} [Fintype Salt] [Nonempty Salt]

abbrev pub (Salt : Type) := PublicOracles (Oracles Salt)

def readG (m : Bool) (s : Salt) : OracleComp (pub Salt) Bool :=
  OracleComp.lift (query (spec:=pub Salt) (.inr (.inl ())) (m,s))

def twoQueries (m : Bool) (s : Salt) : OracleComp (pub Salt) Bool := do
  let c ← readG m s
  let d ← readG c s
  return (if c = d then c else !c) == m

def liftCoins {ι : Type} {H : OracleSpec ι} (x : ProbComp α) : PublicComp H α := liftM x

def raw (Salt : Type) [Fintype Salt] [Nonempty Salt] : OracleComp (pub Salt) Bool := do
  let m ← liftCoins (Games.uniform Bool)
  let s ← STU.coins (STU.draw Salt)
  twoQueries m s

omit [Fintype Salt] [Nonempty Salt] in
private theorem realcheck (c : Bool) (s : Salt) :
    STU.stDec (K:=Bool) base ((),()) (c,s) = do
      let r ← readG c s
      return if c = r then some c else none := by
  simp [STU.stDec,base,readG]; rfl

abbrev Full (Salt : Type) := pub Salt ++ₒ pcaSpec 1 Bool (Bool × Salt)
private def keys : Fin 1 → Unit × (Unit × Unit) := fun _ => ((),(),())
private def P (Salt : Type) [Fintype Salt] [Nonempty Salt] := STU.st (K:=Bool) (Salt:=Salt) base

private theorem fixed_keys : drawKeys (P Salt).keygen 1 = pure keys := by
  simp only [P,STU.st,base,STU.coins,simulateQ_pure,pure_bind,drawKeys]
  congr 1

private theorem chal (k : Bool × Salt → OracleComp (Full Salt) α) (h : Hist 1 1 Bool)
    (room : (h.entries 0).length < 1) :
    play (pcaHandler (P Salt) keys) (liftM (query (spec:=Full Salt) (.inr (.inl ())) (0:Fin 1)) >>= k) h =
    (do let m ← liftCoins (Games.uniform Bool)
        let ct ← (P Salt).enc () m
        play (pcaHandler (P Salt) keys) (k ct) (h.record 0 m room)) := by
  simp only [play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change ((challenge (H:=Oracles Salt) (0:Fin 1) _ h) >>= _) = _
  simp only [challenge,dif_pos room,bind_assoc,pure_bind]
  rfl

private theorem pco (c : Bool) (s : Salt) (k : Bool → OracleComp (Full Salt) α) (h : Hist 1 1 Bool) :
    play (pcaHandler (P Salt) keys) (liftM (query (spec:=Full Salt) (.inr (.inr ())) ((0:Fin 1),c,(c,s))) >>= k) h =
    (do let dec ← STU.stDec (K:=Bool) base ((),()) (c,s)
        play (pcaHandler (P Salt) keys) (k (decide (dec = some c))) h) := by
  simp only [play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change ((STU.stDec (K:=Bool) base ((),()) (c,s) >>= _) >>= _) = _
  simp only [bind_assoc,pure_bind]

private theorem enc_step (m : Bool) : (P Salt).enc () m = do
    let s ← STU.coins (STU.draw Salt)
    let c ← readG m s
    return (c,s) := by rfl

/-- The Figure 6 challenger makes exactly two G evaluations, while the
adversary's queries consist of one challenge and one plaintext check. -/
theorem figure6_open : owPCA (P Salt) 1 1 (search Salt) = raw Salt := by
  have room : ((Hist.empty : Hist 1 1 Bool).entries 0).length < 1 := by decide
  simp only [Games.owPCA,Games.owPCATrace,fixed_keys,pure_bind,search,chal _ _ room]
  simp only [enc_step,bind_assoc,pure_bind,pco,realcheck]
  unfold raw twoQueries
  apply congrArg ((liftCoins (H:=Oracles Salt) (Games.uniform Bool)).bind)
  funext m
  apply congrArg ((STU.coins (K:=Bool) (C:=Bool) (R:=Bool) (M:=Bool) (STU.draw Salt)).bind)
  funext s
  apply congrArg ((readG m s).bind)
  funext c
  rw [pco c s (fun yes : Bool => pure ((0:Fin 1),if yes then c else !c))]
  simp only [realcheck,bind_assoc,pure_bind]
  apply congrArg ((readG c s).bind)
  funext d
  cases c <;> cases d <;> cases m <;> rfl

local instance decO : (Oracles Salt).DecidableEq :=
  ⟨fun _ => Classical.decEq _,fun _ => Classical.decEq _⟩
local instance selO (i : Unit ⊕ Unit) : SelectableType ((Oracles Salt).range i) := by
  rcases i with ⟨⟩ | ⟨⟩ <;> exact (inferInstance : SelectableType Bool)

open STChallenge

omit [Fintype Salt] [Nonempty Salt] in
private theorem close_read (c : (Oracles Salt).QueryCache) (m : Bool) (s : Salt) :
    closeAt (readG m s) c = (randomOracle.impl (query (spec:=Oracles Salt) (.inl ()) (m,s))).run c := by
  unfold closeAt readG
  change (simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl (pub Salt) (StateT (Oracles Salt).QueryCache ProbComp)) (liftM (query (spec:=pub Salt) (.inr (.inl ())) (m,s)))).run c = _
  rw [simulateQ_query]
  rfl

omit [Fintype Salt] [Nonempty Salt] in
private theorem same_coins (p : ProbComp α) : STU.coins (M:=Bool) (C:=Bool) (K:=Bool) (R:=Bool) (Salt:=Salt) p =
    liftCoins p := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind i x k ih =>
    change (OracleComp.lift (query (spec:=pub Salt) (.inl i) x) >>= fun y => _) =
        (OracleComp.lift (query (spec:=pub Salt) (.inl i) x) >>= fun y => _)
    congr 1
    funext y
    exact ih y

private def toss (m : Bool) : ProbComp Bool := do
  let c ← $ᵗ Bool
  if c = m then return true else
    let d ← $ᵗ Bool
    return (if c = d then c else !c) == m

omit [Fintype Salt] [Nonempty Salt] in
private theorem close_two (m : Bool) (s : Salt) : runROM (twoQueries m s) = toss m := by
  classical
  rw [rom_eq]
  unfold twoQueries
  simp only [close_bind,close_read,close_pure,bind_assoc,pure_bind]
  let empty : (Oracles Salt).QueryCache := ∅
  let i : Unit ⊕ Unit := .inl ()
  have miss : empty i (m,s) = none := rfl
  rw [lazy_fresh (H:=Oracles Salt) empty i (m,s) miss]
  simp only [bind_assoc,pure_bind]
  unfold toss
  apply congrArg (($ᵗ Bool).bind)
  funext c
  let cache := empty.cacheQuery i (m,s) c
  by_cases same : c=m
  · subst c
    have hit : cache i (m,s) = some m := OracleSpec.QueryCache.cacheQuery_apply_same empty i (m,s) m
    rw [lazy_repeat (H:=Oracles Salt) cache i (m,s) m hit]
    simp
  · have absent : cache i (c,s) = none := by
      have diff : (c,s) ≠ (m,s) := fun h => same (congrArg Prod.fst h)
      exact OracleSpec.QueryCache.cacheQuery_apply_of_ne_input empty i c diff
    rw [lazy_fresh (H:=Oracles Salt) cache i (c,s) absent]
    simp [same,bind_assoc]
    rfl

private theorem live_eq : runROM (owPCA (STU.st (K:=Bool) (Salt:=Salt) base) 1 1 (search Salt)) =
    (do let m ← Games.uniform Bool; let _s ← STU.draw Salt; toss m) := by
  change runROM (owPCA (P Salt) 1 1 (search Salt)) = _
  rw [figure6_open (Salt:=Salt),raw,rom_eq]
  simp only [STChallenge.close_bind,same_coins,liftCoins,STChallenge.close_coin,bind_assoc,pure_bind]
  apply congrArg ((Games.uniform Bool).bind)
  funext m
  apply congrArg ((STU.draw Salt).bind)
  funext s
  exact (rom_eq (twoQueries m s)).symm.trans (close_two m s)

private theorem toss_prob (m : Bool) : (probOutput (toss m) true).toReal = 3/4 := by
  unfold toss
  rw [uniform_then]
  simp only [mean,Fintype.sum_bool,Fintype.card_bool,Nat.cast_ofNat]
  cases m <;> simp [uniform_then,mean,Fintype.sum_bool,probOutput_map_eq_sum_fintype_ite] <;> norm_num

/-- Actual one-user, one-challenge Figure 6 with the shared, lazily evaluated
ROM has success 3/4 for every finite nonempty salt space. -/
theorem figure6_success (Salt : Type) [Fintype Salt] [Nonempty Salt] :
    Games.searchAdvantage (runROM (owPCA (STU.st (K:=Bool) (Salt:=Salt) base) 1 1 (search Salt))) = 3/4 := by
  rw [Games.searchAdvantage,live_eq]
  have hm (m : Bool) : probOutput (toss m) true = ENNReal.ofReal (3/4) := by
    rw [← toss_prob m,ENNReal.ofReal_toReal probOutput_ne_top]
  have hs (m : Bool) : probOutput (STU.draw Salt >>= fun _ => toss m) true = ENNReal.ofReal (3/4) := by
    rw [probOutput_bind_of_const _ _ true _ (fun _ => hm m)]
    simp [STU.draw,Games.uniform]
  rw [probOutput_bind_of_const _ _ true _ hs]
  norm_num [Games.uniform]

end
end Frodo.Security.Lemma2Model
