import CRef_to_Lean.ScalarSamples
import CRef_to_Lean.ScalarPacking

namespace Frodo.KEM.Caller.Heap

/-- A successful operation has exactly one randombytes call. Supply its
external result explicitly, as in a deterministic KEM taking coins. -/
def fixedDraw {σ} {n : Nat} (coins : Bytes n) (rest : HelperStep σ) : HelperStep σ :=
  fun s op args size =>
    match op, args with
    | "randombytes", [.scalar requested] =>
      if h : n = size then
        if requested = n then (s,h ▸ coins) else rest s op args size
      else rest s op args size
    | _,_ => rest s op args size

def keyDraw (p : Profile) (k : KeyCoins p) : Bytes (p.secBytes+p.seedSEBytes+16) :=
  (k.s.append k.seedSE).append k.z

def encDraw (p : Profile) (e : EncCoins p) : Bytes (p.secBytes+p.saltBytes) :=
  e.msg.append e.salt

abbrev ReturnsDraw {σ} {n : Nat} (helper : HelperStep σ) (coins : Bytes n) : Prop :=
  ∀ st, (helper st "randombytes" [.scalar n] n).2 = coins

theorem fixedDraw_returns {σ} {n} (coins : Bytes n) (rest : HelperStep σ) :
    ReturnsDraw (fixedDraw coins rest) coins := by
  intro s
  simp [fixedDraw]

/-- The currently linked stack forwards the single entropy call to the
explicit coins. Additional helpers can be registered in the residual dispatch. -/
theorem linkedDraw_returns {σ} {n} (p : Profile) (coins : Bytes n) (rest : HelperStep σ) :
    ReturnsDraw (sampleHelpers p (packingStep (fixedDraw coins rest))) coins := by
  intro s
  change (fixedDraw coins rest s "randombytes" [.scalar n] n).2 = coins
  exact fixedDraw_returns coins rest s

private def drawEvent (n : Nat) : Event := ⟨"randombytes",[.scalar n],n⟩

/-- Source layout, including uniqueness of each successful draw. -/
theorem success_draws (p : Profile) :
    let kg := (sourceTrace p .keygen).events
    let en := (sourceTrace p .encaps).events
    kg[0]? = some (drawEvent (p.secBytes+p.seedSEBytes+16)) ∧
    en[1]? = some (drawEvent (p.secBytes+p.saltBytes)) ∧
    kg.filter (fun e => e.op == "randombytes") = [drawEvent (p.secBytes+p.seedSEBytes+16)] ∧
    en.filter (fun e => e.op == "randombytes") = [drawEvent (p.secBytes+p.saltBytes)] := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl,rfl⟩

private theorem draw_slot {σ} {helper : HelperStep σ} {f : ByteValuation} {n : Nat}
    {es : List Event} {i : Nat} {coins : Bytes n}
    (eqs : Equations helper f 0 es) (hit : es[i]? = some (drawEvent n))
    (draw : ReturnsDraw helper coins) : resultBytes f i n = octets coins := by
  obtain ⟨st,h⟩ := equation_at eqs hit
  simpa only [Nat.zero_add, drawEvent, List.map_cons, List.map_nil, argValue, draw] using h

theorem source_keygen_draw {σ} (p : Profile) (step : HelperStep σ) (s : σ)
    (v : ByteValuation) (k : KeyCoins p) (ok : ReturnsDraw step (keyDraw p k)) :
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup
    resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z := by
  have h := draw_slot (source_equations p .keygen step s v) (success_draws p).1 ok
  simpa only [keyDraw,octets_cat] using h

theorem source_encaps_draw {σ} (p : Profile) (step : HelperStep σ) (s : σ)
    (v : ByteValuation) (e : EncCoins p) (ok : ReturnsDraw step (encDraw p e)) :
    let es := (sourceTrace p .encaps).events.take 14
    let f := (replayEvents step ⟨s,0,valuation v⟩ es).lookup
    resultBytes f 1 (p.secBytes+p.saltBytes) = octets e.msg ++ octets e.salt := by
  have hit : ((sourceTrace p .encaps).events.take 14)[1]? = some (drawEvent (p.secBytes+p.saltBytes)) := by
    obtain ⟨l,var,g⟩ := p
    cases l <;> cases var <;> cases g <;> rfl
  have h := draw_slot (source_encaps_prefix_equations p step s v) hit ok
  simpa only [encDraw,octets_cat] using h

end Frodo.KEM.Caller.Heap
