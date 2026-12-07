import CRef_to_Lean.CallerHeapProof
namespace Frodo.KEM.Caller.Heap
set_option maxRecDepth 8192
set_option maxHeartbeats 16000000

private def untouched (n : Nat) : List Event → String → Bool
  | [],_ => true
  | _::es,k => k != symbol n && untouched (n+1) es k

private def untouchedArg (n : Nat) (es : List Event) : Arg → Bool
  | .scalar _ => true
  | .data w => w.all (fun a => untouched n es a.src)

private def ordered (n : Nat) : List Event → Bool
  | [] => true
  | e::es => untouched (n+1) es (symbol n) &&
      e.args.all (untouchedArg n (e::es)) && ordered (n+1) es

private theorem unchanged {σ} (helper : HelperStep σ) (es : List Event) (state : ReplayState σ)
    (name : String) (h : untouched state.next es name = true) (i : Nat) :
    (replayEvents helper state es).lookup name i = state.lookup name i := by
  induction es generalizing state with
  | nil => rfl
  | cons e es ih =>
    simp only [untouched,Bool.and_eq_true,bne_iff_ne] at h
    change (replayEvents helper (applyEvent helper state e) es).lookup name i = _
    rw [ih _ h.2]
    have hne : name ≠ "@" ++ state.next.repr := by simpa [symbol, toString] using h.1
    simp [applyEvent, hne]

private theorem argUnchanged {σ} (helper : HelperStep σ) (es : List Event) (state : ReplayState σ)
    (a : Arg) (h : untouchedArg state.next es a = true) :
    argValue (replayEvents helper state es).lookup a = argValue state.lookup a := by
  cases a with
  | scalar n => rfl
  | data w =>
    apply congrArg ArgValue.bytes
    change wireBytes _ w = wireBytes _ w
    unfold untouchedArg at h
    induction w with
    | nil => rfl
    | cons a w ih =>
      simp only [List.all_cons,Bool.and_eq_true] at h
      change spanBytes _ a ++ wireBytes _ w = spanBytes _ a ++ wireBytes _ w
      rw [ih h.2]
      simp [spanBytes,unchanged helper es state a.src h.1]

/-- Local equations for the helper results stored during a concrete run.
Every argument is read from the final immutable ledger, so these equations
can discharge the per-helper obligations independently. -/
def Equations {σ} (helper : HelperStep σ) (v : ByteValuation) (n : Nat) : List Event → Prop
  | [] => True
  | e::es =>
    (∃ state, resultBytes v n e.bytes = octets (helper state e.op (e.args.map (argValue v)) e.bytes).2) ∧
      Equations helper v (n+1) es

private theorem equations_of_order {σ} (helper : HelperStep σ) (es : List Event) (state : ReplayState σ)
    (ok : ordered state.next es = true) :
    Equations helper (replayEvents helper state es).lookup state.next es := by
  induction es generalizing state with
  | nil => trivial
  | cons e es ih =>
    simp only [ordered,Bool.and_eq_true] at ok
    refine ⟨⟨state.oracle,?_⟩,ih (applyEvent helper state e) ok.2⟩
    let final := replayEvents helper state (e::es)
    let next := applyEvent helper state e
    have left : resultBytes final.lookup state.next e.bytes = resultBytes next.lookup state.next e.bytes := by
      have retain := unchanged helper es next (symbol state.next) ok.1.1
      change wireBytes _ (atom (symbol state.next) 0 e.bytes) = wireBytes _ (atom (symbol state.next) 0 e.bytes)
      cases hn : e.bytes with
      | zero => rfl
      | succ n =>
        simp only [atom,Nat.succ_ne_zero,if_false,wireBytes,List.flatMap_cons,List.flatMap_nil,List.append_nil,spanBytes]
        apply List.map_congr_left
        intro i _
        change (if symbol state.next = "#" then UInt8.ofNat i else (replayEvents helper next es).lookup (symbol state.next) i) = _
        simp [retain]
    have args : e.args.map (argValue final.lookup) = e.args.map (argValue state.lookup) := by
      apply List.map_congr_left
      intro a h
      exact argUnchanged helper _ _ a (List.all_eq_true.mp ok.1.2 a h)
    change resultBytes final.lookup state.next e.bytes = octets (helper _ _ (e.args.map (argValue final.lookup)) _).2
    rw [left,args]
    exact replyValue helper state e

/-- Every helper result in every addressed caller satisfies its local
execution equation, for any concrete interpretation of helper bodies. -/
theorem source_equations {σ} (p : Profile) (path : SourcePath) (helper : HelperStep σ)
    (s : σ) (v : ByteValuation) :
    let t := sourceTrace p path
    Equations helper (replayEvents helper ⟨s,0,valuation v⟩ t.events).lookup 0 t.events := by
  apply equations_of_order
  change ordered 0 (sourceTrace p path).events = true
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> cases path <;> rfl


/-- Index into a verified call ledger. All span operands in the chosen event
are interpreted in the final valuation. -/
theorem equation_at {σ} {helper : HelperStep σ} {v : ByteValuation}
    {e : Event} {es : List Event} {i n : Nat}
    (hs : Equations helper v n es) (hit : es[i]? = some e) :
    ∃ st, resultBytes v (n+i) e.bytes = octets (helper st e.op (e.args.map (argValue v)) e.bytes).2 := by
  induction es generalizing n i with
  | nil => simp at hit
  | cons x xs ih =>
    cases i with
    | zero =>
      have h : x = e := by simpa using hit
      subst e
      simpa using hs.1
    | succ i =>
      simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using ih hs.2 hit

theorem equations_drop {σ} {helper : HelperStep σ} {v : ByteValuation}
    {n : Nat} {es : List Event} (eqn : Equations helper v n es)
    (k : Nat) (bound : k ≤ es.length) : Equations helper v (n+k) (es.drop k) := by
  induction k generalizing es n with
  | zero => simpa using eqn
  | succ k ih =>
    cases es with
    | nil => simp at bound
    | cons e es =>
      have sub := ih eqn.2 (by simpa using bound)
      simpa [Nat.add_assoc,Nat.add_comm 1 k] using sub

/-- The 14 local results used by the encapsulation caller's prefix contract. -/
theorem source_encaps_prefix_equations {σ} (p : Profile) (helper : HelperStep σ)
    (s : σ) (v : ByteValuation) :
    let es := (sourceTrace p .encaps).events.take 14
    Equations helper (replayEvents helper ⟨s,0,valuation v⟩ es).lookup 0 es := by
  apply equations_of_order
  change ordered 0 ((sourceTrace p .encaps).events.take 14) = true
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> rfl

theorem source_input {σ} (helper : HelperStep σ) (es : List Event) (state : ReplayState σ)
    (name : String) (outside : ∀ n, name ≠ symbol n) (i : Nat) :
    (replayEvents helper state es).lookup name i = state.lookup name i := by
  induction es generalizing state with
  | nil => rfl
  | cons e es ih =>
    change (replayEvents helper (applyEvent helper state e) es).lookup name i = _
    rw [ih]
    simp [applyEvent,symbol] at outside ⊢
    simp [outside]

theorem atom_region (f : ByteValuation) (name : String) (off n : Nat) :
    wireBytes f (atom name off n) = region f name off n := by
  cases n <;> simp [atom,wireBytes,region,spanBytes]

theorem result_slice (f : ByteValuation) (j m n : Nat) :
    (resultBytes f j (m+n)).drop m = region f (symbol j) m n := by
  simp only [resultBytes,atom_region,region,spanBytes,symbol,← List.map_drop]
  congr 1
  rw [← List.range'_append_1 (s:=0) (m:=m) (n:=n)]
  simp

theorem result_region (f : ByteValuation) (i n : Nat) :
    resultBytes f i n = region f (symbol i) 0 n := atom_region _ _ _ _

theorem region_length (f : ByteValuation) (name : String) (off n : Nat) :
    (region f name off n).length = n := by simp [region,spanBytes]

theorem region_take (f : ByteValuation) (name : String) (n m : Nat) (bound : n ≤ m) :
    (region f name 0 m).take n = region f name 0 n := by
  obtain ⟨k,rfl⟩ := Nat.exists_eq_add_of_le bound
  simp only [region,spanBytes,← List.map_take]
  congr 1
  rw [← List.range'_append_1 (s:=0) (m:=n) (n:=k)]
  simp

end Frodo.KEM.Caller.Heap
