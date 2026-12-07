import CRef_to_Lean.PackingSlotsLinked

namespace Frodo.KEM.Caller.Heap

structure GeneratorDispatch {σ} (p : Profile) (step : HelperStep σ) : Prop where
  asPlusE : ∀ s stBytes eBytes seedBytes (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (seed : Bytes 16),
    stBytes = octets (storedST p st) → matrixBytes eBytes e → seedBytes = octets seed →
    matrixBytes (octets (step s "frodo_mul_add_as_plus_e" [.bytes stBytes,.bytes eBytes,.bytes seedBytes]
      (2*(p.n*8))).2) (add (mul (gen p fipsPrimitives seed) (reduceSecret p st)) e)
  saPlusE : ∀ s spBytes eBytes seedBytes (sp e : Matrix p.d 8 p.n) (seed : Bytes 16),
    matrixBytes spBytes sp → matrixBytes eBytes e → seedBytes = octets seed →
    matrixBytes (octets (step s "frodo_mul_add_sa_plus_e" [.bytes spBytes,.bytes eBytes,.bytes seedBytes]
      (2*(8*p.n))).2) (add (mul sp (gen p fipsPrimitives seed)) e)

private def src (i n : Nat) := atom (symbol i) 0 n

private def asEvent (p : Profile) : Event :=
  ⟨"frodo_mul_add_as_plus_e",
    [.data (src 3 (2*(8*p.n))),.data (src 4 (2*(p.n*8))),.data (src 1 16)],2*(p.n*8)⟩

private def saEvent (p : Profile) (s e : Nat) (a : Wire) : Event :=
  ⟨"frodo_mul_add_sa_plus_e",[.data (src s (2*(8*p.n))),.data (src e (2*(8*p.n))),.data a],2*(8*p.n)⟩

private def publicSeed (p : Profile) : Wire := spanSlice 0 16 (atom "pk" 0 p.pkBytes)

private def embeddedSeed (p : Profile) : Wire :=
  spanSlice 0 16 (spanSlice p.secBytes p.pkBytes (atom "sk" 0 p.skBytes))

private theorem layouts (p : Profile) :
    (sourceTrace p .keygen).events[5]? = some (asEvent p) ∧
    ((sourceTrace p .encaps).events.take 14)[6]? = some (saEvent p 4 5 (publicSeed p)) ∧
    (sourceTrace p .decaps).events[9]? = some (saEvent p 7 8 (embeddedSeed p)) := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,rfl,rfl⟩

theorem keygen_generator_slot {σ} (p : Profile) (step : HelperStep σ) (hp : GeneratorDispatch p step)
    (s : σ) (v : ByteValuation) :
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup
    ∀ (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (a : Bytes 16),
      resultBytes f 3 (2*(8*p.n)) = octets (storedST p st) →
      matrixBytes (resultBytes f 4 (2*(p.n*8))) e → resultBytes f 1 16 = octets a →
      matrixBytes (resultBytes f 5 (2*(p.n*8))) (add (mul (gen p fipsPrimitives a) (reduceSecret p st)) e) := by
  intro f st e a hs he ha
  obtain ⟨state,h⟩ := equation_at (source_equations p .keygen step s v) (layouts p).1
  change resultBytes f 5 (2*(p.n*8)) = octets (step state "frodo_mul_add_as_plus_e" _ (2*(p.n*8))).2 at h
  rw [h]
  exact hp.asPlusE _ _ _ _ _ _ _ hs he ha

theorem encaps_generator_slot {σ} (p : Profile) (step : HelperStep σ) (hp : GeneratorDispatch p step)
    (s : σ) (v : ByteValuation) :
    let f := (replayEvents step ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup
    ∀ (sp e : Matrix p.d 8 p.n) (seed : Bytes 16),
      matrixBytes (resultBytes f 4 (2*(8*p.n))) sp → matrixBytes (resultBytes f 5 (2*(8*p.n))) e →
      (pkRaw p f).take 16 = octets seed →
      matrixBytes (resultBytes f 6 (2*(8*p.n))) (add (mul sp (gen p fipsPrimitives seed)) e) := by
  intro f sp e seed hs he ha
  obtain ⟨state,h⟩ := equation_at (source_encaps_prefix_equations p step s v) (layouts p).2.1
  change resultBytes f 6 (2*(8*p.n)) = octets (step state "frodo_mul_add_sa_plus_e" _ (2*(8*p.n))).2 at h
  rw [h]
  apply hp.saPlusE _ _ _ _ _ _ _ hs he
  change wireBytes f (publicSeed p) = _
  rw [publicSeed,spanSlice_bytes,List.drop_zero]
  exact ha

theorem decaps_generator_slot {σ} (p : Profile) (step : HelperStep σ) (hp : GeneratorDispatch p step)
    (s : σ) (v : ByteValuation) :
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    ∀ (sp e : Matrix p.d 8 p.n), matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
      matrixBytes (resultBytes f 8 (2*(8*p.n))) e →
      matrixBytes (resultBytes f 9 (2*(8*p.n))) (add (mul sp (gen p fipsPrimitives (parseSecret p sk).pk.seedA)) e) := by
  intro f sk sp e hs he
  obtain ⟨state,h⟩ := equation_at (source_equations p .decaps step s v) (layouts p).2.2
  change resultBytes f 9 (2*(8*p.n)) = octets (step state "frodo_mul_add_sa_plus_e" _ (2*(8*p.n))).2 at h
  rw [h]
  apply hp.saPlusE _ _ _ _ _ _ _ hs he
  have sk0 (k : Nat) : "sk" ≠ symbol k := by
    intro eq; have := congrArg (fun s => s.toList.head?) eq; simp [symbol, String.toList_append] at this
  have sbytes : wireBytes f (atom "sk" 0 p.skBytes) = octets sk := public_arg step _ _ _ (by decide) sk0 _
  change wireBytes f (embeddedSeed p) = _
  rw [embeddedSeed,spanSlice_bytes,spanSlice_bytes,sbytes,(raw_secret p sk).2.1,List.drop_zero]
  simpa using (raw_public p (publicBytes (parseSecret p sk).pk)).1

end Frodo.KEM.Caller.Heap
