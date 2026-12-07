import CRef_to_Lean.ReferenceAPI
import CRef_to_Lean.Wrapper

namespace Frodo.KEM.Caller.Heap
open Refinement

/-- The four public C objects have caller-chosen entry bytes. Private
workspace objects are initialized according to the extracted callee program. -/
private def wrapperInput {p : Profile} (v : ByteValuation) (b : Combined p) : ByteValuation
  | "ct", i => (octets b.1.1)[i]?.getD 0
  | "ss", i => (octets b.1.2)[i]?.getD 0
  | "pk", i => (octets b.2.1)[i]?.getD 0
  | "sk", i => (octets b.2.2)[i]?.getD 0
  | object, i => v object i

private def asBuffer (n : Nat) (a : List UInt8) : Bytes n :=
  Vector.ofFn fun idx => a[idx.val]?.getD 0

private theorem initBuf {n} (x : Bytes n) :
    asBuffer n ((List.range n).map fun i => (octets x)[i]?.getD 0) = x := by
  apply Vector.ext
  intro i hi
  simp [asBuffer,octets,Vector.getElem?_eq_getElem,hi,List.getElem?_map]

private theorem arg_pk {p} (v : ByteValuation) (b : Combined p) :
    argumentBuffer (valuation (wrapperInput v b)) "pk" p.pkBytes = b.2.1 := by
  apply Vector.ext
  intro i hi
  simp only [argumentBuffer,Vector.getElem_ofFn]
  change (octets b.2.1)[i]?.getD 0 = _
  simp [octets,hi,Vector.getElem?_eq_getElem]

private def fullBuffer (m : Mem (List UInt8)) (name : String) (n : Nat) : Bytes n :=
  asBuffer n (fetch m name)

private theorem whole_range {m : Mem (List UInt8)} {name : String} {n} {x : Bytes n}
    (read : readBytes m ⟨name,0,n⟩ = octets x) : fullBuffer m name n = x := by
  apply Vector.ext
  intro i hi
  have h := congrArg (fun a : List UInt8 => a[i]?.getD 0) read
  simpa [readBytes, fullBuffer, asBuffer, List.getElem?_take_of_lt hi, hi, octets,
    Vector.getElem?_eq_getElem] using h

private theorem out_layout (p : Profile) :
    (sourceProgram p .keygen).outputs = [⟨"pk",0,p.pkBytes⟩,⟨"sk",0,p.skBytes⟩] ∧
    (sourceProgram p .encaps).outputs = [⟨"ct",0,p.ctBytes⟩,⟨"ss",0,p.secBytes⟩] := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,rfl⟩

private theorem input_layout (p : Profile) (v : ByteValuation) :
    let objs (path : SourcePath) := objectBytes v (sourceProgram p path).objects
    fetch (objs .keygenFailure) "pk" = (List.range p.pkBytes).map (v "pk") ∧
    fetch (objs .keygenFailure) "sk" = (List.range p.skBytes).map (v "sk") ∧
    fetch (objs .encapsFailure) "ct" = (List.range p.ctBytes).map (v "ct") ∧
    fetch (objs .encapsFailure) "ss" = (List.range p.secBytes).map (v "ss") ∧
    fetch (objs .encapsFailure) "pk" = (List.range p.pkBytes).map (v "pk") ∧
    fetch (objs .encaps) "pk" = (List.range p.pkBytes).map (v "pk") := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl,rfl,rfl,rfl⟩

private def post {σ} (p : Profile) (path : SourcePath) (step : HelperStep σ)
    (s : σ) (v : ByteValuation) :=
  let prog := sourceProgram p path
  run step (objectBytes v prog.objects) s prog.code

private theorem pk_frame {σ} (p : Profile) (flag : Bool) (step : HelperStep σ)
    (s : σ) (v : ByteValuation) (b : Combined p) :
    let path : SourcePath := if flag then .encaps else .encapsFailure
    fullBuffer (post p path step s (wrapperInput v b)).1 "pk" p.pkBytes = b.2.1 := by
  intro path
  have hw : (sourceProgram p path).code.all (fun i => (destination i).object != "pk") = true := by
    obtain ⟨l,var,g⟩ := p
    cases l <;> cases var <;> cases g <;> cases flag <;> rfl
  unfold fullBuffer post
  rw [frame _ _ _ _ _ hw]
  have i := input_layout p (wrapperInput v b)
  cases flag
  · simp only [path, Bool.false_eq_true, if_false]
    rw [i.2.2.2.2.1]; exact initBuf _
  · simp only [path, if_true]
    rw [i.2.2.2.2.2]; exact initBuf _

/-- Present the actual four post-call buffers, plus the helper-state token
used by the subsequent stage. Each stage reads its modified objects from
the final callee heap, including the public key after encapsulation. -/
private def doKey {σ} (p : Profile) (path : SourcePath) (step : HelperStep σ)
    (v : ByteValuation) (mem : Combined p × σ) : Int × (Combined p × σ) :=
  let done := post p path step mem.2 (wrapperInput v mem.1)
  ((sourceProgram p path).status, (mem.1.1,
    fullBuffer done.1 "pk" p.pkBytes, fullBuffer done.1 "sk" p.skBytes), done.2)

private def doEnc {σ} (p : Profile) (path : SourcePath) (step : HelperStep σ)
    (v : ByteValuation) (mem : Combined p × σ) : Int × (Combined p × σ) :=
  let done := post p path step mem.2 (wrapperInput v mem.1)
  ((sourceProgram p path).status, ((fullBuffer done.1 "ct" p.ctBytes, fullBuffer done.1 "ss" p.secBytes),
    fullBuffer done.1 "pk" p.pkBytes, mem.1.2.2), done.2)

private theorem key_success {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (b : Combined p) (k : KeyCoins p) :
    let step := referenceHelpers p (fixedDraw (keyDraw p k) rest)
    ∃ s', doKey p .keygen step v (b,s) =
      (0, (b.1, keygenBytes p fipsPrimitives k), s') := by
  intro step
  let m := (post p .keygen step s (wrapperInput v b)).1
  obtain ⟨status,out⟩ := reference_keygen p rest s (wrapperInput v b) k
  change (sourceProgram p .keygen).status = 0 at status
  change observe m (sourceProgram p .keygen).outputs = _ at out
  rw [(out_layout p).1] at out
  simp only [observe, List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq,
    true_and, and_true] at out
  refine ⟨(post p .keygen step s (wrapperInput v b)).2,?_⟩
  unfold doKey
  simp only [status]
  change (_, (b.1, fullBuffer m "pk" _, fullBuffer m "sk" _), _) = _
  rw [whole_range out.1, whole_range out.2]
  rfl

private theorem key_failure {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (b : Combined p) : ∃ s', doKey p .keygenFailure (referenceHelpers p rest) v (b,s) = (1,b,s') := by
  let step := referenceHelpers p rest
  let val := wrapperInput v b
  have keep := (failure_preserves_buffers p step s val).1
  have init := input_layout p val
  have status := (reference_failure p rest s val).1.1
  change (sourceProgram p .keygenFailure).status = 1 at status
  refine ⟨(post p .keygenFailure step s (wrapperInput v b)).2,?_⟩
  unfold doKey fullBuffer post
  change ((↑(sourceProgram p .keygenFailure).status : Int), (b.1, asBuffer _ _, asBuffer _ _), _) = _
  rw [status, keep.1, keep.2, init.1, init.2.1]
  have hp : asBuffer _ ((List.range p.pkBytes).map (val "pk")) = b.2.1 := initBuf _
  have hs : asBuffer _ ((List.range p.skBytes).map (val "sk")) = b.2.2 := initBuf _
  rw [hp,hs]
  rfl

private theorem enc_success {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (b : Combined p) (e : EncCoins p) :
    let step := referenceHelpers p (fixedDraw (encDraw p e) rest)
    ∃ s', doEnc p .encaps step v (b,s) =
      (0, (encapsBytes p fipsPrimitives b.2.1 e, b.2), s') := by
  intro step
  let m := (post p .encaps step s (wrapperInput v b)).1
  obtain ⟨status,out⟩ := reference_encaps p rest s (wrapperInput v b) e
  change (sourceProgram p .encaps).status = 0 at status
  change observe m (sourceProgram p .encaps).outputs = _ at out
  rw [(out_layout p).2, arg_pk] at out
  simp only [observe, List.map_cons, List.map_nil, List.cons.injEq, Prod.mk.injEq,
    true_and, and_true] at out
  refine ⟨(post p .encaps step s (wrapperInput v b)).2,?_⟩
  unfold doEnc
  simp only [status]
  change (_, ((fullBuffer m "ct" _, fullBuffer m "ss" _),fullBuffer m "pk" _,b.2.2), _) = _
  have hp : fullBuffer m "pk" p.pkBytes = b.2.1 := pk_frame p true step s v b
  rw [whole_range out.1, whole_range out.2, hp]
  rfl

private theorem enc_failure {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (b : Combined p) : ∃ s', doEnc p .encapsFailure (referenceHelpers p rest) v (b,s) = (1,b,s') := by
  let step := referenceHelpers p rest
  let val := wrapperInput v b
  have keep := (failure_preserves_buffers p step s val).2
  have init := input_layout p val
  have status := (reference_failure p rest s val).2.1
  change (sourceProgram p .encapsFailure).status = 1 at status
  have hpk : fullBuffer (post p .encapsFailure step s val).1 "pk" p.pkBytes = b.2.1 := pk_frame p false step s v b
  refine ⟨(post p .encapsFailure step s (wrapperInput v b)).2,?_⟩
  unfold doEnc
  change ((↑(sourceProgram p .encapsFailure).status : Int), ((asBuffer _ _,asBuffer _ _),
    fullBuffer _ "pk" _,b.2.2), _) = _
  rw [status, hpk]
  unfold post
  rw [keep.1, keep.2, init.2.2.1, init.2.2.2.1]
  have hct : asBuffer _ ((List.range p.ctBytes).map (val "ct")) = b.1.1 := initBuf _
  have hss : asBuffer _ ((List.range p.secBytes).map (val "ss")) = b.1.2 := initBuf _
  rw [hct,hss]
  rfl


private def wrapperStage {σ} (p : Profile) (rest : HelperStep σ) (vk ve : ByteValuation)
    (k : Draw (KeyCoins p)) (e : Draw (EncCoins p)) :
    String → List String → (Combined p × σ) → Option (Int × (Combined p × σ))
  | "kem_keypair", ["pk","sk"], mem =>
    some (match k with
    | .failed => doKey p .keygenFailure (referenceHelpers p rest) vk mem
    | .available x => doKey p .keygen (referenceHelpers p (fixedDraw (keyDraw p x) rest)) vk mem)
  | "kem_enc", ["ct","ss","pk"], mem =>
    some (match e with
    | .failed => doEnc p .encapsFailure (referenceHelpers p rest) ve mem
    | .available x => doEnc p .encaps (referenceHelpers p (fixedDraw (encDraw p x) rest)) ve mem)
  | _, _, _ => none

/-- Run the source-extracted public guard program. The second function receives
the actual first function's bytes and residual oracle state. The two callees
have independent arbitrary valuations for their private stack objects. Only the final
oracle state is omitted from the public observation. -/
def referenceWrapperRun {σ} (l : Level) (g : Generator) (rest : HelperStep σ) (s : σ)
    (vk ve : ByteValuation) (b : Combined ⟨l,.ephemeral,g⟩)
    (k : Draw (KeyCoins ⟨l,.ephemeral,g⟩)) (e : Draw (EncCoins ⟨l,.ephemeral,g⟩)) :
    Option (Int × Combined ⟨l,.ephemeral,g⟩) :=
  let code := Wrapper.program l g
  if code.parameters == ["ct","ss","pk","sk"] then
    (Wrapper.run (wrapperStage _ rest vk ve k e) code.finalStatus (b,s) code.guards).map
      fun (status,mem) => (status,mem.1)
  else none

private theorem wrapper_code (l : Level) (g : Generator) :
    Wrapper.program l g = ⟨["ct","ss","pk","sk"],
      [⟨"kem_keypair",["pk","sk"],true,0,1⟩,⟨"kem_enc",["ct","ss","pk"],true,0,1⟩],0⟩ := by
  cases l <;> cases g <;> rfl

/-- All four outputs of the public combined API. On a first failure every
entry byte is preserved. On a second failure the generated keys survive
while the caller's original ciphertext/shared-secret bytes are preserved. -/
theorem reference_keypair_enc {σ} (l : Level) (g : Generator) (rest : HelperStep σ) (s : σ)
    (vk ve : ByteValuation) (b : Combined ⟨l,.ephemeral,g⟩)
    (k : Draw (KeyCoins ⟨l,.ephemeral,g⟩)) (e : Draw (EncCoins ⟨l,.ephemeral,g⟩)) :
    referenceWrapperRun l g rest s vk ve b k e =
      some (match k with
      | .failed => (1,b)
      | .available x =>
        let keys := keygenBytes ⟨l,.ephemeral,g⟩ fipsPrimitives x
        match e with
        | .failed => (1,b.1,keys)
        | .available y => (0,encapsBytes _ fipsPrimitives keys.1 y,keys)) := by
  let p : Profile := ⟨l,.ephemeral,g⟩
  unfold referenceWrapperRun
  rw [wrapper_code]
  cases k with
  | failed =>
    obtain ⟨s',hk⟩ := key_failure p rest s vk b
    simp [Wrapper.run,wrapperStage,hk,p] at *
  | available x =>
    let keys := keygenBytes p fipsPrimitives x
    obtain ⟨s',hk⟩ := key_success p rest s vk b x
    cases e with
    | failed =>
      obtain ⟨s'',he⟩ := enc_failure p rest s' ve (b.1,keys)
      simp [Wrapper.run,wrapperStage,hk,he,p,keys] at *
    | available y =>
      obtain ⟨s'',he⟩ := enc_success p rest s' ve (b.1,keys) y
      simp [Wrapper.run,wrapperStage,hk,he,p,keys] at *

end Frodo.KEM.Caller.Heap
