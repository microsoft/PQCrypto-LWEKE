import CRef_to_Lean.ArithmeticSlots
import CRef_to_Lean.ScalarSamples
import CRef_to_Lean.ScalarMessage
import CRef_to_Lean.ScalarPacking

namespace Frodo.KEM.Caller.Heap

abbrev arithmeticHelpers {σ} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  sampleHelpers p (packingStep (matrixStep p (messageDispatch p rest)))

/-- The previously established slot properties all hold for one dispatcher
executing the corresponding scalar byte helpers. -/
theorem concrete_arithmetic_dispatch {σ} (p : Profile) (rest : HelperStep σ) :
    ArithmeticDispatch p (arithmeticHelpers p rest) := by
  constructor
  · intro s b sp e B S E hb hs he
    exact mulSB_reply p hb hs he
  · intro s bp sk b hb
    dsimp only
    let field := ((octets sk).drop (p.secBytes+p.pkBytes)).take (2*(8*p.n))
    change matrixBytes (octets (mulBSBuffer p bp field)) _
    simpa only [field,secret_slice_words] using (mulBS_reply p (s:=field) hb)
  · intro s msg
    exact rawKeyEncode_rep p msg
  · intro s data m h
    change octets ((messageDispatch p rest) s "frodo_key_decode" [.bytes data] p.secBytes).2 = _
    rw [message_decode_call,rawKeyDecode_rep p h]
  · intro s a b x y ha hb
    exact rawWordAdd_rep p ha hb
  · intro s a b x y ha hb
    exact rawWordAdd_canonical p ha hb
  · intro s a b x y ha hb
    exact rawWordSub_wide_input p ha hb

end Frodo.KEM.Caller.Heap
