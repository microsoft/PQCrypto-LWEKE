import CRef_to_Lean.CallerHeap

/-! Generated from addressed C caller operations by caller-heap/extract.py. -/
namespace Frodo.KEM.Caller.Heap
set_option maxRecDepth 4096
set_option maxHeartbeats 6400000

def p640_standard_keygen : Program :=
  ⟨[⟨"pk", 9616, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"S", 20480, true⟩, ⟨"randomness", 64, false⟩, ⟨"shake_input_seedSE", 33, false⟩],
   [.call ⟨"randomness", 0, 64⟩ "randombytes" [.scalar 64],
    .call ⟨"pk", 0, 16⟩ "shake128" [.data ⟨"randomness", 48, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 32⟩ ⟨"randomness", 16, 32⟩,
    .call ⟨"S", 0, 20480⟩ "shake128" [.data ⟨"shake_input_seedSE", 0, 33⟩, .scalar 20480],
    .call ⟨"S", 0, 10240⟩ "frodo_sample_n" [.data ⟨"S", 0, 10240⟩, .scalar 5120],
    .call ⟨"S", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"S", 10240, 10240⟩, .scalar 5120],
    .call ⟨"B", 0, 10240⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 10240⟩, .data ⟨"S", 10240, 10240⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 9600⟩ "frodo_pack" [.data ⟨"B", 0, 10240⟩, .scalar 5120, .scalar 9600, .scalar 15],
    .copy ⟨"sk", 0, 16⟩ ⟨"randomness", 0, 16⟩,
    .copy ⟨"sk", 16, 9616⟩ ⟨"pk", 0, 9616⟩,
    .copy ⟨"sk", 9632, 10240⟩ ⟨"S", 0, 10240⟩,
    .call ⟨"sk", 19872, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .zero ⟨"S", 0, 10240⟩,
    .zero ⟨"S", 10240, 10240⟩,
    .zero ⟨"randomness", 0, 48⟩,
    .zero ⟨"shake_input_seedSE", 0, 33⟩],
   [⟨"pk", 0, 9616⟩, ⟨"sk", 0, 19888⟩], 0⟩

def p640_standard_keygenFailure : Program :=
  ⟨[⟨"pk", 9616, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"S", 20480, true⟩, ⟨"randomness", 64, false⟩, ⟨"shake_input_seedSE", 33, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 64, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 64],
    .copy ⟨"randomness", 0, 64⟩ ⟨"$rngFailurePostimage", 0, 64⟩],
   [], 1⟩

def p640_standard_encaps : Program :=
  ⟨[⟨"ct", 9752, false⟩, ⟨"ss", 16, false⟩, ⟨"pk", 9616, false⟩, ⟨"B", 10240, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 9768, false⟩, ⟨"shake_input_seedSE", 33, false⟩],
   [.call ⟨"G2in", 0, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .call ⟨"G2in", 16, 48⟩ "randombytes" [.scalar 48],
    .call ⟨"G2out", 0, 48⟩ "shake128" [.data ⟨"G2in", 0, 64⟩, .scalar 48],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 32⟩ ⟨"G2out", 0, 32⟩,
    .call ⟨"Sp", 0, 20608⟩ "shake128" [.data ⟨"shake_input_seedSE", 0, 33⟩, .scalar 20608],
    .call ⟨"Sp", 0, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 10240⟩, .scalar 5120],
    .call ⟨"Sp", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 10240, 10240⟩, .scalar 5120],
    .call ⟨"Bp", 0, 10240⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 10240, 10240⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 9600⟩ "frodo_pack" [.data ⟨"Bp", 0, 10240⟩, .scalar 5120, .scalar 9600, .scalar 15],
    .call ⟨"Sp", 20480, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 20480, 128⟩, .scalar 64],
    .call ⟨"B", 0, 10240⟩ "frodo_unpack" [.data ⟨"pk", 16, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 10240⟩, .data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 20480, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 16, 16⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 9600, 120⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 120, .scalar 15],
    .copy ⟨"ct", 9720, 32⟩ ⟨"G2in", 32, 32⟩,
    .copy ⟨"Fin", 0, 9752⟩ ⟨"ct", 0, 9752⟩,
    .copy ⟨"Fin", 9752, 16⟩ ⟨"G2out", 32, 16⟩,
    .call ⟨"ss", 0, 16⟩ "shake128" [.data ⟨"Fin", 0, 9768⟩, .scalar 16],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 10240⟩,
    .zero ⟨"Sp", 10240, 10240⟩,
    .zero ⟨"Sp", 20480, 128⟩,
    .zero ⟨"G2in", 16, 16⟩,
    .zero ⟨"G2out", 0, 48⟩,
    .zero ⟨"Fin", 9752, 16⟩,
    .zero ⟨"shake_input_seedSE", 0, 33⟩],
   [⟨"ct", 0, 9752⟩, ⟨"ss", 0, 16⟩], 0⟩

def p640_standard_encapsFailure : Program :=
  ⟨[⟨"ct", 9752, false⟩, ⟨"ss", 16, false⟩, ⟨"pk", 9616, false⟩, ⟨"B", 10240, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 9768, false⟩, ⟨"shake_input_seedSE", 33, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 48, false⟩],
   [.call ⟨"G2in", 0, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 48],
    .copy ⟨"G2in", 16, 48⟩ ⟨"$rngFailurePostimage", 0, 48⟩],
   [], 1⟩

def p640_standard_decaps : Program :=
  ⟨[⟨"ss", 16, false⟩, ⟨"ct", 9752, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"Bp", 10240, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"S", 10240, false⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 9768, false⟩, ⟨"shake_input_seedSEprime", 33, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 10240⟩ ⟨"sk", 9632, 10240⟩,
    .call ⟨"Bp", 0, 10240⟩ "frodo_unpack" [.data ⟨"ct", 0, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 9600, 120⟩, .scalar 120, .scalar 64, .scalar 15],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 10240⟩, .data ⟨"S", 0, 10240⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 16, 16⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 16⟩ ⟨"sk", 19872, 16⟩,
    .copy ⟨"G2in", 32, 32⟩ ⟨"ct", 9720, 32⟩,
    .call ⟨"G2out", 0, 48⟩ "shake128" [.data ⟨"G2in", 0, 64⟩, .scalar 48],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 32⟩ ⟨"G2out", 0, 32⟩,
    .call ⟨"Sp", 0, 20608⟩ "shake128" [.data ⟨"shake_input_seedSEprime", 0, 33⟩, .scalar 20608],
    .call ⟨"Sp", 0, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 10240⟩, .scalar 5120],
    .call ⟨"Sp", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 10240, 10240⟩, .scalar 5120],
    .call ⟨"BBp", 0, 10240⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 10240, 10240⟩, .data ⟨"sk", 16, 16⟩],
    .call ⟨"Sp", 20480, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 20480, 128⟩, .scalar 64],
    .call ⟨"B", 0, 10240⟩ "frodo_unpack" [.data ⟨"sk", 32, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 10240⟩, .data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 20480, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 16, 16⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 9752⟩ ⟨"ct", 0, 9752⟩,
    .call ⟨"BBp", 0, 10240⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 10240⟩, .scalar 5120, .scalar 15],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 10240⟩, .data ⟨"BBp", 0, 10240⟩, .scalar 5120],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 9752, 16⟩ "ct_select" [.data ⟨"G2out", 32, 16⟩, .data ⟨"sk", 0, 16⟩, .scalar 16, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 16⟩ "shake128" [.data ⟨"Fin", 0, 9768⟩, .scalar 16],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 10240⟩,
    .zero ⟨"S", 0, 10240⟩,
    .zero ⟨"Sp", 10240, 10240⟩,
    .zero ⟨"Sp", 20480, 128⟩,
    .zero ⟨"G2in", 16, 16⟩,
    .zero ⟨"G2out", 0, 48⟩,
    .zero ⟨"Fin", 9752, 16⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 33⟩],
   [⟨"ss", 0, 16⟩], 0⟩

def p640_ephemeral_keygen : Program :=
  ⟨[⟨"pk", 9616, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"S", 20480, true⟩, ⟨"randomness", 48, false⟩, ⟨"shake_input_seedSE", 17, false⟩],
   [.call ⟨"randomness", 0, 48⟩ "randombytes" [.scalar 48],
    .call ⟨"pk", 0, 16⟩ "shake128" [.data ⟨"randomness", 32, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 16⟩ ⟨"randomness", 16, 16⟩,
    .call ⟨"S", 0, 20480⟩ "shake128" [.data ⟨"shake_input_seedSE", 0, 17⟩, .scalar 20480],
    .call ⟨"S", 0, 10240⟩ "frodo_sample_n" [.data ⟨"S", 0, 10240⟩, .scalar 5120],
    .call ⟨"S", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"S", 10240, 10240⟩, .scalar 5120],
    .call ⟨"B", 0, 10240⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 10240⟩, .data ⟨"S", 10240, 10240⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 9600⟩ "frodo_pack" [.data ⟨"B", 0, 10240⟩, .scalar 5120, .scalar 9600, .scalar 15],
    .copy ⟨"sk", 0, 16⟩ ⟨"randomness", 0, 16⟩,
    .copy ⟨"sk", 16, 9616⟩ ⟨"pk", 0, 9616⟩,
    .copy ⟨"sk", 9632, 10240⟩ ⟨"S", 0, 10240⟩,
    .call ⟨"sk", 19872, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .zero ⟨"S", 0, 10240⟩,
    .zero ⟨"S", 10240, 10240⟩,
    .zero ⟨"randomness", 0, 32⟩,
    .zero ⟨"shake_input_seedSE", 0, 17⟩],
   [⟨"pk", 0, 9616⟩, ⟨"sk", 0, 19888⟩], 0⟩

def p640_ephemeral_keygenFailure : Program :=
  ⟨[⟨"pk", 9616, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"S", 20480, true⟩, ⟨"randomness", 48, false⟩, ⟨"shake_input_seedSE", 17, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 48, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 48],
    .copy ⟨"randomness", 0, 48⟩ ⟨"$rngFailurePostimage", 0, 48⟩],
   [], 1⟩

def p640_ephemeral_encaps : Program :=
  ⟨[⟨"ct", 9720, false⟩, ⟨"ss", 16, false⟩, ⟨"pk", 9616, false⟩, ⟨"B", 10240, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"G2in", 32, false⟩, ⟨"G2out", 32, false⟩, ⟨"Fin", 9736, false⟩, ⟨"shake_input_seedSE", 17, false⟩],
   [.call ⟨"G2in", 0, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .call ⟨"G2in", 16, 16⟩ "randombytes" [.scalar 16],
    .call ⟨"G2out", 0, 32⟩ "shake128" [.data ⟨"G2in", 0, 32⟩, .scalar 32],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 16⟩ ⟨"G2out", 0, 16⟩,
    .call ⟨"Sp", 0, 20608⟩ "shake128" [.data ⟨"shake_input_seedSE", 0, 17⟩, .scalar 20608],
    .call ⟨"Sp", 0, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 10240⟩, .scalar 5120],
    .call ⟨"Sp", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 10240, 10240⟩, .scalar 5120],
    .call ⟨"Bp", 0, 10240⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 10240, 10240⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 9600⟩ "frodo_pack" [.data ⟨"Bp", 0, 10240⟩, .scalar 5120, .scalar 9600, .scalar 15],
    .call ⟨"Sp", 20480, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 20480, 128⟩, .scalar 64],
    .call ⟨"B", 0, 10240⟩ "frodo_unpack" [.data ⟨"pk", 16, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 10240⟩, .data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 20480, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 16, 16⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 9600, 120⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 120, .scalar 15],
    .copy ⟨"Fin", 0, 9720⟩ ⟨"ct", 0, 9720⟩,
    .copy ⟨"Fin", 9720, 16⟩ ⟨"G2out", 16, 16⟩,
    .call ⟨"ss", 0, 16⟩ "shake128" [.data ⟨"Fin", 0, 9736⟩, .scalar 16],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 10240⟩,
    .zero ⟨"Sp", 10240, 10240⟩,
    .zero ⟨"Sp", 20480, 128⟩,
    .zero ⟨"G2in", 16, 16⟩,
    .zero ⟨"G2out", 0, 32⟩,
    .zero ⟨"Fin", 9720, 16⟩,
    .zero ⟨"shake_input_seedSE", 0, 17⟩],
   [⟨"ct", 0, 9720⟩, ⟨"ss", 0, 16⟩], 0⟩

def p640_ephemeral_encapsFailure : Program :=
  ⟨[⟨"ct", 9720, false⟩, ⟨"ss", 16, false⟩, ⟨"pk", 9616, false⟩, ⟨"B", 10240, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"G2in", 32, false⟩, ⟨"G2out", 32, false⟩, ⟨"Fin", 9736, false⟩, ⟨"shake_input_seedSE", 17, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 16, false⟩],
   [.call ⟨"G2in", 0, 16⟩ "shake128" [.data ⟨"pk", 0, 9616⟩, .scalar 16],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 16],
    .copy ⟨"G2in", 16, 16⟩ ⟨"$rngFailurePostimage", 0, 16⟩],
   [], 1⟩

def p640_ephemeral_decaps : Program :=
  ⟨[⟨"ss", 16, false⟩, ⟨"ct", 9720, false⟩, ⟨"sk", 19888, false⟩, ⟨"B", 10240, true⟩, ⟨"Bp", 10240, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 10240, true⟩, ⟨"Sp", 20608, true⟩, ⟨"S", 10240, false⟩, ⟨"G2in", 32, false⟩, ⟨"G2out", 32, false⟩, ⟨"Fin", 9736, false⟩, ⟨"shake_input_seedSEprime", 17, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 10240⟩ ⟨"sk", 9632, 10240⟩,
    .call ⟨"Bp", 0, 10240⟩ "frodo_unpack" [.data ⟨"ct", 0, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 9600, 120⟩, .scalar 120, .scalar 64, .scalar 15],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 10240⟩, .data ⟨"S", 0, 10240⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 16, 16⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 16⟩ ⟨"sk", 19872, 16⟩,
    .call ⟨"G2out", 0, 32⟩ "shake128" [.data ⟨"G2in", 0, 32⟩, .scalar 32],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 16⟩ ⟨"G2out", 0, 16⟩,
    .call ⟨"Sp", 0, 20608⟩ "shake128" [.data ⟨"shake_input_seedSEprime", 0, 17⟩, .scalar 20608],
    .call ⟨"Sp", 0, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 10240⟩, .scalar 5120],
    .call ⟨"Sp", 10240, 10240⟩ "frodo_sample_n" [.data ⟨"Sp", 10240, 10240⟩, .scalar 5120],
    .call ⟨"BBp", 0, 10240⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 10240, 10240⟩, .data ⟨"sk", 16, 16⟩],
    .call ⟨"Sp", 20480, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 20480, 128⟩, .scalar 64],
    .call ⟨"B", 0, 10240⟩ "frodo_unpack" [.data ⟨"sk", 32, 9600⟩, .scalar 9600, .scalar 5120, .scalar 15],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 10240⟩, .data ⟨"Sp", 0, 10240⟩, .data ⟨"Sp", 20480, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 16, 16⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 9720⟩ ⟨"ct", 0, 9720⟩,
    .call ⟨"BBp", 0, 10240⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 10240⟩, .scalar 5120, .scalar 15],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 10240⟩, .data ⟨"BBp", 0, 10240⟩, .scalar 5120],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 9720, 16⟩ "ct_select" [.data ⟨"G2out", 16, 16⟩, .data ⟨"sk", 0, 16⟩, .scalar 16, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 16⟩ "shake128" [.data ⟨"Fin", 0, 9736⟩, .scalar 16],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 10240⟩,
    .zero ⟨"S", 0, 10240⟩,
    .zero ⟨"Sp", 10240, 10240⟩,
    .zero ⟨"Sp", 20480, 128⟩,
    .zero ⟨"G2in", 16, 16⟩,
    .zero ⟨"G2out", 0, 32⟩,
    .zero ⟨"Fin", 9720, 16⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 17⟩],
   [⟨"ss", 0, 16⟩], 0⟩

def p976_standard_keygen : Program :=
  ⟨[⟨"pk", 15632, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"S", 31232, true⟩, ⟨"randomness", 88, false⟩, ⟨"shake_input_seedSE", 49, false⟩],
   [.call ⟨"randomness", 0, 88⟩ "randombytes" [.scalar 88],
    .call ⟨"pk", 0, 16⟩ "shake256" [.data ⟨"randomness", 72, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 48⟩ ⟨"randomness", 24, 48⟩,
    .call ⟨"S", 0, 31232⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 49⟩, .scalar 31232],
    .call ⟨"S", 0, 15616⟩ "frodo_sample_n" [.data ⟨"S", 0, 15616⟩, .scalar 7808],
    .call ⟨"S", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"S", 15616, 15616⟩, .scalar 7808],
    .call ⟨"B", 0, 15616⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 15616⟩, .data ⟨"S", 15616, 15616⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 15616⟩ "frodo_pack" [.data ⟨"B", 0, 15616⟩, .scalar 7808, .scalar 15616, .scalar 16],
    .copy ⟨"sk", 0, 24⟩ ⟨"randomness", 0, 24⟩,
    .copy ⟨"sk", 24, 15632⟩ ⟨"pk", 0, 15632⟩,
    .copy ⟨"sk", 15656, 15616⟩ ⟨"S", 0, 15616⟩,
    .call ⟨"sk", 31272, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .zero ⟨"S", 0, 15616⟩,
    .zero ⟨"S", 15616, 15616⟩,
    .zero ⟨"randomness", 0, 72⟩,
    .zero ⟨"shake_input_seedSE", 0, 49⟩],
   [⟨"pk", 0, 15632⟩, ⟨"sk", 0, 31296⟩], 0⟩

def p976_standard_keygenFailure : Program :=
  ⟨[⟨"pk", 15632, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"S", 31232, true⟩, ⟨"randomness", 88, false⟩, ⟨"shake_input_seedSE", 49, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 88, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 88],
    .copy ⟨"randomness", 0, 88⟩ ⟨"$rngFailurePostimage", 0, 88⟩],
   [], 1⟩

def p976_standard_encaps : Program :=
  ⟨[⟨"ct", 15792, false⟩, ⟨"ss", 24, false⟩, ⟨"pk", 15632, false⟩, ⟨"B", 15616, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"G2in", 96, false⟩, ⟨"G2out", 72, false⟩, ⟨"Fin", 15816, false⟩, ⟨"shake_input_seedSE", 49, false⟩],
   [.call ⟨"G2in", 0, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .call ⟨"G2in", 24, 72⟩ "randombytes" [.scalar 72],
    .call ⟨"G2out", 0, 72⟩ "shake256" [.data ⟨"G2in", 0, 96⟩, .scalar 72],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 48⟩ ⟨"G2out", 0, 48⟩,
    .call ⟨"Sp", 0, 31360⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 49⟩, .scalar 31360],
    .call ⟨"Sp", 0, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 15616⟩, .scalar 7808],
    .call ⟨"Sp", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 15616, 15616⟩, .scalar 7808],
    .call ⟨"Bp", 0, 15616⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 15616, 15616⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 15616⟩ "frodo_pack" [.data ⟨"Bp", 0, 15616⟩, .scalar 7808, .scalar 15616, .scalar 16],
    .call ⟨"Sp", 31232, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 31232, 128⟩, .scalar 64],
    .call ⟨"B", 0, 15616⟩ "frodo_unpack" [.data ⟨"pk", 16, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 15616⟩, .data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 31232, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 24, 24⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 15616, 128⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 128, .scalar 16],
    .copy ⟨"ct", 15744, 48⟩ ⟨"G2in", 48, 48⟩,
    .copy ⟨"Fin", 0, 15792⟩ ⟨"ct", 0, 15792⟩,
    .copy ⟨"Fin", 15792, 24⟩ ⟨"G2out", 48, 24⟩,
    .call ⟨"ss", 0, 24⟩ "shake256" [.data ⟨"Fin", 0, 15816⟩, .scalar 24],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 15616⟩,
    .zero ⟨"Sp", 15616, 15616⟩,
    .zero ⟨"Sp", 31232, 128⟩,
    .zero ⟨"G2in", 24, 24⟩,
    .zero ⟨"G2out", 0, 72⟩,
    .zero ⟨"Fin", 15792, 24⟩,
    .zero ⟨"shake_input_seedSE", 0, 49⟩],
   [⟨"ct", 0, 15792⟩, ⟨"ss", 0, 24⟩], 0⟩

def p976_standard_encapsFailure : Program :=
  ⟨[⟨"ct", 15792, false⟩, ⟨"ss", 24, false⟩, ⟨"pk", 15632, false⟩, ⟨"B", 15616, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"G2in", 96, false⟩, ⟨"G2out", 72, false⟩, ⟨"Fin", 15816, false⟩, ⟨"shake_input_seedSE", 49, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 72, false⟩],
   [.call ⟨"G2in", 0, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 72],
    .copy ⟨"G2in", 24, 72⟩ ⟨"$rngFailurePostimage", 0, 72⟩],
   [], 1⟩

def p976_standard_decaps : Program :=
  ⟨[⟨"ss", 24, false⟩, ⟨"ct", 15792, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"Bp", 15616, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"S", 15616, false⟩, ⟨"G2in", 96, false⟩, ⟨"G2out", 72, false⟩, ⟨"Fin", 15816, false⟩, ⟨"shake_input_seedSEprime", 49, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 15616⟩ ⟨"sk", 15656, 15616⟩,
    .call ⟨"Bp", 0, 15616⟩ "frodo_unpack" [.data ⟨"ct", 0, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 15616, 128⟩, .scalar 128, .scalar 64, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 15616⟩, .data ⟨"S", 0, 15616⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 24, 24⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 24⟩ ⟨"sk", 31272, 24⟩,
    .copy ⟨"G2in", 48, 48⟩ ⟨"ct", 15744, 48⟩,
    .call ⟨"G2out", 0, 72⟩ "shake256" [.data ⟨"G2in", 0, 96⟩, .scalar 72],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 48⟩ ⟨"G2out", 0, 48⟩,
    .call ⟨"Sp", 0, 31360⟩ "shake256" [.data ⟨"shake_input_seedSEprime", 0, 49⟩, .scalar 31360],
    .call ⟨"Sp", 0, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 15616⟩, .scalar 7808],
    .call ⟨"Sp", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 15616, 15616⟩, .scalar 7808],
    .call ⟨"BBp", 0, 15616⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 15616, 15616⟩, .data ⟨"sk", 24, 16⟩],
    .call ⟨"Sp", 31232, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 31232, 128⟩, .scalar 64],
    .call ⟨"B", 0, 15616⟩ "frodo_unpack" [.data ⟨"sk", 40, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 15616⟩, .data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 31232, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 24, 24⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 15792⟩ ⟨"ct", 0, 15792⟩,
    .call ⟨"BBp", 0, 15616⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 15616⟩, .scalar 7808, .scalar 16],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 15616⟩, .data ⟨"BBp", 0, 15616⟩, .scalar 7808],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 15792, 24⟩ "ct_select" [.data ⟨"G2out", 48, 24⟩, .data ⟨"sk", 0, 24⟩, .scalar 24, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 24⟩ "shake256" [.data ⟨"Fin", 0, 15816⟩, .scalar 24],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 15616⟩,
    .zero ⟨"S", 0, 15616⟩,
    .zero ⟨"Sp", 15616, 15616⟩,
    .zero ⟨"Sp", 31232, 128⟩,
    .zero ⟨"G2in", 24, 24⟩,
    .zero ⟨"G2out", 0, 72⟩,
    .zero ⟨"Fin", 15792, 24⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 49⟩],
   [⟨"ss", 0, 24⟩], 0⟩

def p976_ephemeral_keygen : Program :=
  ⟨[⟨"pk", 15632, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"S", 31232, true⟩, ⟨"randomness", 64, false⟩, ⟨"shake_input_seedSE", 25, false⟩],
   [.call ⟨"randomness", 0, 64⟩ "randombytes" [.scalar 64],
    .call ⟨"pk", 0, 16⟩ "shake256" [.data ⟨"randomness", 48, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 24⟩ ⟨"randomness", 24, 24⟩,
    .call ⟨"S", 0, 31232⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 25⟩, .scalar 31232],
    .call ⟨"S", 0, 15616⟩ "frodo_sample_n" [.data ⟨"S", 0, 15616⟩, .scalar 7808],
    .call ⟨"S", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"S", 15616, 15616⟩, .scalar 7808],
    .call ⟨"B", 0, 15616⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 15616⟩, .data ⟨"S", 15616, 15616⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 15616⟩ "frodo_pack" [.data ⟨"B", 0, 15616⟩, .scalar 7808, .scalar 15616, .scalar 16],
    .copy ⟨"sk", 0, 24⟩ ⟨"randomness", 0, 24⟩,
    .copy ⟨"sk", 24, 15632⟩ ⟨"pk", 0, 15632⟩,
    .copy ⟨"sk", 15656, 15616⟩ ⟨"S", 0, 15616⟩,
    .call ⟨"sk", 31272, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .zero ⟨"S", 0, 15616⟩,
    .zero ⟨"S", 15616, 15616⟩,
    .zero ⟨"randomness", 0, 48⟩,
    .zero ⟨"shake_input_seedSE", 0, 25⟩],
   [⟨"pk", 0, 15632⟩, ⟨"sk", 0, 31296⟩], 0⟩

def p976_ephemeral_keygenFailure : Program :=
  ⟨[⟨"pk", 15632, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"S", 31232, true⟩, ⟨"randomness", 64, false⟩, ⟨"shake_input_seedSE", 25, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 64, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 64],
    .copy ⟨"randomness", 0, 64⟩ ⟨"$rngFailurePostimage", 0, 64⟩],
   [], 1⟩

def p976_ephemeral_encaps : Program :=
  ⟨[⟨"ct", 15744, false⟩, ⟨"ss", 24, false⟩, ⟨"pk", 15632, false⟩, ⟨"B", 15616, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"G2in", 48, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 15768, false⟩, ⟨"shake_input_seedSE", 25, false⟩],
   [.call ⟨"G2in", 0, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .call ⟨"G2in", 24, 24⟩ "randombytes" [.scalar 24],
    .call ⟨"G2out", 0, 48⟩ "shake256" [.data ⟨"G2in", 0, 48⟩, .scalar 48],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 24⟩ ⟨"G2out", 0, 24⟩,
    .call ⟨"Sp", 0, 31360⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 25⟩, .scalar 31360],
    .call ⟨"Sp", 0, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 15616⟩, .scalar 7808],
    .call ⟨"Sp", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 15616, 15616⟩, .scalar 7808],
    .call ⟨"Bp", 0, 15616⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 15616, 15616⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 15616⟩ "frodo_pack" [.data ⟨"Bp", 0, 15616⟩, .scalar 7808, .scalar 15616, .scalar 16],
    .call ⟨"Sp", 31232, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 31232, 128⟩, .scalar 64],
    .call ⟨"B", 0, 15616⟩ "frodo_unpack" [.data ⟨"pk", 16, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 15616⟩, .data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 31232, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 24, 24⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 15616, 128⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 128, .scalar 16],
    .copy ⟨"Fin", 0, 15744⟩ ⟨"ct", 0, 15744⟩,
    .copy ⟨"Fin", 15744, 24⟩ ⟨"G2out", 24, 24⟩,
    .call ⟨"ss", 0, 24⟩ "shake256" [.data ⟨"Fin", 0, 15768⟩, .scalar 24],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 15616⟩,
    .zero ⟨"Sp", 15616, 15616⟩,
    .zero ⟨"Sp", 31232, 128⟩,
    .zero ⟨"G2in", 24, 24⟩,
    .zero ⟨"G2out", 0, 48⟩,
    .zero ⟨"Fin", 15744, 24⟩,
    .zero ⟨"shake_input_seedSE", 0, 25⟩],
   [⟨"ct", 0, 15744⟩, ⟨"ss", 0, 24⟩], 0⟩

def p976_ephemeral_encapsFailure : Program :=
  ⟨[⟨"ct", 15744, false⟩, ⟨"ss", 24, false⟩, ⟨"pk", 15632, false⟩, ⟨"B", 15616, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"G2in", 48, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 15768, false⟩, ⟨"shake_input_seedSE", 25, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 24, false⟩],
   [.call ⟨"G2in", 0, 24⟩ "shake256" [.data ⟨"pk", 0, 15632⟩, .scalar 24],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 24],
    .copy ⟨"G2in", 24, 24⟩ ⟨"$rngFailurePostimage", 0, 24⟩],
   [], 1⟩

def p976_ephemeral_decaps : Program :=
  ⟨[⟨"ss", 24, false⟩, ⟨"ct", 15744, false⟩, ⟨"sk", 31296, false⟩, ⟨"B", 15616, true⟩, ⟨"Bp", 15616, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 15616, true⟩, ⟨"Sp", 31360, true⟩, ⟨"S", 15616, false⟩, ⟨"G2in", 48, false⟩, ⟨"G2out", 48, false⟩, ⟨"Fin", 15768, false⟩, ⟨"shake_input_seedSEprime", 25, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 15616⟩ ⟨"sk", 15656, 15616⟩,
    .call ⟨"Bp", 0, 15616⟩ "frodo_unpack" [.data ⟨"ct", 0, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 15616, 128⟩, .scalar 128, .scalar 64, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 15616⟩, .data ⟨"S", 0, 15616⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 24, 24⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 24⟩ ⟨"sk", 31272, 24⟩,
    .call ⟨"G2out", 0, 48⟩ "shake256" [.data ⟨"G2in", 0, 48⟩, .scalar 48],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 24⟩ ⟨"G2out", 0, 24⟩,
    .call ⟨"Sp", 0, 31360⟩ "shake256" [.data ⟨"shake_input_seedSEprime", 0, 25⟩, .scalar 31360],
    .call ⟨"Sp", 0, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 15616⟩, .scalar 7808],
    .call ⟨"Sp", 15616, 15616⟩ "frodo_sample_n" [.data ⟨"Sp", 15616, 15616⟩, .scalar 7808],
    .call ⟨"BBp", 0, 15616⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 15616, 15616⟩, .data ⟨"sk", 24, 16⟩],
    .call ⟨"Sp", 31232, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 31232, 128⟩, .scalar 64],
    .call ⟨"B", 0, 15616⟩ "frodo_unpack" [.data ⟨"sk", 40, 15616⟩, .scalar 15616, .scalar 7808, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 15616⟩, .data ⟨"Sp", 0, 15616⟩, .data ⟨"Sp", 31232, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 24, 24⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 15744⟩ ⟨"ct", 0, 15744⟩,
    .call ⟨"BBp", 0, 15616⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 15616⟩, .scalar 7808, .scalar 16],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 15616⟩, .data ⟨"BBp", 0, 15616⟩, .scalar 7808],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 15744, 24⟩ "ct_select" [.data ⟨"G2out", 24, 24⟩, .data ⟨"sk", 0, 24⟩, .scalar 24, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 24⟩ "shake256" [.data ⟨"Fin", 0, 15768⟩, .scalar 24],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 15616⟩,
    .zero ⟨"S", 0, 15616⟩,
    .zero ⟨"Sp", 15616, 15616⟩,
    .zero ⟨"Sp", 31232, 128⟩,
    .zero ⟨"G2in", 24, 24⟩,
    .zero ⟨"G2out", 0, 48⟩,
    .zero ⟨"Fin", 15744, 24⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 25⟩],
   [⟨"ss", 0, 24⟩], 0⟩

def p1344_standard_keygen : Program :=
  ⟨[⟨"pk", 21520, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"S", 43008, true⟩, ⟨"randomness", 112, false⟩, ⟨"shake_input_seedSE", 65, false⟩],
   [.call ⟨"randomness", 0, 112⟩ "randombytes" [.scalar 112],
    .call ⟨"pk", 0, 16⟩ "shake256" [.data ⟨"randomness", 96, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 64⟩ ⟨"randomness", 32, 64⟩,
    .call ⟨"S", 0, 43008⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 65⟩, .scalar 43008],
    .call ⟨"S", 0, 21504⟩ "frodo_sample_n" [.data ⟨"S", 0, 21504⟩, .scalar 10752],
    .call ⟨"S", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"S", 21504, 21504⟩, .scalar 10752],
    .call ⟨"B", 0, 21504⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 21504⟩, .data ⟨"S", 21504, 21504⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 21504⟩ "frodo_pack" [.data ⟨"B", 0, 21504⟩, .scalar 10752, .scalar 21504, .scalar 16],
    .copy ⟨"sk", 0, 32⟩ ⟨"randomness", 0, 32⟩,
    .copy ⟨"sk", 32, 21520⟩ ⟨"pk", 0, 21520⟩,
    .copy ⟨"sk", 21552, 21504⟩ ⟨"S", 0, 21504⟩,
    .call ⟨"sk", 43056, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .zero ⟨"S", 0, 21504⟩,
    .zero ⟨"S", 21504, 21504⟩,
    .zero ⟨"randomness", 0, 96⟩,
    .zero ⟨"shake_input_seedSE", 0, 65⟩],
   [⟨"pk", 0, 21520⟩, ⟨"sk", 0, 43088⟩], 0⟩

def p1344_standard_keygenFailure : Program :=
  ⟨[⟨"pk", 21520, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"S", 43008, true⟩, ⟨"randomness", 112, false⟩, ⟨"shake_input_seedSE", 65, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 112, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 112],
    .copy ⟨"randomness", 0, 112⟩ ⟨"$rngFailurePostimage", 0, 112⟩],
   [], 1⟩

def p1344_standard_encaps : Program :=
  ⟨[⟨"ct", 21696, false⟩, ⟨"ss", 32, false⟩, ⟨"pk", 21520, false⟩, ⟨"B", 21504, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"G2in", 128, false⟩, ⟨"G2out", 96, false⟩, ⟨"Fin", 21728, false⟩, ⟨"shake_input_seedSE", 65, false⟩],
   [.call ⟨"G2in", 0, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .call ⟨"G2in", 32, 96⟩ "randombytes" [.scalar 96],
    .call ⟨"G2out", 0, 96⟩ "shake256" [.data ⟨"G2in", 0, 128⟩, .scalar 96],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 64⟩ ⟨"G2out", 0, 64⟩,
    .call ⟨"Sp", 0, 43136⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 65⟩, .scalar 43136],
    .call ⟨"Sp", 0, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 21504⟩, .scalar 10752],
    .call ⟨"Sp", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 21504, 21504⟩, .scalar 10752],
    .call ⟨"Bp", 0, 21504⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 21504, 21504⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 21504⟩ "frodo_pack" [.data ⟨"Bp", 0, 21504⟩, .scalar 10752, .scalar 21504, .scalar 16],
    .call ⟨"Sp", 43008, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 43008, 128⟩, .scalar 64],
    .call ⟨"B", 0, 21504⟩ "frodo_unpack" [.data ⟨"pk", 16, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 21504⟩, .data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 43008, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 32, 32⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 21504, 128⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 128, .scalar 16],
    .copy ⟨"ct", 21632, 64⟩ ⟨"G2in", 64, 64⟩,
    .copy ⟨"Fin", 0, 21696⟩ ⟨"ct", 0, 21696⟩,
    .copy ⟨"Fin", 21696, 32⟩ ⟨"G2out", 64, 32⟩,
    .call ⟨"ss", 0, 32⟩ "shake256" [.data ⟨"Fin", 0, 21728⟩, .scalar 32],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 21504⟩,
    .zero ⟨"Sp", 21504, 21504⟩,
    .zero ⟨"Sp", 43008, 128⟩,
    .zero ⟨"G2in", 32, 32⟩,
    .zero ⟨"G2out", 0, 96⟩,
    .zero ⟨"Fin", 21696, 32⟩,
    .zero ⟨"shake_input_seedSE", 0, 65⟩],
   [⟨"ct", 0, 21696⟩, ⟨"ss", 0, 32⟩], 0⟩

def p1344_standard_encapsFailure : Program :=
  ⟨[⟨"ct", 21696, false⟩, ⟨"ss", 32, false⟩, ⟨"pk", 21520, false⟩, ⟨"B", 21504, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"G2in", 128, false⟩, ⟨"G2out", 96, false⟩, ⟨"Fin", 21728, false⟩, ⟨"shake_input_seedSE", 65, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 96, false⟩],
   [.call ⟨"G2in", 0, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 96],
    .copy ⟨"G2in", 32, 96⟩ ⟨"$rngFailurePostimage", 0, 96⟩],
   [], 1⟩

def p1344_standard_decaps : Program :=
  ⟨[⟨"ss", 32, false⟩, ⟨"ct", 21696, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"Bp", 21504, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"S", 21504, false⟩, ⟨"G2in", 128, false⟩, ⟨"G2out", 96, false⟩, ⟨"Fin", 21728, false⟩, ⟨"shake_input_seedSEprime", 65, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 21504⟩ ⟨"sk", 21552, 21504⟩,
    .call ⟨"Bp", 0, 21504⟩ "frodo_unpack" [.data ⟨"ct", 0, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 21504, 128⟩, .scalar 128, .scalar 64, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 21504⟩, .data ⟨"S", 0, 21504⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 32, 32⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 32⟩ ⟨"sk", 43056, 32⟩,
    .copy ⟨"G2in", 64, 64⟩ ⟨"ct", 21632, 64⟩,
    .call ⟨"G2out", 0, 96⟩ "shake256" [.data ⟨"G2in", 0, 128⟩, .scalar 96],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 64⟩ ⟨"G2out", 0, 64⟩,
    .call ⟨"Sp", 0, 43136⟩ "shake256" [.data ⟨"shake_input_seedSEprime", 0, 65⟩, .scalar 43136],
    .call ⟨"Sp", 0, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 21504⟩, .scalar 10752],
    .call ⟨"Sp", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 21504, 21504⟩, .scalar 10752],
    .call ⟨"BBp", 0, 21504⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 21504, 21504⟩, .data ⟨"sk", 32, 16⟩],
    .call ⟨"Sp", 43008, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 43008, 128⟩, .scalar 64],
    .call ⟨"B", 0, 21504⟩ "frodo_unpack" [.data ⟨"sk", 48, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 21504⟩, .data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 43008, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 32, 32⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 21696⟩ ⟨"ct", 0, 21696⟩,
    .call ⟨"BBp", 0, 21504⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 21504⟩, .scalar 10752, .scalar 16],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 21504⟩, .data ⟨"BBp", 0, 21504⟩, .scalar 10752],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 21696, 32⟩ "ct_select" [.data ⟨"G2out", 64, 32⟩, .data ⟨"sk", 0, 32⟩, .scalar 32, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 32⟩ "shake256" [.data ⟨"Fin", 0, 21728⟩, .scalar 32],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 21504⟩,
    .zero ⟨"S", 0, 21504⟩,
    .zero ⟨"Sp", 21504, 21504⟩,
    .zero ⟨"Sp", 43008, 128⟩,
    .zero ⟨"G2in", 32, 32⟩,
    .zero ⟨"G2out", 0, 96⟩,
    .zero ⟨"Fin", 21696, 32⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 65⟩],
   [⟨"ss", 0, 32⟩], 0⟩

def p1344_ephemeral_keygen : Program :=
  ⟨[⟨"pk", 21520, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"S", 43008, true⟩, ⟨"randomness", 80, false⟩, ⟨"shake_input_seedSE", 33, false⟩],
   [.call ⟨"randomness", 0, 80⟩ "randombytes" [.scalar 80],
    .call ⟨"pk", 0, 16⟩ "shake256" [.data ⟨"randomness", 64, 16⟩, .scalar 16],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 95,
    .copy ⟨"shake_input_seedSE", 1, 32⟩ ⟨"randomness", 32, 32⟩,
    .call ⟨"S", 0, 43008⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 33⟩, .scalar 43008],
    .call ⟨"S", 0, 21504⟩ "frodo_sample_n" [.data ⟨"S", 0, 21504⟩, .scalar 10752],
    .call ⟨"S", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"S", 21504, 21504⟩, .scalar 10752],
    .call ⟨"B", 0, 21504⟩ "frodo_mul_add_as_plus_e" [.data ⟨"S", 0, 21504⟩, .data ⟨"S", 21504, 21504⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"pk", 16, 21504⟩ "frodo_pack" [.data ⟨"B", 0, 21504⟩, .scalar 10752, .scalar 21504, .scalar 16],
    .copy ⟨"sk", 0, 32⟩ ⟨"randomness", 0, 32⟩,
    .copy ⟨"sk", 32, 21520⟩ ⟨"pk", 0, 21520⟩,
    .copy ⟨"sk", 21552, 21504⟩ ⟨"S", 0, 21504⟩,
    .call ⟨"sk", 43056, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .zero ⟨"S", 0, 21504⟩,
    .zero ⟨"S", 21504, 21504⟩,
    .zero ⟨"randomness", 0, 64⟩,
    .zero ⟨"shake_input_seedSE", 0, 33⟩],
   [⟨"pk", 0, 21520⟩, ⟨"sk", 0, 43088⟩], 0⟩

def p1344_ephemeral_keygenFailure : Program :=
  ⟨[⟨"pk", 21520, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"S", 43008, true⟩, ⟨"randomness", 80, false⟩, ⟨"shake_input_seedSE", 33, false⟩, ⟨"$ret0", 0, false⟩, ⟨"$rngFailurePostimage", 80, false⟩],
   [.call ⟨"$ret0", 0, 0⟩ "randombytes" [.scalar 80],
    .copy ⟨"randomness", 0, 80⟩ ⟨"$rngFailurePostimage", 0, 80⟩],
   [], 1⟩

def p1344_ephemeral_encaps : Program :=
  ⟨[⟨"ct", 21632, false⟩, ⟨"ss", 32, false⟩, ⟨"pk", 21520, false⟩, ⟨"B", 21504, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 64, false⟩, ⟨"Fin", 21664, false⟩, ⟨"shake_input_seedSE", 33, false⟩],
   [.call ⟨"G2in", 0, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .call ⟨"G2in", 32, 32⟩ "randombytes" [.scalar 32],
    .call ⟨"G2out", 0, 64⟩ "shake256" [.data ⟨"G2in", 0, 64⟩, .scalar 64],
    .byte ⟨"shake_input_seedSE", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSE", 1, 32⟩ ⟨"G2out", 0, 32⟩,
    .call ⟨"Sp", 0, 43136⟩ "shake256" [.data ⟨"shake_input_seedSE", 0, 33⟩, .scalar 43136],
    .call ⟨"Sp", 0, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 21504⟩, .scalar 10752],
    .call ⟨"Sp", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 21504, 21504⟩, .scalar 10752],
    .call ⟨"Bp", 0, 21504⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 21504, 21504⟩, .data ⟨"pk", 0, 16⟩],
    .call ⟨"ct", 0, 21504⟩ "frodo_pack" [.data ⟨"Bp", 0, 21504⟩, .scalar 10752, .scalar 21504, .scalar 16],
    .call ⟨"Sp", 43008, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 43008, 128⟩, .scalar 64],
    .call ⟨"B", 0, 21504⟩ "frodo_unpack" [.data ⟨"pk", 16, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"V", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 21504⟩, .data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 43008, 128⟩],
    .call ⟨"C", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 32, 32⟩],
    .call ⟨"C", 0, 128⟩ "frodo_add" [.data ⟨"V", 0, 128⟩, .data ⟨"C", 0, 128⟩],
    .call ⟨"ct", 21504, 128⟩ "frodo_pack" [.data ⟨"C", 0, 128⟩, .scalar 64, .scalar 128, .scalar 16],
    .copy ⟨"Fin", 0, 21632⟩ ⟨"ct", 0, 21632⟩,
    .copy ⟨"Fin", 21632, 32⟩ ⟨"G2out", 32, 32⟩,
    .call ⟨"ss", 0, 32⟩ "shake256" [.data ⟨"Fin", 0, 21664⟩, .scalar 32],
    .zero ⟨"V", 0, 128⟩,
    .zero ⟨"Sp", 0, 21504⟩,
    .zero ⟨"Sp", 21504, 21504⟩,
    .zero ⟨"Sp", 43008, 128⟩,
    .zero ⟨"G2in", 32, 32⟩,
    .zero ⟨"G2out", 0, 64⟩,
    .zero ⟨"Fin", 21632, 32⟩,
    .zero ⟨"shake_input_seedSE", 0, 33⟩],
   [⟨"ct", 0, 21632⟩, ⟨"ss", 0, 32⟩], 0⟩

def p1344_ephemeral_encapsFailure : Program :=
  ⟨[⟨"ct", 21632, false⟩, ⟨"ss", 32, false⟩, ⟨"pk", 21520, false⟩, ⟨"B", 21504, true⟩, ⟨"V", 128, true⟩, ⟨"C", 128, true⟩, ⟨"Bp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 64, false⟩, ⟨"Fin", 21664, false⟩, ⟨"shake_input_seedSE", 33, false⟩, ⟨"$ret1", 0, false⟩, ⟨"$rngFailurePostimage", 32, false⟩],
   [.call ⟨"G2in", 0, 32⟩ "shake256" [.data ⟨"pk", 0, 21520⟩, .scalar 32],
    .call ⟨"$ret1", 0, 0⟩ "randombytes" [.scalar 32],
    .copy ⟨"G2in", 32, 32⟩ ⟨"$rngFailurePostimage", 0, 32⟩],
   [], 1⟩

def p1344_ephemeral_decaps : Program :=
  ⟨[⟨"ss", 32, false⟩, ⟨"ct", 21632, false⟩, ⟨"sk", 43088, false⟩, ⟨"B", 21504, true⟩, ⟨"Bp", 21504, true⟩, ⟨"W", 128, true⟩, ⟨"C", 128, true⟩, ⟨"CC", 128, true⟩, ⟨"BBp", 21504, true⟩, ⟨"Sp", 43136, true⟩, ⟨"S", 21504, false⟩, ⟨"G2in", 64, false⟩, ⟨"G2out", 64, false⟩, ⟨"Fin", 21664, false⟩, ⟨"shake_input_seedSEprime", 33, false⟩, ⟨"$ret16", 1, false⟩, ⟨"$ret17", 1, false⟩, ⟨"$ret18", 1, false⟩],
   [.copy ⟨"S", 0, 21504⟩ ⟨"sk", 21552, 21504⟩,
    .call ⟨"Bp", 0, 21504⟩ "frodo_unpack" [.data ⟨"ct", 0, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"C", 0, 128⟩ "frodo_unpack" [.data ⟨"ct", 21504, 128⟩, .scalar 128, .scalar 64, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_bs" [.data ⟨"Bp", 0, 21504⟩, .data ⟨"S", 0, 21504⟩],
    .call ⟨"W", 0, 128⟩ "frodo_sub" [.data ⟨"C", 0, 128⟩, .data ⟨"W", 0, 128⟩],
    .call ⟨"G2in", 32, 32⟩ "frodo_key_decode" [.data ⟨"W", 0, 128⟩],
    .copy ⟨"G2in", 0, 32⟩ ⟨"sk", 43056, 32⟩,
    .call ⟨"G2out", 0, 64⟩ "shake256" [.data ⟨"G2in", 0, 64⟩, .scalar 64],
    .byte ⟨"shake_input_seedSEprime", 0, 1⟩ 150,
    .copy ⟨"shake_input_seedSEprime", 1, 32⟩ ⟨"G2out", 0, 32⟩,
    .call ⟨"Sp", 0, 43136⟩ "shake256" [.data ⟨"shake_input_seedSEprime", 0, 33⟩, .scalar 43136],
    .call ⟨"Sp", 0, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 0, 21504⟩, .scalar 10752],
    .call ⟨"Sp", 21504, 21504⟩ "frodo_sample_n" [.data ⟨"Sp", 21504, 21504⟩, .scalar 10752],
    .call ⟨"BBp", 0, 21504⟩ "frodo_mul_add_sa_plus_e" [.data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 21504, 21504⟩, .data ⟨"sk", 32, 16⟩],
    .call ⟨"Sp", 43008, 128⟩ "frodo_sample_n" [.data ⟨"Sp", 43008, 128⟩, .scalar 64],
    .call ⟨"B", 0, 21504⟩ "frodo_unpack" [.data ⟨"sk", 48, 21504⟩, .scalar 21504, .scalar 10752, .scalar 16],
    .call ⟨"W", 0, 128⟩ "frodo_mul_add_sb_plus_e" [.data ⟨"B", 0, 21504⟩, .data ⟨"Sp", 0, 21504⟩, .data ⟨"Sp", 43008, 128⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_key_encode" [.data ⟨"G2in", 32, 32⟩],
    .call ⟨"CC", 0, 128⟩ "frodo_add" [.data ⟨"W", 0, 128⟩, .data ⟨"CC", 0, 128⟩],
    .copy ⟨"Fin", 0, 21632⟩ ⟨"ct", 0, 21632⟩,
    .call ⟨"BBp", 0, 21504⟩ "frodo_reduce_q" [.data ⟨"BBp", 0, 21504⟩, .scalar 10752, .scalar 16],
    .call ⟨"$ret16", 0, 1⟩ "ct_verify" [.data ⟨"Bp", 0, 21504⟩, .data ⟨"BBp", 0, 21504⟩, .scalar 10752],
    .call ⟨"$ret17", 0, 1⟩ "ct_verify" [.data ⟨"C", 0, 128⟩, .data ⟨"CC", 0, 128⟩, .scalar 64],
    .call ⟨"$ret18", 0, 1⟩ "mask_or" [.data ⟨"$ret16", 0, 1⟩, .data ⟨"$ret17", 0, 1⟩],
    .call ⟨"Fin", 21632, 32⟩ "ct_select" [.data ⟨"G2out", 32, 32⟩, .data ⟨"sk", 0, 32⟩, .scalar 32, .data ⟨"$ret18", 0, 1⟩],
    .call ⟨"ss", 0, 32⟩ "shake256" [.data ⟨"Fin", 0, 21664⟩, .scalar 32],
    .zero ⟨"W", 0, 128⟩,
    .zero ⟨"Sp", 0, 21504⟩,
    .zero ⟨"S", 0, 21504⟩,
    .zero ⟨"Sp", 21504, 21504⟩,
    .zero ⟨"Sp", 43008, 128⟩,
    .zero ⟨"G2in", 32, 32⟩,
    .zero ⟨"G2out", 0, 64⟩,
    .zero ⟨"Fin", 21632, 32⟩,
    .zero ⟨"shake_input_seedSEprime", 0, 33⟩],
   [⟨"ss", 0, 32⟩], 0⟩

def sourceProgram : Profile → SourcePath → Program
  | ⟨.l640,.standard,.aes⟩, .keygen => p640_standard_keygen
  | ⟨.l640,.standard,.aes⟩, .keygenFailure => p640_standard_keygenFailure
  | ⟨.l640,.standard,.aes⟩, .encaps => p640_standard_encaps
  | ⟨.l640,.standard,.aes⟩, .encapsFailure => p640_standard_encapsFailure
  | ⟨.l640,.standard,.aes⟩, .decaps => p640_standard_decaps
  | ⟨.l640,.standard,.shake⟩, .keygen => p640_standard_keygen
  | ⟨.l640,.standard,.shake⟩, .keygenFailure => p640_standard_keygenFailure
  | ⟨.l640,.standard,.shake⟩, .encaps => p640_standard_encaps
  | ⟨.l640,.standard,.shake⟩, .encapsFailure => p640_standard_encapsFailure
  | ⟨.l640,.standard,.shake⟩, .decaps => p640_standard_decaps
  | ⟨.l640,.ephemeral,.aes⟩, .keygen => p640_ephemeral_keygen
  | ⟨.l640,.ephemeral,.aes⟩, .keygenFailure => p640_ephemeral_keygenFailure
  | ⟨.l640,.ephemeral,.aes⟩, .encaps => p640_ephemeral_encaps
  | ⟨.l640,.ephemeral,.aes⟩, .encapsFailure => p640_ephemeral_encapsFailure
  | ⟨.l640,.ephemeral,.aes⟩, .decaps => p640_ephemeral_decaps
  | ⟨.l640,.ephemeral,.shake⟩, .keygen => p640_ephemeral_keygen
  | ⟨.l640,.ephemeral,.shake⟩, .keygenFailure => p640_ephemeral_keygenFailure
  | ⟨.l640,.ephemeral,.shake⟩, .encaps => p640_ephemeral_encaps
  | ⟨.l640,.ephemeral,.shake⟩, .encapsFailure => p640_ephemeral_encapsFailure
  | ⟨.l640,.ephemeral,.shake⟩, .decaps => p640_ephemeral_decaps
  | ⟨.l976,.standard,.aes⟩, .keygen => p976_standard_keygen
  | ⟨.l976,.standard,.aes⟩, .keygenFailure => p976_standard_keygenFailure
  | ⟨.l976,.standard,.aes⟩, .encaps => p976_standard_encaps
  | ⟨.l976,.standard,.aes⟩, .encapsFailure => p976_standard_encapsFailure
  | ⟨.l976,.standard,.aes⟩, .decaps => p976_standard_decaps
  | ⟨.l976,.standard,.shake⟩, .keygen => p976_standard_keygen
  | ⟨.l976,.standard,.shake⟩, .keygenFailure => p976_standard_keygenFailure
  | ⟨.l976,.standard,.shake⟩, .encaps => p976_standard_encaps
  | ⟨.l976,.standard,.shake⟩, .encapsFailure => p976_standard_encapsFailure
  | ⟨.l976,.standard,.shake⟩, .decaps => p976_standard_decaps
  | ⟨.l976,.ephemeral,.aes⟩, .keygen => p976_ephemeral_keygen
  | ⟨.l976,.ephemeral,.aes⟩, .keygenFailure => p976_ephemeral_keygenFailure
  | ⟨.l976,.ephemeral,.aes⟩, .encaps => p976_ephemeral_encaps
  | ⟨.l976,.ephemeral,.aes⟩, .encapsFailure => p976_ephemeral_encapsFailure
  | ⟨.l976,.ephemeral,.aes⟩, .decaps => p976_ephemeral_decaps
  | ⟨.l976,.ephemeral,.shake⟩, .keygen => p976_ephemeral_keygen
  | ⟨.l976,.ephemeral,.shake⟩, .keygenFailure => p976_ephemeral_keygenFailure
  | ⟨.l976,.ephemeral,.shake⟩, .encaps => p976_ephemeral_encaps
  | ⟨.l976,.ephemeral,.shake⟩, .encapsFailure => p976_ephemeral_encapsFailure
  | ⟨.l976,.ephemeral,.shake⟩, .decaps => p976_ephemeral_decaps
  | ⟨.l1344,.standard,.aes⟩, .keygen => p1344_standard_keygen
  | ⟨.l1344,.standard,.aes⟩, .keygenFailure => p1344_standard_keygenFailure
  | ⟨.l1344,.standard,.aes⟩, .encaps => p1344_standard_encaps
  | ⟨.l1344,.standard,.aes⟩, .encapsFailure => p1344_standard_encapsFailure
  | ⟨.l1344,.standard,.aes⟩, .decaps => p1344_standard_decaps
  | ⟨.l1344,.standard,.shake⟩, .keygen => p1344_standard_keygen
  | ⟨.l1344,.standard,.shake⟩, .keygenFailure => p1344_standard_keygenFailure
  | ⟨.l1344,.standard,.shake⟩, .encaps => p1344_standard_encaps
  | ⟨.l1344,.standard,.shake⟩, .encapsFailure => p1344_standard_encapsFailure
  | ⟨.l1344,.standard,.shake⟩, .decaps => p1344_standard_decaps
  | ⟨.l1344,.ephemeral,.aes⟩, .keygen => p1344_ephemeral_keygen
  | ⟨.l1344,.ephemeral,.aes⟩, .keygenFailure => p1344_ephemeral_keygenFailure
  | ⟨.l1344,.ephemeral,.aes⟩, .encaps => p1344_ephemeral_encaps
  | ⟨.l1344,.ephemeral,.aes⟩, .encapsFailure => p1344_ephemeral_encapsFailure
  | ⟨.l1344,.ephemeral,.aes⟩, .decaps => p1344_ephemeral_decaps
  | ⟨.l1344,.ephemeral,.shake⟩, .keygen => p1344_ephemeral_keygen
  | ⟨.l1344,.ephemeral,.shake⟩, .keygenFailure => p1344_ephemeral_keygenFailure
  | ⟨.l1344,.ephemeral,.shake⟩, .encaps => p1344_ephemeral_encaps
  | ⟨.l1344,.ephemeral,.shake⟩, .encapsFailure => p1344_ephemeral_encapsFailure
  | ⟨.l1344,.ephemeral,.shake⟩, .decaps => p1344_ephemeral_decaps

end Frodo.KEM.Caller.Heap
