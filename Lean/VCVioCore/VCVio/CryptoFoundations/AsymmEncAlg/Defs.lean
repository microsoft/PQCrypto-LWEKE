/-
Copyright (c) 2024 Devon Tuma. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
Authors: Devon Tuma, Quang Dao
-/

/-! The runtime-independent records from VCVio 1a771a60.
The game/runtime and measure APIs are not part of this backport. -/

universe u

/-- A public-key encryption scheme with messages `M`, public keys `PK`, secret keys `SK` and
ciphertexts `C`, whose algorithms run in the monad `m`. The structure holds only the algorithms.
Experiments over a general monad take a `ProbCompRuntime m` separately, which gives the
probabilities and runs the experiment's own sampling in `m`. -/
@[ext]
structure AsymmEncAlg (m : Type → Type u) [Monad m] (M PK SK C : Type) where
  /-- Sample a public/secret key pair. -/
  keygen : m (PK × SK)
  /-- Encrypt a message under a public key. -/
  encrypt : (pk : PK) → (msg : M) → m C
  /-- Decrypt a ciphertext under a secret key, returning `none` on rejection. -/
  decrypt : (sk : SK) → (c : C) → m (Option M)

/-- An explicit-coins asymmetric encryption scheme in the monad `m`.

Key generation runs in `m`. Encryption is a pure function of the public key, the message and coins
of type `R`, and decryption is a pure function of the secret key and the ciphertext. This form is
for constructions that choose the coins themselves, for example by deriving them from a hash of the
message, as the Fujisaki–Okamoto T transform does. `AsymmEncAlg.ExplicitCoins.toAsymmEncAlg`
recovers an ordinary scheme by sampling the coins uniformly. -/
structure AsymmEncAlg.ExplicitCoins (m : Type → Type u) [Monad m] (M PK SK R C : Type) where
  /-- Sample a public/secret key pair. -/
  keygen : m (PK × SK)
  /-- Deterministically encrypt a message under a public key using the supplied coins. -/
  encrypt : (pk : PK) → (msg : M) → (coins : R) → C
  /-- Deterministically decrypt a ciphertext under a secret key, returning `none` on rejection. -/
  decrypt : (sk : SK) → (c : C) → Option M

/-- `PKE_Alg` is an alternative name for `AsymmEncAlg`, the type of public-key encryption
schemes. -/
abbrev PKE_Alg := AsymmEncAlg

