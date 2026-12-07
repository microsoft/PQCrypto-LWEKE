/-
Copyright (c) 2024 Devon Tuma. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
Authors: Devon Tuma
-/
import Mathlib.Control.Monad.Writer
import Batteries.Control.AlternativeMonad

/-!
# Laws for well behaved monadic `failure` operation
-/

universe u v w

namespace WriterT

section basic

variable {m : Type u → Type v} [Monad m] {ω : Type u} {α β γ : Type u}

variable [Monoid ω]

@[simp]
lemma run_monadLift (x : m α) : (monadLift x : WriterT ω m α).run = (·, 1) <$> x := rfl

lemma liftM_def (x : m α) :
    (liftM x : WriterT ω m α) = WriterT.mk ((·, 1) <$> x) := rfl

lemma monadLift_def (x : m α) :
    (MonadLift.monadLift x : WriterT ω m α) = WriterT.mk ((·, 1) <$> x) := rfl

lemma bind_def (x : WriterT ω m α) (f : α → WriterT ω m β) :
    x >>= f = WriterT.mk (x.run >>= fun (a, w₁) ↦
      (Prod.map id (w₁ * ·)) <$> (f a)) := rfl

@[simp]
lemma run_seqLeft {m : Type u → Type v} [Monad m] {ω : Type u} [Monoid ω] {α β : Type u}
    (x : WriterT ω m α) (y : WriterT ω m β) :
    (x *> y).run = x.run >>= fun z => Prod.map id (z.2 * ·) <$> y.run := rfl

end basic

section fail

variable {m : Type u → Type v} [AlternativeMonad m] {ω : Type u} {α β γ : Type u}

@[always_inline, inline]
protected def orElse {α : Type u} (x₁ : WriterT ω m α)
    (x₂ : Unit → WriterT ω m α) : WriterT ω m α :=
  WriterT.mk (x₁.run <|> (x₂ ()).run)

@[always_inline, inline]
protected def failure {α : Type u} : WriterT ω m α := WriterT.mk failure

instance [Monoid ω] : AlternativeMonad (WriterT ω m) where
  failure := WriterT.failure
  orElse  := WriterT.orElse

@[simp]
lemma run_failure [Monoid ω] {α : Type u} : (failure : WriterT ω m α).run = failure := rfl

instance [Monoid ω] [LawfulMonad m] [LawfulAlternative m] :
    LawfulAlternative (WriterT ω m) where
  map_failure f := by apply WriterT.ext; simp [WriterT.run_map, WriterT.run_failure]
  failure_seq f := by
    apply WriterT.ext
    simp [Seq.seq, WriterT.run_bind, WriterT.run_failure]
  orElse_failure x := by apply WriterT.ext; exact orElse_failure x.run
  failure_orElse x := by apply WriterT.ext; exact failure_orElse x.run
  orElse_assoc x y z := by apply WriterT.ext; exact orElse_assoc x.run y.run z.run
  map_orElse x y f := by
    apply WriterT.ext
    exact map_orElse x.run y.run (Prod.map f id)

instance [Monoid ω] [LawfulMonad m] : LawfulMonadLift m (WriterT ω m) where
  monadLift_pure x := by
    apply WriterT.ext
    change (·, (1 : ω)) <$> (pure x : m _) = pure (x, (1 : ω))
    simp
  monadLift_bind {α β} x y := by
    apply WriterT.ext
    change (·, (1 : ω)) <$> (x >>= y) = ((·, (1 : ω)) <$> x) >>= fun (a, w₁) => Prod.map id (w₁ * ·) <$> ((·, (1 : ω)) <$> y a)
    simp only [map_eq_pure_bind, bind_assoc, pure_bind, Prod.map_apply, id_eq, one_mul]

end fail

end WriterT
