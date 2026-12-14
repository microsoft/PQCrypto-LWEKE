import SecurityProofs.GHS.TestDraw

/-! Count supplementary key generations as explicit oracle calls. Interpreting
each request by the actual KeyGen algorithm gives the private list sampler
used in the tester, with a pathwise bound independent of its output. -/
namespace Frodo.Security.GHS.Theorem7.KeygenCalls
open OracleComp OracleSpec USimulation
noncomputable section

variable {PK SK X : Type}

def requests (PK SK : Type) : (n : ℕ) → OracleComp (Unit →ₒ (PK × SK)) (Fin n → PK × SK)
  | 0 => pure Fin.elim0
  | n + 1 => do
    let x ← liftM (query (spec:=Unit →ₒ (PK × SK)) () ())
    let xs ← requests PK SK n
    return Fin.cases x xs

theorem budget (PK SK : Type) (n : ℕ) : Within (fun _ => 1) (requests PK SK n) n := by
  induction n with
  | zero => trivial
  | succ n ih =>
    rw [requests]
    exact ⟨Nat.succ_le_succ (Nat.zero_le _), fun _ =>
      Within.bind ih (m:=0) (fun _ => trivial)⟩

def serve (d : ProbComp (PK × SK)) (a : OracleComp (Unit →ₒ (PK × SK)) X) : ProbComp X :=
  simulateQ ⟨fun | query _ _ => d⟩ a

theorem serve_requests (d : ProbComp (PK × SK)) (n : ℕ) :
    serve d (requests PK SK n) = STEventTrace.keys d n := by
  unfold serve
  induction n with
  | zero => simp [requests, STEventTrace.keys]
  | succ n ih =>
    simp only [requests, STEventTrace.keys, simulateQ_bind, Function.comp_def,
      simulateQ_pure, simulateQ_query, ih]

variable {M S C R : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]

/-- After the supplementary list has been supplied, neither test depends
on the base scheme's key-generation procedure for a fixed attacker. -/
theorem postTest_keygen (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) (pk : Fin u → PK)
    (t : STChallenge.Tape u cap M) (d : ProbComp (PK × SK)) :
    postTest cap dummy {P with keygen := d} A b pk t = postTest cap dummy P A b pk t := by
  rfl

end
end Frodo.Security.GHS.Theorem7.KeygenCalls
