import SecurityProofs.AppendixC.STSecretSemantics
import SecurityProofs.AppendixC.STSecretBound

/-! Quantitative replacement of the secret plaintext check on the printed
multi-user OW-PCA game. All users share a single untagged G table. -/
namespace Frodo.Security.STSecret
open Games OracleComp OracleSpec USimulation
open scoped Classical
noncomputable section
variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Replacing the secret Figure 7 decoder in Figure 6 by public candidate
re-encryption loses at most one multi-user correctness charge per distinct
G input. Direct G calls, plaintext checks, and valid challenges each touch
at most one such input in the equivalent candidate-check game. When the
participant makes no plaintext checks, the two games coincide. -/
theorem figure6_check_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap g p : ℕ) (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M))
    (hg : ∀ pub, Within gCost (A pub) g) (hp : ∀ pub, Within pCost (A pub) p) :
    Games.searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pub => withG (A pub)))) ≤
      Games.searchAdvantage (runROM (Games.owPCA (STCoinReplace.scheme P S false) u cap
        (fun pub => STFigure6.embed (STCoinReplace.compile P pub (A pub))))) +
        (if p = 0 then 0 else (g+p+u*cap:ℕ) * (u:ℝ) * (oneKeyFailure P total).toReal) := by
  rw [game_secret,← game_public]
  exact game_le_budget P total u cap g p A hg hp true false

end
end Frodo.Security.STSecret
