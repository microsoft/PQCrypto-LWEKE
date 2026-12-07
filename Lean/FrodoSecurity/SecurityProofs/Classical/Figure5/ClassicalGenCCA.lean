import SecurityProofs.Classical.Figure5.ClassicalGenInterface

/-! One- and many-receiver classical CCA for adversaries that request Gen
matrices during play. The original channel budgets count the same operations
before and after freezing the additional Gen channel. -/
namespace Frodo.Security.Figure5ClassicalGen
open Frodo Ietf Games OracleSpec OracleComp Figure5Profile USimulation
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5FreshGenSource (family rawGame)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000

abbrev Player (p : Profile) (u : ℕ) := (Fin u→Pub p) → OracleComp (Shared p (Figure5CoeffHybridLayout.Ext p u)) Bool

def attacker (A : Player p u) (G : PublicGenLazy.Table p) : Figure5CoeffHybrid.Att p u :=
  fun ks => specialize p G (A ks)

def game (p : Profile) (base : Primitives) (u c : ℕ) (A : Player p u) := rawGame p base u c (attacker A)

/-- Uniform caps on the public source tree. Gen queries can be interleaved
with all five original query channels. -/
structure Caps (A : Player p u) (g f d k e : ℕ) : Prop where
  digest : ∀pk, Within (originalCost gCost) (A pk) g
  hash : ∀pk, Within (originalCost fCost) (A pk) f
  decap : ∀pk, Within (originalCost dCost) (A pk) d
  keyRow : ∀pk, Within (originalCost (rowCost 1 0)) (A pk) k
  encRow : ∀pk, Within (originalCost (rowCost 0 1)) (A pk) e

/-- A participant is supplied as a public-key dependent controller and a
bound on its own Gen reads. The other callbacks can share the same cache. -/
structure BoundedPlayer (p : Profile) (u q : ℕ) where
  program : Player p u
  reads : ∀pk, Within (work (fun _ => 0)) (program pk) q

theorem BoundedPlayer.play (A : BoundedPlayer p u q) (pk : Fin u→Pub p)
    (K : Callbacks p (Figure5CoeffHybridLayout.Ext p u) S) (s : S) (c : PublicGenLazy.Cache p)
    (fee : _→ℕ) (b : ℕ) (other : Within (originalCost fee) (A.program pk) b)
    (cost : ∀ i x st, Within PublicGenLazy.cost (K i x st) (fee i)) :
    let R := route (joint K) (A.program pk) s
    (PublicGenLazy.cached p R.run c).map Prod.fst = (Figure5FreshGenSource.law p).bind (fun G =>
      PublicGenLazy.fixed p (PublicGenLazy.overlay p c G)
        (route K (attacker A.program (PublicGenLazy.overlay p c G) pk) s)) ∧
    ∀ z ∈ (PublicGenLazy.cached p R.run c).support, z.2≤q+b :=
  online K _ s c _ _ (combined _ _ _ _ (A.reads pk) other) cost

theorem one (p : Profile) (base : Primitives) (A : Player p 1) (g f d k e t : ℕ)
    (caps : Caps A g f d k e) (ok : game p base 1 1 A none=0) :
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (attacker A G)
    Figure5MixtureSecurity.advantage (game p base 1 1 A) ok ≤
      Figure5OnePrinted.bound p g f d k e (Figure5OneFiniteLWE.bound p base g B t+
        (Figure5FiniteGaussian320.coefficientBudget p (1+k) (1+(e+d*g)):ℝ)/2^320) :=
  Figure5OneFiniteLWE.one p base (attacker A) g f d k e t
    (fun G pk => original_budget p G _ _ _ (caps.digest pk)) (fun G pk => original_budget p G _ _ _ (caps.hash pk))
    (fun G pk => original_budget p G _ _ _ (caps.decap pk)) (fun G pk => original_budget p G _ _ _ (caps.keyRow pk))
    (fun G pk => original_budget p G _ _ _ (caps.encRow pk)) ok

theorem many (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Player p u)
    (g f d k e t : ℕ) (caps : Caps A g f d k e) (ok : game p base u c A none=0) :
    let N := u*c
    let q := g+(N-1)+d
    let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (attacker A G)
    Figure5MixtureSecurity.advantage (game p base u c A) ok ≤
      Figure5FreshLWE.bound p N q (f+(N-1)+2*d) d (k+(u-1)) (e+(N-1)+d+d*q)
        (Figure5GatedUniformSecret.uniformBound p base (Figure5OneFinite.gaussian p) q B t) :=
  Figure5GatedUniformSecret.indCCA_to_uniform_secret p base u c (attacker A) g f d k e t
    (fun G pk => original_budget p G _ _ _ (caps.digest pk)) (fun G pk => original_budget p G _ _ _ (caps.hash pk))
    (fun G pk => original_budget p G _ _ _ (caps.decap pk)) (fun G pk => original_budget p G _ _ _ (caps.keyRow pk))
    (fun G pk => original_budget p G _ _ _ (caps.encRow pk)) ok

end
end Frodo.Security.Figure5ClassicalGen
