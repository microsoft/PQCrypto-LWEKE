import SecurityProofs.Classical.Figure5.CoeffHybridMap
import SecurityProofs.Classical.Figure5.CoeffKEM
import SecurityProofs.Classical.Figure5.CoeffSimCore

/-! Relabel the coefficient oracle from a separate adversary interface to a
public KEM oracle. Every request and its cost are preserved. -/
namespace Frodo.Security.Figure5CoeffHybridLayout
open Frodo Games OracleComp OracleSpec USimulation AdaptiveNoise Figure5Profile
open Figure5UserHybrid (ask Source)
open Frodo.KEM (Profile)
noncomputable section
variable {X : Type}
abbrev Old (p : Profile) (u : ℕ) := Source u (Figure5CoeffKEM.Hash p) (Body p × Salt p) (Field p)
abbrev Ext (p : Profile) (u : ℕ) := Old p u ++ₒ NoiseTape.Expand p
abbrev Intf (p : Profile) (u : ℕ) := Source u (Figure5CoeffKEM.Oracles p) (Body p × Salt p) (Field p)

def pack (p : Profile) (A : OracleComp (Ext p u) X) : OracleComp (Intf p u) X :=
  simulateQ (⟨fun
    | query i x => by
      rcases i with ((n | i) | j) | d
      · exact ask (O:=Intf p u) (.inl (.inl n)) x
      · exact ask (O:=Intf p u) (.inl (.inr (.inl i))) x
      · exact ask (O:=Intf p u) (.inr j) x
      · exact ask (O:=Intf p u) (.inl (.inr (.inr d))) x⟩ : QueryImpl (Ext p u) _) A

def unpack (p : Profile) (A : OracleComp (Intf p u) X) : OracleComp (Ext p u) X :=
  simulateQ (⟨fun
    | query i x => by
      rcases i with (n | (i|d)) | j
      · exact ask (O:=Ext p u) (.inl (.inl (.inl n))) x
      · exact ask (O:=Ext p u) (.inl (.inl (.inr i))) x
      · exact ask (O:=Ext p u) (.inr d) x
      · exact ask (O:=Ext p u) (.inl (.inr j)) x⟩ : QueryImpl (Intf p u) _) A

theorem unpack_pack (p : Profile) (A : OracleComp (Ext p u) X) : unpack p (pack p A) = A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    have step := congrArg (fun f => ask (O:=Ext p u) i x >>= f) (funext ih)
    rcases i with ((n|i)|j)|d <;> exact step

theorem pack_unpack (p : Profile) (A : OracleComp (Intf p u) X) : pack p (unpack p A) = A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    have step := congrArg (fun f => ask (O:=Intf p u) i x >>= f) (funext ih)
    rcases i with (n|(i|d))|j <;> exact step

private theorem pub_fixed (p : Profile) (T : NoiseTape.Tables p) (A : PublicComp (Figure5CoeffKEM.Oracles p) X) :
    Figure5CoeffHybridMap.pub (N:=NoiseTape.Expand p) T A = Figure5CoeffKEM.fixPublic p T A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with n|(i|d)
    · exact congrArg (fun f => ask (O:=PublicOracles (Figure5CoeffKEM.Hash p)) (.inl n) x >>= f) (funext ih)
    · exact congrArg (fun f => ask (O:=PublicOracles (Figure5CoeffKEM.Hash p)) (.inr i) x >>= f) (funext ih)
    · exact ih (T d x)

private theorem kem_ext {I PK SK C K : Type} {H : OracleSpec I} {P Q : Games.KEM H PK SK C K}
    (hk : P.keygen = Q.keygen) (he : P.encaps = Q.encaps) (hd : P.decaps = Q.decaps) : P = Q := by
  cases P; cases Q; congr

theorem project_eq (p : Profile) (base : Ietf.Primitives) (T : NoiseTape.Tables p) :
    Figure5CoeffHybridMap.project (N:=NoiseTape.Expand p) T (Figure5CoeffKEM.K p base) =
      saltedFO (Figure5CoeffPKE.frozen p base T) (wire p) := by
  apply kem_ext
  · exact (pub_fixed p T _).trans (Figure5CoeffKEM.fixed_keygen p base T)
  · funext pk
    exact (pub_fixed p T _).trans (Figure5CoeffKEM.fixed_encaps p base T pk)
  · funext sk ct
    exact (pub_fixed p T _).trans (Figure5CoeffKEM.fixed_decaps p base T sk ct)

theorem freeze_unpack (p : Profile) (T : NoiseTape.Tables p) (A : OracleComp (Intf p u) X) :
    Figure5CoeffSim.freeze T (unpack p A) = Figure5CoeffHybridMap.source (N:=NoiseTape.Expand p) T A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n|(i|d))|j
    · exact congrArg (fun f => ask (O:=Old p u) (.inl (.inl n)) x >>= f) (funext ih)
    · exact congrArg (fun f => ask (O:=Old p u) (.inl (.inr i)) x >>= f) (funext ih)
    · exact ih (T d x)
    · exact congrArg (fun f => ask (O:=Old p u) (.inr j) x >>= f) (funext ih)

theorem source_pack (p : Profile) (T : NoiseTape.Tables p) (A : OracleComp (Ext p u) X) :
    Figure5CoeffHybridMap.source (N:=NoiseTape.Expand p) T (pack p A) = Figure5CoeffSim.freeze T A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with ((n|i)|j)|d
    · exact congrArg (fun f => ask (O:=Old p u) (.inl (.inl n)) x >>= f) (funext ih)
    · exact congrArg (fun f => ask (O:=Old p u) (.inl (.inr i)) x >>= f) (funext ih)
    · exact congrArg (fun f => ask (O:=Old p u) (.inr j) x >>= f) (funext ih)
    · exact ih (T d x)

def outerCost (w : (ℕ ⊕ (HashIndex ⊕ Domain)) ⊕ (Unit ⊕ Unit) → ℕ) :
    (((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) ⊕ Domain) → ℕ
  | .inl (.inl (.inl n)) => w (.inl (.inl n))
  | .inl (.inl (.inr i)) => w (.inl (.inr (.inl i)))
  | .inl (.inr j) => w (.inr j)
  | .inr d => w (.inl (.inr (.inr d)))

theorem budget_pack (p : Profile) (w : (ℕ ⊕ (HashIndex ⊕ Domain)) ⊕ (Unit ⊕ Unit) → ℕ)
    (A : OracleComp (Ext p u) X) (q : ℕ) (ok : Within (outerCost w) A q) : Within w (pack p A) q := by
  induction A using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with ((n|i)|j)|d <;> exact ⟨ok.1,fun v => ih v _ (ok.2 v)⟩

theorem budget_unpack (p : Profile) (w : (ℕ ⊕ (HashIndex ⊕ Domain)) ⊕ (Unit ⊕ Unit) → ℕ)
    (A : OracleComp (Intf p u) X) (q : ℕ) (ok : Within w A q) : Within (outerCost w) (unpack p A) q := by
  induction A using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with (n|(i|d))|j <;> exact ⟨ok.1,fun v => ih v _ (ok.2 v)⟩

end
end Frodo.Security.Figure5CoeffHybridLayout
