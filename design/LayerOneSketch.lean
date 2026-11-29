import StageExecution
import FetchDecodeStep
import Wruh.FreshExtraction

namespace Equanimity.LayerOne
open Ayxg Ayxg.QfAbv Ayxg.LTS.QfAbv
open Wruh.FreshExtraction

set_option autoImplicit false

abbrev Branch := SymbolicTransitionSystem.SymbolicSuccessor

inductive LoadExit (Image Fault : Type) where
  | loaded (image : Image)
  | fault (reason : Fault)

-- L describes load inputs; G describes instruction inputs and guest state.
-- A request supplies known values. Remaining inputs are variables in L or G.
structure API (LoadRequest Image Site LoadFault Edge : Type) (L G : Ctx) where
  load : LoadRequest → List (Branch (LoadExit Image LoadFault) L G)
  step : Image → Site → List (Branch Edge G G)

variable [FPInterpretation]

-- This is the closed kind set of the sketch. Coverage of any particular
-- model is a separate obligation. No catch-all kind.
abbrev RegionKind (abi : Abi) := Mupu.Port abi

-- Each region has a kind from the existing dependent port definitions.
-- That kind determines its input/output types and its validity obligation.
structure PortRegions {Key Q Raw Guard V : Type} {abi : Abi}
    (run : Key → GuardedRun Q Raw Guard) (holds : V → Guard → Prop) where
  kind : Key → RegionKind abi
  language : LanguageContracts Ports.Mode
  termMeans : (n : Nat) → EquanimityDomains.Query n → EquanimityDomains.Discharge → Prop
  checkMeans : (g : Grammar) → (src : Source) → (n : Nat) →
    Ports.CheckInput g src n → EquanimityDomains.Discharge → Prop
  admits : (k : Key) → (V → (kind k).Input) → Prop
  spec : (k : Key) → Q → (V → (kind k).Input) → Guard →
    (V → (kind k).Output termMeans checkMeans) → Prop
  occurrence : (k : Key) → Role (run k) (admits k) (fun q x guard y =>
    spec k q x guard y ∧ ∀ v, holds v guard → (kind k).valid language (x v) (y v))

  -- A translation is stronger than producing a correctly formatted artifact.
  -- The transfer proves preservation of meaning at the very same boundary.
  Translation : Type
  translationPort : Translation → Key
  Meaning : Translation → Type
  inputMeaning : (i : Translation) → (V → (kind (translationPort i)).Input) → Meaning i
  outputMeaning : (i : Translation) →
    (V → (kind (translationPort i)).Output termMeans checkMeans) → Meaning i
  allows : (i : Translation) → Q → (V → (kind (translationPort i)).Input) → Guard → Prop
  transfer : (i : Translation) → RepresentationTransfer (run (translationPort i)) (admits (translationPort i))
    (inputMeaning i) (outputMeaning i) (allows i)
  sameBoundary : ∀ i, (transfer i).evidence.boundary = (occurrence (translationPort i)).boundary

-- Concrete meaning of an annotated cut in one whole, unprojected AYXG system.
-- Unit here means the guard has already been evaluated on the concrete inputs.
def firstExit {Q Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge)
    (exits : Q → Config Control H → Prop) :
    GuardedRun Q (Config Control H) Unit where
  completed q start _ finish :=
    ∃ path, FirstExit (fun s t => ∃ edge, host.toLTS.Tr s edge t)
      exits q start path finish

-- Partition labels on actual transition occurrences, not on addresses.
-- One instruction address may be exercised in different roles and states.
structure HostOccurrence {Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge) where
  source : Config Control H
  edge : HostEdge
  target : Config Control H
  valid : host.toLTS.Tr source edge target

def portFirstExit {Q Control HostEdge : Type} {H : Ctx}
    {host : SymbolicTransitionSystem Control H HostEdge}
    (owns : HostOccurrence host → Prop)
    (exits : Q → Config Control H → Prop) :
    GuardedRun Q (Config Control H) Unit where
  completed q start _ finish :=
    ∃ path, FirstExit (fun source target =>
      ∃ (edge : HostEdge) (valid : host.toLTS.Tr source edge target),
        owns ⟨source, edge, target, valid⟩)
      exits q start path finish

-- The same ports and their per-valuation obligations work over the exact
-- existing guarded MUPU path. No residual is required for Layer 1.
abbrev ResidualPorts {Key Q E : Type} {I H : Ctx} {abi : Abi}
    (r : Futamura.Sketch.Residual H I E) (exit : Q → Expr H .bool) :=
  PortRegions (abi := abi) (fun (_ : Key) => Mupu.guardedRun r exit)
    (fun (v : Env I) guard => Eval.evalBool v guard = true)

-- When a proof needs explicit fetch/decode/execute, keep the prior typed
-- cycle. It threads the decoded opcode into execution, including faults.
abbrev DecodeStepRole := @Mupu.FetchDecodeStep.CycleRole

structure GuestSpec (Request Image Site LoadFault Edge : Type) (L G : Ctx) where
  load : Request → Env L → LoadExit Image LoadFault → Env G → Prop
  step : Image → SymbolicTransitionSystem Unit G Edge
  atSite : Image → Site → Env G → Prop

variable {Request Image Site LoadFault Edge : Type} {L G : Ctx}

-- Tie load and step to the same underlying host model and guest reference.
-- Internal roles are optional annotations, not extra public operations.
structure Annotated {Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge)
    (spec : GuestSpec Request Image Site LoadFault Edge L G) where
  loadBoundary : Request → Config Control H → Prop
  stepBoundary : Image → Site → Config Control H → Prop
  loadRole : (req : Request) →
    Role (firstExit host (fun (_ : Unit) => loadBoundary req))
      (fun (_ : Env L) => True)
      (fun _ ρ _ (out : LoadExit Image LoadFault × Env G) =>
        spec.load req ρ out.1 out.2)
  stepRole : (image : Image) → (site : Site) →
    Role (firstExit host (fun (_ : Unit) => stepBoundary image site))
      (spec.atSite image site)
      (fun _ ρ _ (out : Edge × Env G) =>
        (spec.step image).toLTS.Tr ⟨(), ρ⟩ out.1 ⟨(), out.2⟩)
  Cut : Type
  boundary : Cut → Config Control H → Prop
  abi : Abi
  Key : Type
  owns : Key → HostOccurrence host → Prop
  partition : ∀ o, ∃ k, owns k o ∧ ∀ j, owns j o → j = k
  ports : PortRegions (abi := abi)
    (fun k => portFirstExit (owns k) boundary) (fun (_ _ : Unit) => True)

structure ExactGuestInterface (spec : GuestSpec Request Image Site LoadFault Edge L G) where
  api : API Request Image Site LoadFault Edge L G
  -- Internal index; may select many feasible sites for a symbolic PC.
  candidates : Image → QFAbvAdapter G G → List Site
  loadExact : ∀ req ρ label target,
    (∃ b ∈ api.load req, b.edge = label ∧ b.step.denotes ρ target) ↔
      spec.load req ρ label target
  stepExact : ∀ image site ρ edge target,
    (∃ b ∈ api.step image site, b.edge = edge ∧ b.step.denotes ρ target) ↔
      spec.atSite image site ρ ∧ (spec.step image).toLTS.Tr ⟨(), ρ⟩ edge ⟨(), target⟩
  covers : ∀ image (input : QFAbvAdapter G G) ρ edge target,
    Eval.evalBool ρ input.guard = true →
    (spec.step image).toLTS.Tr ⟨(), input.update.eval ρ⟩ edge ⟨(), target⟩ →
    ∃ site ∈ candidates image input, spec.atSite image site (input.update.eval ρ)

def ExactGuestInterface.toWruh {spec : GuestSpec Request Image Site LoadFault Edge L G}
    (impl : ExactGuestInterface spec) : Adapter Image Edge G where
  reference := spec.step
  symex image input := (impl.candidates image input).flatMap fun site =>
    (impl.api.step image site).map fun b => { edge := b.edge, step := input.compose b.step }

theorem ExactGuestInterface.symexLaws {spec : GuestSpec Request Image Site LoadFault Edge L G}
    (impl : ExactGuestInterface spec) : SymexLaws impl.toWruh := by
  constructor
  intro image input source edge target
  change (∃ b ∈ (impl.toWruh.symex image input), b.edge = edge ∧
    b.step.denotes source.env target.env) ↔ _
  constructor
  · rintro ⟨b, hb, rfl, hd⟩
    change b ∈ (impl.candidates image input).flatMap (fun site =>
      (impl.api.step image site).map (fun s =>
        ({ edge := s.edge, step := input.compose s.step } : Branch Edge G G))) at hb
    obtain ⟨site, _, hmap⟩ := List.mem_flatMap.mp hb
    obtain ⟨s, hmember, heq⟩ := List.mem_map.mp hmap
    subst b
    obtain ⟨mid, ⟨hg, hu⟩, hout⟩ := (QFAbvAdapter.compose_denotes_iff _ _ _ _).1 hd
    subst mid
    cases target with
    | mk control env =>
      cases control
      exact ⟨hg, ((impl.stepExact _ _ _ _ _).mp ⟨s, hmember, rfl, hout⟩).2⟩
  · rintro ⟨hg, href⟩
    cases target with
    | mk control env =>
      cases control
      obtain ⟨site, hmem, hat⟩ := impl.covers _ _ _ _ _ hg href
      obtain ⟨s, hs, he, hd⟩ := (impl.stepExact _ _ _ _ _).mpr ⟨hat, href⟩
      refine ⟨⟨s.edge, input.compose s.step⟩, ?_, he, ?_⟩
      · apply List.mem_flatMap.mpr
        exact ⟨site, hmem, List.mem_map.mpr ⟨s, hs, rfl⟩⟩
      · exact (QFAbvAdapter.compose_denotes_iff _ _ _ _).2
          ⟨input.update.eval source.env, ⟨hg, rfl⟩, hd⟩

-- Both halves refer to one guest specification: the host annotations give it
-- meaning, and the executable interface must return exactly that meaning.
structure Backend {Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge)
    (spec : GuestSpec Request Image Site LoadFault Edge L G) where
  regions : Annotated host spec
  interface : ExactGuestInterface spec

end Equanimity.LayerOne
