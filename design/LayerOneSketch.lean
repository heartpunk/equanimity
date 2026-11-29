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

inductive RegionKind where
  | load | parse | decode | translate | execute | step

-- A region instance has its own typed input/output, not a mandatory phase order.
-- The existing Role carries entry/exit, provenance and the realization proof.
structure Regions {Q Raw Guard : Type} (run : GuardedRun Q Raw Guard) where
  ports : Family
  kind : ports.Key → RegionKind
  admits : (k : ports.Key) → ports.Input k → Prop
  spec : (k : ports.Key) → Q → ports.Input k → Guard → ports.Output k → Prop
  role : (k : ports.Key) → Role run (admits k) (spec k)

variable [FPInterpretation]

-- Concrete meaning of an annotated cut in one whole, unprojected AYXG system.
-- Unit here means the guard has already been evaluated on the concrete inputs.
def firstExit {Q Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge)
    (exits : Q → Config Control H → Prop) :
    GuardedRun Q (Config Control H) Unit where
  completed q start _ finish :=
    ∃ path, FirstExit (fun s t => ∃ edge, host.toLTS.Tr s edge t)
      exits q start path finish

-- The same region book fits the existing guarded symbolic MUPU path.
abbrev ResidualRegions {Q E : Type} {I H : Ctx}
    (r : Futamura.Sketch.Residual H I E) (exit : Q → Expr H .bool) :=
  Regions (Mupu.guardedRun r exit)

-- Keep the existing dependent fetch/decode/execute oracle: a successful
-- decode's opcode is the very opcode that the execute relation receives.
abbrev DecodeStepSpec := Mupu.FetchDecodeStep.Shape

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
  internals : Regions (firstExit host boundary)

structure Certified (spec : GuestSpec Request Image Site LoadFault Edge L G) where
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

def Certified.toWruh {spec : GuestSpec Request Image Site LoadFault Edge L G}
    (impl : Certified spec) : Adapter Image Edge G where
  reference := spec.step
  symex image input := (impl.candidates image input).flatMap fun site =>
    (impl.api.step image site).map fun b => { edge := b.edge, step := input.compose b.step }

theorem Certified.symexLaws {spec : GuestSpec Request Image Site LoadFault Edge L G}
    (impl : Certified spec) : SymexLaws impl.toWruh := by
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

end Equanimity.LayerOne
