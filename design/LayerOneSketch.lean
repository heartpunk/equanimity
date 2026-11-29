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

-- This is the closed kind set of the sketch. Coverage of any particular
-- model is a separate obligation. No catch-all kind.
abbrev RegionKind (abi : Abi) := Mupu.Port abi

-- Each port's existing kind determines the packet types and validity obligation.
structure PortTyping (Key : Type) (abi : Abi) where
  kind : Key → RegionKind abi
  language : LanguageContracts Ports.Mode
  termMeans : (n : Nat) → EquanimityDomains.Query n → EquanimityDomains.Discharge → Prop
  checkMeans : (g : Grammar) → (src : Source) → (n : Nat) →
    Ports.CheckInput g src n → EquanimityDomains.Discharge → Prop

def PortTyping.family {Key : Type} {abi : Abi} (typing : PortTyping Key abi) (Val : Type) :
    Family where
  Key := Key
  Input k := Val → (typing.kind k).Input
  Output k := Val → (typing.kind k).Output typing.termMeans typing.checkMeans

structure PortRegions {Key Q Guard V : Type} {Raw : Key → Type} {abi : Abi}
    (typing : PortTyping Key abi) (run : (k : Key) → GuardedRun Q (Raw k) Guard)
    (holds : V → Guard → Prop) where
  admits : (k : Key) → (typing.family V).Input k → Prop
  spec : (k : Key) → Q → (typing.family V).Input k → Guard →
    (typing.family V).Output k → Prop
  occurrence : (k : Key) → Role (run k) (admits k) (fun q x guard y =>
    spec k q x guard y ∧ ∀ v, holds v guard → (typing.kind k).valid typing.language (x v) (y v))

  -- Representation transfer proves preservation of meaning at the same cut.
  Translation : Type
  translationPort : Translation → Key
  Meaning : Translation → Type
  inputMeaning : (i : Translation) → (typing.family V).Input (translationPort i) → Meaning i
  outputMeaning : (i : Translation) → (typing.family V).Output (translationPort i) → Meaning i
  allows : (i : Translation) → Q → (typing.family V).Input (translationPort i) → Guard → Prop
  transfer : (i : Translation) → RepresentationTransfer (run (translationPort i)) (admits (translationPort i))
    (inputMeaning i) (outputMeaning i) (allows i)
  sameBoundary : ∀ i, (transfer i).evidence.boundary = (occurrence (translationPort i)).boundary

-- A continuation key is local to the operation that will resume.
-- Reuse the old done/call/transfer vocabulary; only call and return change depth.
namespace Plumbing

inductive Action (ops resume : Family) (Out : Type) where
  | run (atKey : resume.Key) (payload : resume.Input atKey)
  | route (next : Control ops resume Out)

structure Graph (ops : Family) (Raw Label : Type) where
  Resume : ops.Key → Family
  start : (k : ops.Key) → ops.Input k → Action ops (Resume k) (ops.Output k)
  resume : (k : ops.Key) → (r : (Resume k).Key) → (Resume k).Input r →
    Action ops (Resume k) (ops.Output k)
  enter : (k : ops.Key) → ops.Input k → Raw → Prop
  readExit : (k : ops.Key) → ops.Input k → Raw → ops.Output k → Prop
  -- Typed, host-state-conditioned routing while an ordinary AYXG edge runs.
  -- The route itself does not supply a machine state update.
  cross : (k : ops.Key) → ops.Input k → (atKey : (Resume k).Key) →
    (Resume k).Input atKey → Raw → Label → Raw → Action ops (Resume k) (ops.Output k) → Prop
  -- A seam may be observed without taking an extra machine transition.
  observe : (k : ops.Key) → ops.Input k → (atKey : (Resume k).Key) →
    (Resume k).Input atKey → Raw → Control ops (Resume k) (ops.Output k) → Prop

inductive Stack {ops : Family} {Raw Label : Type} (graph : Graph ops Raw Label) :
    ops.Key → ops.Key → Type where
  | root (k : ops.Key) : Stack graph k k
  | waiting {caller callee root : ops.Key} (input : ops.Input caller)
      (resume : ops.Output callee → Action ops (graph.Resume caller) (ops.Output caller))
      (rest : Stack graph caller root) : Stack graph callee root

inductive State {ops : Family} {Raw Label : Type} (graph : Graph ops Raw Label)
    (root : ops.Key) where
  | active (k : ops.Key) (input : ops.Input k)
      (control : Action ops (graph.Resume k) (ops.Output k)) (stack : Stack graph k root)
  | complete (output : ops.Output root)

variable {ops : Family} {Raw Label : Type} (graph : Graph ops Raw Label)

inductive Move (edge : ops.Key → Raw → Label → Raw → Prop) (root : ops.Key) :
    State graph root × Raw → State graph root × Raw → Prop where
  | host {k x loc data next stack s label t} :
      edge k s label t → graph.cross k x loc data s label t next →
      Move edge root (.active k x (.run loc data) stack, s) (.active k x next stack, t)
  | observe {k x loc data next stack s} :
      graph.observe k x loc data s next →
      Move edge root (.active k x (.run loc data) stack, s)
        (.active k x (.route next) stack, s)
  | call {k x p arg r pass stack s} :
      graph.enter p arg s →
      Move edge root (.active k x (.route (.call p arg r pass)) stack, s)
        (.active p arg (graph.start p arg) (.waiting x (fun y => graph.resume k r (pass y)) stack), s)
  | transfer {k x r arg stack s} :
      Move edge root (.active k x (.route (.transfer r arg)) stack, s)
        (.active k x (graph.resume k r arg) stack, s)
  | returned {k x y caller input resume rest s} :
      graph.readExit k x s y →
      Move edge root (.active k x (.route (.done y)) (.waiting (caller := caller) input resume rest), s)
        (.active caller input (resume y) rest, s)
  | finish {x y s} :
      graph.readExit root x s y →
      Move edge root (.active root x (.route (.done y)) (.root root), s) (.complete y, s)

-- Blocking an inner return depends on the frame, not on its operation key.
-- In particular, a directly recursive call has the same key as the root.
theorem complete_requires_root {edge : ops.Key → Raw → Label → Raw → Prop} {root : ops.Key}
    {before : State graph root × Raw} {y : ops.Output root} {t : Raw}
    (h : Move graph edge root before (.complete y, t)) :
    ∃ x, before = (.active root x (.route (.done y)) (.root root), t) ∧ graph.readExit root x t y := by
  cases h with
  | finish h => exact ⟨_, rfl, h⟩

-- A recursive invocation of the *same* operation can return, but only to
-- its saved continuation, with the same resulting host state.
theorem recursive_return {edge : ops.Key → Raw → Label → Raw → Prop} {k : ops.Key}
    {x callerInput : ops.Input k} {y : ops.Output k} {s : Raw}
    {resume : ops.Output k → Action ops (graph.Resume k) (ops.Output k)}
    (out : graph.readExit k x s y) :
    Move graph edge k
      (.active k x (.route (.done y)) (.waiting callerInput resume (.root k)), s)
      (.active k callerInput (resume y) (.root k), s) ∧
    ¬ ∃ result : ops.Output k, ∃ t : Raw,
      Move graph edge k
        (.active k x (.route (.done y)) (.waiting callerInput resume (.root k)), s)
        (.complete result, t) := by
  refine ⟨.returned out, ?_⟩
  rintro ⟨_, _, h⟩
  cases h

def exits {root : ops.Key} (_ : Unit) (state : State graph root × Raw) : Prop :=
  match state.1 with
  | .active .. => False
  | .complete _ => True

def run (edge : ops.Key → Raw → Label → Raw → Prop) (root : ops.Key) :
    GuardedRun Unit (State graph root × Raw) Unit where
  completed q start _ finish :=
    ∃ path, FirstExit (Move graph edge root) (exits (graph := graph)) q start path finish

def boundary {root : ops.Key} : Boundary (ops.Input root) (State graph root × Raw) (ops.Output root) where
  enter x s := s.1 = .active root x (graph.start root x) (.root root) ∧ graph.enter root x s.2
  leave s y := s.1 = .complete y

end Plumbing

variable [FPInterpretation]

-- Partition labels on actual transition occurrences, not on addresses.
-- One instruction address may be exercised in different roles and states.
structure HostOccurrence {Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge) where
  source : Config Control H
  edge : HostEdge
  target : Config Control H
  valid : host.toLTS.Tr source edge target

-- The same ports also work over the existing guarded MUPU path.
abbrev ResidualPorts {Key Q E : Type} {I H : Ctx} {abi : Abi}
    (typing : PortTyping Key abi)
    (r : Futamura.Sketch.Residual H I E) (exit : Q → Expr H .bool) :=
  PortRegions typing (fun (_ : Key) => Mupu.guardedRun r exit)
    (fun (v : Env I) guard => Eval.evalBool v guard = true)

-- When a proof needs explicit fetch/decode/execute, keep the prior typed
-- cycle. It threads the decoded opcode into execution, including faults.
abbrev DecodeStepRole := @Mupu.FetchDecodeStep.CycleRole

structure GuestSpec (Request Image Site LoadFault Edge : Type) (L G : Ctx) where
  load : Request → Env L → LoadExit Image LoadFault → Env G → Prop
  step : Image → SymbolicTransitionSystem Unit G Edge
  atSite : Image → Site → Env G → Prop

variable {Request Image Site LoadFault Edge : Type} {L G : Ctx}

-- Macro keys index contracts, not extra kinds in the host partition.
inductive Operation (Request Image Site Key : Type) where
  | load (request : Request)
  | step (image : Image) (site : Site)
  | port (key : Key)

def operations (L G : Ctx) {Request Image Site LoadFault Edge Key : Type}
    (ports : Family) (key : Key → ports.Key) : Family where
  Key := Operation Request Image Site Key
  Input
    | .load _ => Env L
    | .step _ _ => Env G
    | .port k => ports.Input (key k)
  Output
    | .load _ => LoadExit Image LoadFault × Env G
    | .step _ _ => Edge × Env G
    | .port k => ports.Output (key k)

-- Only the active ordinary port owns a host move. Macro control and a
-- suspended caller do not get a second copy of its transitions.
def ownedEdge {Control HostEdge Key : Type} {H : Ctx}
    {host : SymbolicTransitionSystem Control H HostEdge}
    (owns : Key → HostOccurrence host → Prop) :
    Operation Request Image Site Key → Config Control H → HostEdge → Config Control H → Prop
  | .port k, s, e, t => ∃ valid : host.toLTS.Tr s e t, owns k ⟨s, e, t, valid⟩
  | .load _, _, _, _ => False
  | .step _ _, _, _, _ => False

structure Annotated {Control HostEdge : Type} {H : Ctx}
    (host : SymbolicTransitionSystem Control H HostEdge)
    (spec : GuestSpec Request Image Site LoadFault Edge L G) where
  abi : Abi
  Key : Type
  typing : PortTyping Key abi
  owns : Key → HostOccurrence host → Prop
  partition : ∀ o, ∃ k, owns k o ∧ ∀ j, owns j o → j = k
  flow : Plumbing.Graph
    (operations (Request := Request) (Image := Image) (Site := Site)
      (LoadFault := LoadFault) (Edge := Edge) L G (typing.family (Env H)) id)
    (Config Control H) HostEdge
  ports : PortRegions typing (fun k => Plumbing.run flow (ownedEdge owns) (.port k))
    (fun (_ : Env H) (_ : Unit) => True)
  samePortBoundary : ∀ k, (ports.occurrence k).boundary = Plumbing.boundary flow (root := .port k)
  -- These entry obligations apply equally to nested calls.
  portAdmitted : ∀ k x s, flow.enter (.port k) x s → ports.admits k x
  stepAtSite : ∀ image site x s, flow.enter (.step image site) x s → spec.atSite image site x
  loadExact : (req : Request) →
    Realizes (Plumbing.run flow (ownedEdge owns) (.load req))
      (Plumbing.boundary flow) (fun _ => True)
      (fun _ ρ _ out => spec.load req ρ out.1 out.2)
  stepExact : (image : Image) → (site : Site) →
    Realizes (Plumbing.run flow (ownedEdge owns) (.step image site))
      (Plumbing.boundary flow) (spec.atSite image site)
      (fun _ ρ _ out => (spec.step image).toLTS.Tr ⟨(), ρ⟩ out.1 ⟨(), out.2⟩)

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
