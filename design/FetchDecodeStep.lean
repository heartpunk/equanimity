module

public import StageExecution

@[expose] public section

namespace Mupu.FetchDecodeStep
open _root_.Equanimity _root_.Equanimity.Ports

abbrev Byte := BitVec 8

/-- A demand relative to the current instruction site. This is an
    architectural observation, not a cache-line read. -/
structure Demand where
  offset : Nat
  extraBytes : Nat
  deriving DecidableEq

abbrev Bytes (d : Demand) := Vector Byte (d.extraBytes + 1)

/-- An interaction with an instruction-visible memory view. The decoder can
    stop, or decide its next demand after observing the previous result.
    This is a semantic view, not another decoder that Equanimity must run. -/
inductive Plan (Op Fault : Type) where
  | done (outcome : Outcome Op Fault)
  | need (d : Demand) (next : Bytes d → Plan Op Fault)

structure Start (Mode : Type) where
  guest : GuestState
  atSite : Site
  mode : Mode
  cursorMatches : guest.cursor = some atSite

/-- Each profile defines how to observe the presently executable bytes.
    The relation can report a fetch fault and thread world and effects. -/
abbrev Fetch (V Mode W E Fault : Type) :=
  (v : V) → (start : Start Mode) → (d : Demand) → W →
    Frame W E (Bytes d) Fault → Prop

inductive Driving {V Mode W E Op Fault : Type}
    (fetch : Fetch V Mode W E Fault) (v : V) (start : Start Mode) :
    Plan Op Fault → W → Frame W E Op Fault → Prop where
  | done (outcome : Outcome Op Fault) (w : W) :
      Driving fetch v start (.done outcome) w ⟨outcome, w, []⟩
  | reject {d next w after events why} :
      fetch v start d w ⟨.reject why, after, events⟩ →
      Driving fetch v start (.need d next) w ⟨.reject why, after, events⟩
  | trap {d next w after events why} :
      fetch v start d w ⟨.trap why, after, events⟩ →
      Driving fetch v start (.need d next) w ⟨.trap why, after, events⟩
  | read {d next w after events bytes last} :
      fetch v start d w ⟨.ok bytes, after, events⟩ →
      Driving fetch v start (next bytes) after last →
      Driving fetch v start (.need d next) w
        ⟨last.outcome, last.world, events ++ last.events⟩

/-- The opcode type may depend on the site and execution mode. The step
    receives the actual opcode returned by this execution's fetch/decode. -/
structure Shape (V Mode W E Fault : Type) where
  Op : Site → Mode → Type
  modeAt : V → GuestState → W → Mode
  fetch : Fetch V Mode W E Fault
  decoder : (v : V) → (s : Start Mode) → Plan (Op s.atSite s.mode) Fault
  execute : (v : V) → (s : Start Mode) → Op s.atSite s.mode → W →
    Frame W E GuestState Fault → Prop

def Shape.cycle {V Mode W E Fault : Type} (shape : Shape V Mode W E Fault)
    (v : V) (s : Start Mode) (w : W) (out : Frame W E GuestState Fault) : Prop :=
  shape.modeAt v s.guest w = s.mode ∧
  ∃ decoded, Driving shape.fetch v s (shape.decoder v s) w decoded ∧
    match decoded.outcome with
    | .reject why => out = ⟨.reject why, decoded.world, decoded.events⟩
    | .trap why => out = ⟨.trap why, decoded.world, decoded.events⟩
    | .ok op => ∃ last, shape.execute v s op decoded.world last ∧
        out = ⟨last.outcome, last.world, decoded.events ++ last.events⟩

/-- Offline obligation for a fused (e.g. cached) realization. Same valuation,
    observations, and post-state; it need not perform the split at runtime. -/
abbrev Shape.ExactAt {V Mode W E Fault : Type} (shape : Shape V Mode W E Fault)
    (admits : Start Mode → W → Prop)
    (fused : V → Start Mode → W → Frame W E GuestState Fault → Prop) : Prop :=
  ∀ v s w out, admits s w → (fused v s w out ↔ shape.cycle v s w out)

/-- Each iteration obtains its next site and mode from the previous guest
    and world, not the previous decoded op. Only successful steps recur. -/
inductive Cycles {V Mode W E Fault : Type}
    (shape : Shape V Mode W E Fault) (v : V)
    (reenter : (guest : GuestState) → W → Start Mode → Prop) :
    Start Mode → W → List (Frame W E GuestState Fault) → Prop where
  | stop {s w last} : shape.cycle v s w last → Cycles shape v reenter s w [last]
  | more {s w guest after events entry tail} :
      shape.cycle v s w ⟨.ok guest, after, events⟩ →
      entry.guest = guest → reenter guest after entry →
      Cycles shape v reenter entry after tail →
      Cycles shape v reenter s w (⟨.ok guest, after, events⟩ :: tail)

/-- Attach the fused cycle to the original Role/Realizes interface.
    Input/output packets retain one shared valuation. The chosen cut is
    supplied by the annotated model, not by the decoder's demand count. -/
def cycleSpec {Q G V Mode W E Fault : Type}
    (shape : Shape V Mode W E Fault) (holds : V → G → Prop)
    (occurrenceSpec : Q → (V → Start Mode × W) → G →
      (V → Frame W E GuestState Fault) → Prop)
    (q : Q) (input : V → Start Mode × W) (guard : G)
    (output : V → Frame W E GuestState Fault) : Prop :=
  occurrenceSpec q input guard output ∧
  ∀ v, holds v guard → shape.cycle v (input v).1 (input v).2 (output v)

abbrev CycleRole {Q Raw G V Mode W E Fault : Type}
    (run : GuardedRun Q Raw G) (shape : Shape V Mode W E Fault)
    (holds : V → G → Prop) (admits : (V → Start Mode × W) → Prop)
    (occurrenceSpec : Q → (V → Start Mode × W) → G →
      (V → Frame W E GuestState Fault) → Prop) :=
  Role run admits (cycleSpec shape holds occurrenceSpec)

/-- The cycle observed on the projected AYXG system, using its input valuation
    and request-specific first-exit guard directly. -/
abbrev ResidualCycleRole {I R : Ayxg.QfAbv.Ctx} [Ayxg.QfAbv.FPInterpretation]
    {Q Edge Mode W E Fault : Type}
    (r : Futamura.Sketch.Residual R I Edge) (cut : Q → Ayxg.QfAbv.Expr R .bool)
    (shape : Shape (Ayxg.QfAbv.Env I) Mode W E Fault)
    (admits : (Ayxg.QfAbv.Env I → Start Mode × W) → Prop)
    (spec : Q → (Ayxg.QfAbv.Env I → Start Mode × W) → Ayxg.QfAbv.Expr I .bool →
      (Ayxg.QfAbv.Env I → Frame W E GuestState Fault) → Prop) :=
  CycleRole (guardedRun r cut) shape
    (fun v g => Ayxg.QfAbv.Eval.evalBool v g = true) admits spec

namespace DemandExamples

/-- One demanded byte of a long-mode encoding. A decoder may return 'done'
    instead of requesting another byte. This is not the x86 decoder. -/
def x86More {Op Fault : Type} (offset : Fin 15)
    (next : Bytes ⟨offset.val, 0⟩ → Plan Op Fault) : Plan Op Fault :=
  .need ⟨offset.val, 0⟩ next

/-- A64's fixed-width decode after any architectural entry checks. -/
def a64 {Op Fault : Type}
    (decode : Bytes ⟨0, 3⟩ → Outcome Op Fault) : Plan Op Fault :=
  .need ⟨0, 3⟩ (fun bytes => .done (decode bytes))

/-- RV64 with compressed instructions: common 16- and 32-bit encodings
    have different demand sets. Leave longer prefixes to the selected
    profile (whose admission and fault rules are separate). -/
def rv64c {Op Fault : Type}
    (short : Bytes ⟨0, 1⟩ → Outcome Op Fault)
    (word : Bytes ⟨0, 1⟩ → Bytes ⟨2, 1⟩ → Outcome Op Fault)
    (longer : Bytes ⟨0, 1⟩ → Plan Op Fault) : Plan Op Fault :=
  .need ⟨0, 1⟩ (fun first =>
    let low := (first.get ⟨0, by decide⟩).toNat
    if low % 4 != 3 then .done (short first)
    else if (low / 4) % 8 != 7 then
      .need ⟨2, 1⟩ (fun second => .done (word first second))
    else longer first)

end DemandExamples

end Mupu.FetchDecodeStep
