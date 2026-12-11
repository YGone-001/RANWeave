# 512-UE RLC runtime scheduler audit

Date: 2026-11-26
Baseline: `75bc80a`; production Uu/DRB tree from `363544b` plus the paced-concurrency work.
Inputs: `src/lte/enb/multiplexer.cpp`, `src/lte/enb/enb_rrc_bridge.cpp`,
`src/lte/rrc-runtime/rrc_srb1_runtime.cpp`, `drb_runtime.cpp`,
`lte_am_bearer.cpp`, `lte_am.cpp`, the paced-concurrency final report and its live evidence.

## 1. The tick call chain before the activity-aware scheduling work

eNB:

```
EnbMultiplexer::poll()
  -> pollUu()
       bridge->Pump(0) x64              Uu receive, one frame each
       bridge->Tick()                   EnbSrb1Runtime::Tick
                                          for each of the 512 SRB contexts:
                                            LteAmBearer::Tick -> LteAmEntity::OnTick
       for each elapsed ms (max 20):    for each of the 512 DRB runtimes:
                                          DrbRuntime::Tick -> each DrbBearer::Tick
                                            -> LteAmEntity::OnTick
       commitPendingIcs()
       liveness check
```

UE (one process per UE): the Uu pump and the 1 ms tick drive its SRB and DRB
RLC entities; the UE side was not the bottleneck at 512 because each process
owns one UE.

## 2. What one `LteAmEntity::OnTick` actually does

`OnTick` returns immediately unless the entity is ACTIVE, then:

- decrements `prohibitTimer_`; if `statusPending_` and it reaches 0, sends a
  STATUS PDU and reloads the prohibit timer;
- advances `reorderTimer_` while a reordering gap exists; at expiry it updates
  RX_Highest_Status, clears the gap and requests a STATUS;
- advances `pollTimer_` while `transmissions_` is non-empty; at expiry it
  retransmits the oldest stored PDU with a poll;
- otherwise resets the poll timer and does no work.

An entity with no transmissions, no reordering gap, no pending STATUS and no
running timer does nothing on a tick. After the user-plane reliability work measurement, 504 of 512 DRB
entities and all 512 idle SRB entities were in exactly that state, yet the eNB
ran their full `OnTick` every elapsed millisecond.

## 3. State classification

| State | Needs |
|---|---|
| pending transmissions (TX window) | poll timer ticks |
| reordering gap | reordering timer ticks |
| pending STATUS | status-prohibit timer ticks or an immediate send |
| newly submitted SDU / received PDU / received STATUS | immediate processing by the submitting call itself; a new timer must be scheduled |
| no transmissions, no gap, no pending STATUS, no timer | **nothing** — skippable |

The protocol timers are the existing `pollTicks`, `reorderingTicks` and
`prohibitTicks`; no timer was added or changed.

## 4. STATUS, ACK and the UE TUN resume

The UE's backpressure pauses the TUN reader at 64 unacknowledged DRB PDUs. The
window drains when the eNB's DRB RLC receiver emits STATUS PDUs for the UE's
uplink. The eNB's receiver sets `statusPending_` when it receives a PDU; the
STATUS is sent when the prohibit timer reaches 0. The receiver therefore needs
its prohibit/poll ticks as long as it has pending work; an idle receiver needs
none. The first paced implementation showed that the all-context tick loop was consuming the poll loop that
must produce those STATUS PDUs, so the one active window never drained.

## 5. the activity-aware scheduling work design

- `LteAmEntity::NextTickIn()` returns the nearest remaining timer in 1 ms
  ticks, or `NeverTick` for a fully idle entity. `NextTickIn` is read-only.
- Every event that can create work (`SubmitSdu`, `SubmitSdus`, `OnPdu`,
  `OnStatusPdu`) fires an activity callback. The callback is set by the
  `LteAmBearer`, which is set by the owning DRB runtime or SRB context.
- `LteAmBearer::AdvanceTo(nowMs)` advances the timers with a bounded catch-up
  of 20 ticks (the user-plane reliability work bound). It keeps a tick base and distinguishes an idle
  period from work made afterwards, so a long idle is never charged to a new
  timer.
- `lte::rlc::RlcTickScheduler` is a deadline multimap. Entries carry
  `(id, subId, generation, version, deadline)`. A re-schedule increments the
  owner's version; a stale entry is skipped before any entity is touched. A
  DRB runtime carries a process-unique generation; a destroyed/re-created
  runtime therefore cannot be ticked by an old entry.
- The eNB's DRB scheduler holds one entry per **runtime** whose nearest bearer
  deadline is finite. The runtime's `NextDeadlineMs` is the minimum of its
  bearers; `AdvanceTo` advances each bearer with its own tick base. Activity
  from any bearer re-schedules the runtime.
- The SRB runtime holds one entry per **context** with the same rules; the
  `EnbSrb1Runtime::Tick(nowMs)` overload exists so the deterministic tests can
  advance 1 ms per round without sleeping; production `Tick()` passes the
  monotonic clock. The activity callback uses the most recent Tick clock so the
  test and production clocks cannot disagree.
- Idle entities are not enqueued and are not scanned: the scheduler's cost is
  with the active entities and due timers, not with 1024 contexts.
- No RLC AM window, SN, poll, STATUS, retransmission or the user-plane reliability work watermark changed.

## 6. The first paced implementation vs the activity-aware cost

The first paced implementation (per elapsed millisecond, 512 UEs online):

- 512 DRB `OnTick` + 512 SRB `OnTick` = 1,024 calls/ms, about 1,024,000/s,
  regardless of activity.
- The active 8 UEs shared the loop with 1,016 idle entities; their STATUS/ACK
  work was delayed until the loop reached it.

the activity-aware scheduling work:

- Only entities with a finite deadline are in the deadline queue; at 512 UEs
  with 8 active senders the queue holds the active DRB timers and any active
  SRB timer, and the idle 504 DRB + all idle SRB contexts are absent.
- The eNB's scheduler work per turn is the due entries plus the active
  completions, not 1,024 contexts.
- The measured 8/512 goodput, queue and RTT data are in the activity-aware scheduling work final report.

## 7. Tests

`test/lte/rlc_activity.cpp` covers the idle deadline, the activity callback,
the idle-interval baseline, the deadline order, 8-of-512 scheduling, all-512
fairness and stale-version rejection. The full C++ suite is 1028 cases / 145,312
assertions, SUCCESS. The live 8-UE and 512-UE runs exercise the production
scheduler through the real eNB and EPC.
