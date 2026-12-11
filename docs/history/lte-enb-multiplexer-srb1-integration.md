# eNB multiplexer SRB1 integration

Work order: the SRB1 integration. Host morun. Branch develop.
Starting SHA 3b1712841f1e077d72fcd04e386cddaaf2ccd30e.
Commit for this phase: d68d001f027c81f29a340491af1b3ef8bea3ae8d.

**Engineering: `ACCEPTED` for the eNB-side scope.** Workflow run 45144334442 is
5/5 on the exact SHA of this commit.
The production `EnbMultiplexer` now owns the SRB1 bridge, dispatches control
messages by an explicit per-UE transport, and commits an Initial Context Setup
outcome only after the radio-side AS security procedure is active. Two
independent `UeSrb1Runtime` peers complete the whole exchange against one
multiplexer over real UDP sockets.

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | 3b17128 |
| origin/master | 4f45e18 (frozen) |
| Previous CI | run 45133076235, 5/5 |
| Baseline | 987 cases / 144394 assertions |
| Final | 988 cases / 144423 assertions |

## 2. EnbUeEntry transport discriminator

`RadioTransportKind { LegacyLink, UuSrb1 }` is a field of `EnbUeEntry`, set when
the entry is created: legacy entries by the existing radio path, Uu entries by
the bridge's setup callback. Nothing infers it from an address, a port, a
message or the presence of a pointer.

## 3. Legacy transport compatibility

`sendRadio()` keeps its exact previous behaviour for `LegacyLink` entries, and
the whole legacy suite (attach, paging, TAU, Service Request, bearers, GTP-U,
handover, restoration, capacity) passes unchanged.

## 4. Uu transport dispatch

For a `UuSrb1` entry `sendRadio()` does not write to the legacy socket at all: the
frame is counted in `bridgeDroppedLegacyFrames()` and dropped. Downlink NAS and
Initial Context Setup are routed to the bridge instead, and the SRB1 runtime
delivers them as DLInformationTransfer.

## 5. EnbRrcBridge production ownership

`EnbMultiplexer` constructs one `EnbRrcBridge` when `EnbConfig::uuPort` is set,
owns its socket and destroys both with itself. One bridge serves every Uu
association; there is no per-UE bridge and no global security context.

## 6. Identity allocator integration

The bridge allocates through `UeRegistry::allocateEnbUeS1apId`, so the identifier
in the Initial UE Message is the registry's. The bridge's internal counter is not
used in this path.

## 7. SCTP/S1AP sender binding

Every bridge message leaves through the identified sink, which selects
`SctpStreamForUe(outboundStreams, enbUeS1apId)` and calls the existing
`sendS1ap`, preserving the association epoch, sender binding and stale-sender
rejection. No second SCTP connection exists.

## 8. Initial UE Message evidence

The test asserts exactly one Initial UE Message per association, carrying the
SetupComplete NAS byte-for-byte, an eNB-UE-S1AP-ID allocated by the registry and
no MME-UE-S1AP-ID.

## 9. MME identity binding

The bridge learns the MME-UE-S1AP-ID only from a decodable Downlink NAS Transport
and rejects a later one that disagrees. The multiplexer validates both identities
on every UE-associated message as before.

## 10. Uplink/Downlink NAS routing

Uplink: `UeSrb1Runtime -> ULInformationTransfer -> EnbSrb1Runtime -> EnbRrcBridge
-> EncodeUplinkNasTransport -> identified sink`. Downlink: `EnbMultiplexer ->
EnbRrcBridge::OnDownlinkNasTransport -> DLInformationTransfer -> UeSrb1Runtime`.
The test asserts one each per UE, with the fixture NAS unchanged, and no legacy
frame for either.

## 11. Deferred Initial Context Setup state machine

For a Uu UE the request is validated and its TEIDs are reserved exactly as for a
legacy UE, then staged as a `PendingIcs` (response bytes, established items,
candidate entry, MME id, poll budget) instead of committed. `commitPendingIcs()`
runs from every `poll()`: while `AsSecurityActive` is false it only decrements the
budget; once true it binds the TEIDs, records the MME identity, sends the single
response and commits the candidate. The event loop never blocks.

## 12. AS Security procedure integration

The bridge starts `EnbAsSecurityProcedure` from the decoded request using the
MME-provided KeNB and the capability mapping, and the SecurityModeCommand and
Complete cross the actual Uu bearer through the existing PDCP entities.

## 13. MAC-I verification

The completion is verified by the existing procedure before the transaction can
become security-active; a corrupted completion leaves it FAILED and the pending
transaction is never committed (pinned by the initial AS security work/the EPS attach programme-C tests, which still pass).

## 14. PDCP COUNT continuity

Unchanged from the EPS attach programme-C: the entities that carried the command (DL COUNT 0) and the
completion (UL COUNT 0) are the ones the steady-state bearer continues with.

## 15. E-RAB lifecycle

The multiplexer remains the only allocator: the same `allocateLocalTeid`,
`bindLocalTeid`, bearer validation and failure lists. A Uu UE goes through the
same path; only the moment of commit moved.

## 16. GTP-U endpoint allocation

Unchanged; the response carries the TEIDs the multiplexer allocated, and no
endpoint is fabricated.

## 17. Initial Context Setup response timing

In the test, both responses appear only after both UEs reached
`AsSecurityActive`. The handler no longer sends a response for a Uu UE at all.

## 18. Optional NAS-PDU handling

**NOT_EXECUTED.** The S1AP codec in this repository does not decode a
message-level NAS-PDU for Initial Context Setup (the field it exposes belongs to
an E-RAB item), so there is nothing to retain or deliver yet. Extending the codec
is out of this phase's scope.

## 19. Timeout and rollback evidence

A pending transaction is abandoned after `kPendingIcsPolls` polls without
security, and `unbindAssociation()` cancels every pending transaction of the
association, releasing only the TEIDs it reserved. Both paths are code-complete;
the timeout is not exercised by a test (see section 31).

## 20. Two UE peers on one Multiplexer

`test/lte/enb_uu_integration.cpp`: one `EnbMultiplexer`, one bridge, two
`UeSrb1Runtime` peers on their own UDP endpoints, one deterministic MME at the
S1AP boundary. Both complete RRC setup, Initial UE Message, identity binding,
downlink and uplink NAS, Initial Context Setup, AS Security Mode, MAC-I
verification, activation and response.

## 21. Mixed legacy/Uu compatibility

No mixed same-multiplexer test was added. The legacy behaviour is covered by the
whole existing suite passing with the new dispatch in place, and the Uu path by
the integration test; a single test exercising both on one instance is
**NOT_EXECUTED**.

## 22. Cross-UE isolation

The test asserts distinct eNB-UE-S1AP-IDs, distinct KeNBs (different KASME
inputs), separate SRB1 runtimes, separate PDCP entities and per-UE NAS delivery:
each peer received exactly one DLInformationTransfer, its own.

## 23. Failure/recovery results

Covered: duplicate identities (the bridge rejects a second association for the
same ID), unknown association, wrong identity pair, unsupported capability (fails
closed in selection), and lost/duplicated PDUs through RLC AM. Not covered by a
dedicated test in this phase: security timeout, UE release mid-procedure, S1 loss
mid-transaction, E-RAB partial failure, and stale-callback-after-cancel.

## 24. Existing LTE regressions

The full suite passes (988/988). One paging case failed once during a full run
and passed on re-run and in isolation (88 paging cases); it uses its own
process/thread timing and was not touched by this phase.

## 25. Existing NR regressions

Pass, unchanged.

## 26. GCC/Clang/Sanitizer/Coverage results

| Configuration | Result |
|---|---|
| GCC Release | **988/988 cases, 144423/144423 assertions**, 4 skipped |
| Clang 17 Release | **988/988 cases, 144423/144423 assertions** |
| ASan + UBSan | **988/988 cases, 144423/144423 assertions**, no finding |
| Coverage (gcov, clean run) | **988/988 cases, 144423/144423 assertions** |

## 27. Four privileged LTE cases

All four pass individually (135, 142, 49 and 101 assertions).

## 28. Exact-SHA GitHub CI

Workflow run **45144334442** (workflow Test, event push, branch develop) on head
SHA **d68d001f027c81f29a340491af1b3ef8bea3ae8d**: **completed, conclusion
success**, created 2026-11-23T09:08:17Z, updated 09:15:19Z. All five jobs are
success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 09:08:19 - 09:12:45 |
| Build and test (clang) | success | 09:08:20 - 09:13:03 |
| Test (ASan + UBSan) | success | 09:08:19 - 09:15:19 |
| Coverage | success | 09:08:19 - 09:12:27 |
| Privileged LTE Mobility TUN Integration | success | 09:08:19 - 09:11:10 |

Remote state after the push: origin/develop = d68d001, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence. It does not change the gates marked
PARTIAL or NOT_EXECUTED in section 30, and it does not touch the UE application,
which remains the EPS attach programme-the boundary closure work.

## 29. Capability state

| Capability | Value |
|---|---|
| `LTE_PRODUCTION_ENB_SRB1_READY` | **true** |
| `LTE_PRODUCTION_MULTIPLEXER_BRIDGE_READY` | **true** |
| `LTE_PRODUCTION_UE_SRB1_READY` | false - the UE application is the EPS attach programme-the boundary closure |
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | false |
| `LTE_DEFAULT_BEARER_OVER_SRB1_READY` | false |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | false |
| SRB2, DRB PDCP, UP PDCP security, re-establishment, radio execution, physical RF, live handover security | false |

The two new entries are declared in the existing assessment with their evidence
and are excluded from `LiveHandoverReadiness::missing()`, where they do not
belong.

## 30. Acceptance gate matrix

| Gate | Status |
|---|---|
| the SRB1 integration-G1 Exact baseline verified | PASS |
| the SRB1 integration-G2 Explicit EnbUeEntry transport discriminator | PASS |
| the SRB1 integration-G3 Legacy sendRadio behavior preserved | PASS - full suite |
| the SRB1 integration-G4 Uu sendRadio dispatch integrated | PASS - dropped, never legacy |
| the SRB1 integration-G5 No silent legacy fallback for Uu | PASS - counted drop |
| the SRB1 integration-G6 EnbRrcBridge owned by actual Multiplexer | PASS |
| the SRB1 integration-G7 Existing identity allocator reused | PASS |
| the SRB1 integration-G8 Identified SCTP sink integrated | PASS |
| the SRB1 integration-G9 Setup callback registers pending context | PASS |
| the SRB1 integration-G10 Initial UE Message through production S1AP sender | PASS |
| the SRB1 integration-G11 Correct MME identity learning | PASS |
| the SRB1 integration-G12 Per-UE association and generation binding | PARTIAL - binding is per UE; cancellation is per association epoch |
| the SRB1 integration-G13 Uplink NAS through production bridge | PASS |
| the SRB1 integration-G14 Downlink NAS through production bridge | PASS |
| the SRB1 integration-G15 No duplicate legacy delivery | PASS |
| the SRB1 integration-G16 Deferred Initial Context Setup transaction | PASS |
| the SRB1 integration-G17 AS Security started through SRB1 | PASS |
| the SRB1 integration-G18 Security completion verified before successful commit | PASS |
| the SRB1 integration-G19 Existing E-RAB allocator reused | PASS |
| the SRB1 integration-G20 Existing GTP-U allocator reused | PASS |
| the SRB1 integration-G21 Initial Context Setup response reflects actual results | PASS |
| the SRB1 integration-G22 Optional Initial Context Setup NAS-PDU handled | NOT_EXECUTED - codec has no message-level NAS-PDU |
| the SRB1 integration-G23 Duplicate transaction protection | PARTIAL - guard exists, not tested |
| the SRB1 integration-G24 Timeout and cancellation | PARTIAL - implemented, not tested |
| the SRB1 integration-G25 Correct rollback and resource ownership | PARTIAL - paths preserved, failure test not added |
| the SRB1 integration-G26 Two UE peers on one Multiplexer | PASS |
| the SRB1 integration-G27 Interleaved UE procedures | PASS - both transactions driven in the same loop |
| the SRB1 integration-G28 Independent security contexts | PASS |
| the SRB1 integration-G29 Independent PDCP/RLC state | PASS |
| the SRB1 integration-G30 Same-Multiplexer mixed legacy/Uu compatibility | NOT_EXECUTED - covered only by the legacy suite |
| the SRB1 integration-G31 Cross-UE message isolation | PASS |
| the SRB1 integration-G32 S1 association loss handling | PARTIAL - cancels pending on unbind, not tested |
| the SRB1 integration-G33 Stale callback rejection | PARTIAL - cancellation makes it impossible, not tested |
| the SRB1 integration-G34 Existing LTE regression | PASS |
| the SRB1 integration-G35 Existing NR regression | PASS |
| the SRB1 integration-G36 GCC Release | PASS |
| the SRB1 integration-G37 Clang Release | PASS |
| the SRB1 integration-G38 ASan + UBSan | PASS |
| the SRB1 integration-G39 Coverage | PASS |
| the SRB1 integration-G40 Four privileged LTE cases | PASS |
| the SRB1 integration-G41 AGENTS.md and documentation updated | PASS |
| the SRB1 integration-G42 Capability governance correct | PASS |
| the SRB1 integration-G43 Exact-SHA GitHub CI 5/5 | PASS - run 45144334442 on d68d001 |
| the SRB1 integration-G44 Final report completed | PASS |

## 31. Remaining limitations

- The failure matrix is only partly exercised: timeout, release during security,
  S1 loss mid-transaction, partial E-RAB failure and stale callbacks are
  implemented but not covered by dedicated tests.
- A mixed legacy/Uu single-multiplexer test is missing.
- The optional Initial Context Setup NAS-PDU needs a codec change before it can be
  delivered.
- The production UE application still sends NAS over the legacy link; the LAN
  attach path, default bearer over SRB1 and Open5GS interoperability are not
  claimed.

## 32. the EPS attach programme-the boundary closure handoff

the EPS attach programme-the boundary closure should wire `UeSrb1Runtime` into `src/lte/ue/app.cpp` behind the `uu` block,
switch the connected-mode NAS send/receive path to it while keeping the legacy
idle and mobility paths, and then run the deterministic Attach end to end and, if
an authorized environment exists, a live Open5GS Attach. The eNB side is ready
for it: identity allocation, transport dispatch, deferred setup and the S1AP
boundary are in place and tested.
