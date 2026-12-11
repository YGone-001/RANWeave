# eNB boundary closure

Work order: the boundary closure. Host morun. Branch develop.
Starting SHA d68d001f027c81f29a340491af1b3ef8bea3ae8d.
Commit for this phase: 0d5d1d0bdb927ccac4cceb0ce5bd1bb15d246463 (Commit A only; Commit B was not started).

## Verdicts

```text
ENGINEERING_CODE_DELIVERY        = PARTIALLY_ACCEPTED
PRODUCTION_UE_ATTACH_ACCEPTANCE   = NOT_EXECUTED
REAL_OPEN5GS_ATTACH_ACCEPTANCE    = NOT_EXECUTED
```

The phase asked for two commits. **Commit A** (the eNB boundary closure) is
implemented and verified, and the exact-SHA CI on it is 5/5 (run 45155086548). **Commit B** (the production UE application
integration) was not started: it is a rewrite of the 1489-line UE event loop and
NAS send/receive path, and the remaining session budget could not carry it to a
verified Attach. Nothing in the UE application was changed, so the production
UE still sends NAS over the legacy link and no production Attach is claimed.

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | d68d001 |
| origin/master | 4f45e18 (frozen) |
| Previous CI | run 45144334442, 5/5 |
| Baseline | 988 cases / 144423 assertions |
| Final | 990 cases / 144444 assertions |

## 2. Message-level Initial Context Setup NAS-PDU codec

The S1AP codec is hand-written APER with an IE container, so this was verifiable
from the existing source: IE id 26 is the message-level NAS-PDU, distinct from
the per-E-RAB field the E-RAB item carries. `InitialContextSetupRequest` now has
`nasPduPresent`/`nasPdu`; decoding rejects wrong criticality and an empty NAS,
and encoding supports it for fixtures.

## 3. APER round-trip and pinned vectors

`lte/enb-uu/the initial context setup nas-pdu survives the aper round trip`
covers: absent, present with the exact bytes preserved, message-level and
E-RAB-level coexisting and distinct, and a truncated PDU refused.

## 4. Optional NAS-PDU delivered exactly once

The two-UE integration test now sends a message-level NAS-PDU in UE A's Initial
Context Setup Request and asserts UE A receives it once **after** AS security is
active, while UE B (no NAS-PDU) receives only its security mode command.

## 5. UE context generation isolation

**PARTIAL.** No per-UE generation token was added. What exists is that every
pending transaction is erased on `unbindAssociation()` (which also detaches the
sender), so a cancelled transaction cannot be committed by a later callback, and
a duplicate request cannot stage a second transaction. A generation counter that
survives rebinding is still missing.

## 6. Deferred ICS timeout test

**NOT_EXECUTED.** The timeout exists (`kPendingIcsPolls` decremented per poll),
but no test drives it, and the work order is right that a poll-count timeout is
not a wall-clock bound.

## 7-11. Release, S1 loss, duplicate, rollback, stale callback

- Duplicate Initial Context Setup Request: **PASS** - a dedicated test sends the
  request twice and asserts one pending transaction, one response, and a refusal
  for the duplicate.
- UE release during security, S1 loss during a pending transaction, partial
  E-RAB failure, stale-callback rejection: **NOT_EXECUTED** as dedicated tests.

## 12. Mixed Legacy/Uu same-Multiplexer test

**NOT_EXECUTED.** The legacy suite passes with the new dispatch in place, and the
Uu path has its own integration test, but no single test runs both against one
multiplexer.

## 13-26. Production UE integration (Commit B)

**NOT_EXECUTED.** `src/lte/ue/app.cpp` is unchanged. The precise work it needs is
in section 31.

## 27-40. Security and Attach

Not executed through the production UE application. The eNB-side procedures
remain the EPS attach programme-C/the EPS attach programme-the SRB1 integration evidence, unchanged.

## 41-47. Production runtime

Not executed. The EPS attach programme-the SRB1 integration two-peer integration still passes and is the strongest
eNB-side evidence available.

## 48. Existing LTE regression

Full suite: 990/990. The paging case that failed once during the EPS attach programme-the SRB1 integration passed in this
phase's full run and in isolation; the relevant paging tests (88 cases) still
pass.

## 49. Existing NR regression

Pass.

## 50-56. Interoperability

**REAL_OPEN5GS_ATTACH_ACCEPTANCE = NOT_EXECUTED.** No MME was contacted, no
service restarted, no subscriber data read or modified, and no capture taken.

## 57-62. Validation

| Configuration | Result |
|---|---|
| GCC Release | **990/990 cases, 144444/144444 assertions**, 4 skipped |
| Clang 17 Release | **990/990 cases, 144444/144444 assertions** |
| ASan + UBSan | **990/990 cases, 144444/144444 assertions**, no finding |
| Coverage (gcov, clean run) | **990/990 cases, 144444/144444 assertions** |
| Four privileged LTE cases | 4/4 |

## 63. Exact-SHA CI

Workflow run **45155086548** (workflow Test, event push, branch develop) on head
SHA **0d5d1d0bdb927ccac4cceb0ce5bd1bb15d246463**: **completed, conclusion
success**, created 2026-11-23T10:19:46Z, updated 10:28:26Z. All five jobs are
success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 10:19:48 - 10:25:04 |
| Build and test (clang) | success | 10:19:49 - 10:25:13 |
| Test (ASan + UBSan) | success | 10:19:49 - 10:28:25 |
| Coverage | success | 10:19:49 - 10:24:53 |
| Privileged LTE Mobility TUN Integration | success | 10:19:49 - 10:23:25 |

Remote state after the push: origin/develop = 0d5d1d0, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence for Commit A. It does not change the
verdicts: Commit B was not started, no production UE Attach exists, and no live
Open5GS Attach was run.

## 64. Capability state

No capability changed. `LTE_PRODUCTION_ENB_SRB1_READY` and
`LTE_PRODUCTION_MULTIPLEXER_BRIDGE_READY` remain true from the EPS attach programme-the SRB1 integration;
`LTE_PRODUCTION_UE_SRB1_READY`, `LTE_EPS_ATTACH_OVER_SRB1_READY`,
`LTE_DEFAULT_BEARER_OVER_SRB1_READY` and `LTE_OPEN5GS_ATTACH_ACCEPTED` remain
false.

## 65. Acceptance gate matrix (A: eNB boundary)

| Gate | Status |
|---|---|
| the boundary closure-G1 Exact the SRB1 integration baseline verified | PASS |
| the boundary closure-G2 Message-level ICS NAS-PDU codec | PASS |
| the boundary closure-G3 APER round-trip and pinned vectors | PASS |
| the boundary closure-G4 Optional NAS-PDU delivered exactly once | PASS |
| the boundary closure-G5 UE context generation isolation | PARTIAL - cancellation, no generation token |
| the boundary closure-G6 Deferred ICS timeout test | NOT_EXECUTED |
| the boundary closure-G7 UE release during security test | NOT_EXECUTED |
| the boundary closure-G8 S1 association loss during ICS test | NOT_EXECUTED |
| the boundary closure-G9 Duplicate/conflicting ICS test | PASS - duplicate |
| the boundary closure-G10 Partial E-RAB failure and rollback | NOT_EXECUTED |
| the boundary closure-G11 Stale callback rejection | PARTIAL - prevented by cancellation, not tested |
| the boundary closure-G12 Mixed Legacy/Uu same-Multiplexer test | NOT_EXECUTED |

Gates the boundary closure-G13 through the boundary closure-G56 are **NOT_EXECUTED** because Commit B was not
started; the boundary closure-G48/G49 (regressions) and the boundary closure-G57-G61 (validation) pass; the boundary closure-G62
(exact-SHA CI) **PASS** on run 45155086548.

## 66. Remaining limitations

- The production UE application is the whole remaining gap: RRC establishment
  before Attach, `SendNas` transport switch, shared downlink NAS handler, and
  separate-process Attach.
- The timeout is a poll count, not a wall-clock deadline.
- No mixed legacy/Uu single-multiplexer test; no release/S1-loss/rollback tests
  for a pending transaction.
- No live Open5GS Attach.

## 67. the EPS attach programme-the boundary closure Commit B handoff

`src/lte/ue/app.cpp` needs, in this order: (1) own a `UeSrb1Runtime` when
`config.uu.enabled`; (2) run RRC establishment at startup and only then let the
NAS state machine send the Attach Request, through `SubmitSetupComplete`;
(3) route every connected-mode `SendNas` to `SubmitNas` and feed the runtime's
NAS callback into the existing `NAS_DOWNLINK` handler; (4) drive `Pump`/`Tick`
from the existing poll loop with a bounded wait; (5) keep the legacy paths for
idle, paging, Service Request, TAU and mobility. With those, the deterministic
MME fixture and the EPS attach programme-the SRB1 integration eNB can complete a production-path Attach.
