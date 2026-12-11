# Production UE SRB1 Attach

Work order: the SRB1 attach work. Host morun. Branch develop.
Starting SHA 8899496ba1591dbd4db9664c6db6e91ef88ed689.
Commit for this phase: cfa31264b9b109ef5d10e2c7ae3b93faf3f1aa48.

## Verdicts

```text
ENGINEERING_CODE_DELIVERY            = PARTIALLY_ACCEPTED
PRODUCTION_UE_UU_INTEGRATION         = ACCEPTED
PRODUCTION_UE_RRC_ACCEPTANCE         = ACCEPTED
PRODUCTION_UE_NAS_UPLINK_ACCEPTANCE  = ACCEPTED
PRODUCTION_UE_NAS_DOWNLINK_ACCEPTANCE = ACCEPTED
NAS_SECURITY_ACCEPTANCE              = ACCEPTED (deterministic MME)
AS_SECURITY_ACCEPTANCE               = ACCEPTED (SRB1 SMC runtime)
DETERMINISTIC_TWO_PROCESS_ACCEPTANCE = ACCEPTED
DETERMINISTIC_EPS_ATTACH_ACCEPTANCE  = ACCEPTED
DEFAULT_BEARER_USER_PLANE_ACCEPTANCE = NOT_EXECUTED
REAL_OPEN5GS_ATTACH_ACCEPTANCE       = NOT_EXECUTED
CORE_NETWORK_RESTORATION             = NOT_APPLICABLE
```

The Attach exchange now runs on the production `lte-ue` executable against a
second operating-system process. It is a deterministic MME, not Open5GS, and no
user-plane traffic crossed SRB1. `ENGINEERING_CODE_DELIVERY` stays
PARTIALLY_ACCEPTED because gate G20 covers only part of the failure matrix;
the exact-SHA CI is green (run 45342529050 on cfa3126).

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | 8899496 |
| Final HEAD | cfa3126 |
| origin/master | 4f45e18 (frozen) |
| Baseline | 991 cases / 144457 assertions |
| Final | 995 cases / 144468 assertions, 4 skipped |
| Commit | `feat: run the production ue attach over srb1` |

## 2. Actual code changes

Modified:

- `src/lte/ue/app.cpp`: owns `UuNasTransport` when `uu` is configured; one
  `handleNasDownlink`/`deliverNas` entry for both transports; one `sendNas`
  uplink interface; `PrepareAsSecurity` on NAS security activation; `Pump`/
  `Tick` in the existing loop; 5 ms legacy receive bound in Uu mode; the
  ATTACH_ONLY restriction.
- `src/lte/ue/security.{hpp,cpp}`: `Protect` takes an explicit `cipher` flag so
  the Security Mode Command is integrity-protected and not ciphered (TS 24.301
  type 3) without a header rewrite. Existing callers keep the default.
- `src/lte/enb/handover_live_ingress.cpp`: `LTE_EPS_ATTACH_OVER_SRB1_READY` is
  now assessed true with the two-process evidence.
- `test/lte/handover_live_ingress.cpp`: the readiness expectations follow (the
  missing set is five, not six).
- `test/lte/security.cpp`: two cases for the integrity-only header.
- `CMakeLists.txt`: test-only `lte-uu-attach-peer` target, built as a dependency
  of `nr-tests`.
- `AGENTS.md`, `docs/architecture/lte-uu-endpoint-configuration.md`,
  `docs/protocols/lte-nas-s1ap-runtime.md`: the production-UE record.

Added:

- `tools/lte-uu-attach-peer.cpp`: process 2, production `EnbRrcBridge` plus a
  deterministic MME (Milenage AKA, EIA2/EEA0 NAS security, Attach).
- `test/lte/production_uu_attach.cpp`: two-process acceptance and unreachable
  peer failure path (opt-in).
- `docs/user-plane/lte-production-ue-srb1-attach.md`.

## 3. NAS transport architecture

Before the EPS attach programme-the SRB1 attach work:

```text
app.cpp -> legacy enbLink SendNas / Receive NAS_DOWNLINK (one path)
UuNasTransport existed but no production owner
```

After:

```text
legacy NAS_DOWNLINK --\
                       >-- deliverNas -> handleNasDownlink -> one NAS state machine
Uu callback -> queue --/                     |
                                             +-> sendNas -> UuNasTransport::SendNas
                                             |              (SetupComplete /
                                             |               ULInformationTransfer)
                                             +-> PrepareAsSecurity on SMC
```

The callback only queues; it never touches application state. `Release` clears it
before the runtime and socket are destroyed. A send the transport refuses is a
failed run, never a legacy retry. In Uu mode the Attach Request is held until
`SendNas` accepts it, so RRCConnectionSetupComplete precedes every NAS byte.

## 4. Two-process evidence

Command:

```bash
RANWEAVE_RUN_TWO_PROCESS_ATTACH=1 ./cmake-build-release/nr-tests \
  --test-case="lte/uu/acceptance: a separate production ue process attaches through srb1" --no-skip
```

Process 1 is `cmake-build-release/lte-ue` (unprivileged, control-plane-only).
Process 2 is `cmake-build-release/lte-uu-attach-peer`. Both use real UDP sockets
on distinct loopback ports; the ports are chosen per run, so no fixed address is
part of the test. The peer result for the accepted run:

```text
result=COMPLETE
initial_ue_messages=1
uplink_nas_transports=3
attach_request=07417108490620000000400002a02000040201d011
auth_response_verified=1
smc_complete_verified=1
ics_response=1
rrc_as_security=1
attach_complete_verified=1
attach_accept_sent=1
```

The 21-octet Attach Request is the production `nas::EncodeAttachRequest` output
for IMSI 460020000000400; the peer compares it byte for byte, not by length. The
three uplink NAS transports are exactly Authentication Response, Security Mode
Complete and Attach Complete. The Security Mode Complete and Attach Complete were
verified with the production NAS MAC over EIA2, with uplink COUNT 0 and 1. The
Attach Accept was protected downlink COUNT 1 and the eNB reported AS security
active before the Initial Context Setup Response.

UE log, same run:

```text
[lte-ue] [INFO] Uu SRB1 transport started on 127.0.0.1:<ue-port> towards 127.0.0.1:<peer-port>
[lte-ue] [INFO] The Attach Request waits for the RRC connection before it is sent
[lte-ue] [INFO] Uu RRC state=RRC_CONNECTION_REQUEST_PENDING
[lte-ue] [INFO] Uu RRC state=RRC_CONNECTION_COMPLETE_PENDING
[lte-ue] [INFO] Uu RRC state=RRC_CONNECTED
[lte-ue] [INFO] State=AUTHENTICATION_REQUEST_RECEIVED
[lte-ue] [INFO] State=AUTHENTICATION_RESPONSE_SENT
[lte-ue] [INFO] State=SECURITY_MODE_COMMAND_RECEIVED
[lte-ue] [INFO] NAS security activated: EIA2/EEA0 KSI=0
[lte-ue] [INFO] RRC AS security prepared from KASME at uplink NAS COUNT 0
[lte-ue] [INFO] State=SECURITY_MODE_COMPLETE_SENT
[lte-ue] [INFO] State=ATTACH_ACCEPT_RECEIVED
[lte-ue] [INFO] State=EPS_REGISTERED
[lte-ue] [INFO] EPS Attach complete; bearer signaling active without local user plane
```

The second opt-in case configures an unreachable Uu peer and asserts the UE exits
1 on its own deadline, logs no `ATTACH_REQUEST_SENT`, and therefore never fell
back to the legacy link (9 assertions).

This is a deterministic MME, not Open5GS, and it is an integration test, not the
ordinary unit suite. The ordinary suite runs the opt-in cases as NOT_EXERCISED.

## 5. Test matrix

| Configuration | Result |
|---|---|
| GCC Release | **995/995 cases, 144468/144468 assertions**, 4 skipped |
| Clang 17 Release | **995/995 cases, 144468/144468 assertions**, 4 skipped |
| ASan + UBSan | **995/995 cases, 144468/144468 assertions**, no finding |
| Coverage (clean gcda) | **995/995 cases, 144468/144468 assertions** |
| Four privileged LTE cases | 4/4 (49, 101, 135, 142 assertions) |
| Two-process Attach (opt-in) | 1/1, 25 assertions |
| Unreachable peer (opt-in) | 1/1, 9 assertions |

New cases: two NAS integrity-only cases and two opt-in process cases; 11 net new
assertions in the default suite (the opt-in cases run only with the environment
variable).

## 6. Capability matrix

| Capability | Value | Basis |
|---|---|---|
| `LTE_PRODUCTION_ENB_SRB1_READY` | true (unchanged) | the EPS attach programme-the SRB1 integration evidence |
| `LTE_PRODUCTION_MULTIPLEXER_BRIDGE_READY` | true (unchanged) | the EPS attach programme-the SRB1 integration evidence |
| `LTE_PRODUCTION_UE_SRB1_READY` | **true** | the production app owns and drives the transport |
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | **true** | full deterministic Attach on the production UE path |
| `LTE_DEFAULT_BEARER_OVER_SRB1_READY` | false | no user plane over SRB1 |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | false | no live MME was contacted |

`LTE_EPS_ATTACH_OVER_SRB1_READY` is also a handover readiness input; its
assessment in `handover_live_ingress.cpp` was updated to true. Handover execution
remains NOT_READY because the other prerequisites are still false.

## 7. Gates

| Gate | Status |
|---|---|
| G1 Exact baseline and Git state | PASS |
| G2 NAS_DOWNLINK unified entry | PASS - one lambda, both transports |
| G3 Legacy NAS compatibility | PASS |
| G4 UuNasTransport owned by the production app | PASS |
| G5 Uu configuration reused | PASS |
| G6 RRC before the first NAS | PASS |
| G7 SetupComplete carries the real Attach Request | PASS |
| G8 Later NAS uses ULInformationTransfer | PASS - 3 uplink transports |
| G9 Downlink callback into the unified entry | PASS |
| G10 Production uplink path | PASS |
| G11 Pump/Tick integrated | PASS |
| G12 No silent legacy fallback | PASS - unreachable-peer case |
| G13 No duplicate NAS send or handling | PASS - exact 1/3 counts |
| G14 Transport lifecycle | PASS - RAII, clean SIGTERM, ASan |
| G15 NAS security integration | PASS - EIA2 MAC both directions |
| G16 AS security path | PASS - RRC SMC, KeNB at COUNT 0 |
| G17 Two-process RRC | PASS |
| G18 Two-process NAS both directions | PASS |
| G19 Deterministic EPS Attach | PASS - deterministic MME only |
| G20 Error and release paths | PARTIAL - unreachable peer, shutdown, bind failure and replay handling exist; duplicate downlink, mid-procedure peer exit, wrong-address variant and injected security failure are not separately executed |
| G21 Legacy regression | PASS |
| G22 LTE/NR regression | PASS |
| G23 GCC/Clang/Sanitizer/Coverage | PASS |
| G24 AGENTS and documentation | PASS |
| G25 Capability governance | PASS |
| G26 Exact-SHA GitHub CI | PASS - run 45342529050 on cfa3126, 5/5 |
| G27 Final report | PASS |

## 8. Exact-SHA CI

Workflow run **45342529050** (workflow Test, event push, branch develop) on head
SHA **cfa31264b9b109ef5d10e2c7ae3b93faf3f1aa48**: **completed, conclusion
success**, created 2026-11-24T06:43:08Z, updated 06:50:21Z. All five jobs are
success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 06:43:10 - 06:49:24 |
| Build and test (clang) | success | 06:43:10 - 06:47:45 |
| Test (ASan + UBSan) | success | 06:43:11 - 06:50:20 |
| Coverage | success | 06:43:10 - 06:46:33 |
| Privileged LTE Mobility TUN Integration | success | 06:43:10 - 06:47:20 |

Remote state after the push: origin/develop = cfa3126, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence for this phase. It does not change the
scope of the verdicts: the Attach ran against a deterministic MME, and no live
Open5GS Attach or SRB1 user plane was executed.

## 9. Remaining limitations

- Only `ATTACH_ONLY` is supported with `uu` enabled; paging, recovery, TAU,
  detach and the user plane still travel on the legacy link and a Uu config
  naming another scenario is refused at startup.
- No default-bearer or GTP-U traffic over SRB1; the UE ran control-plane-only.
- No live Open5GS Attach; `LTE_OPEN5GS_ATTACH_ACCEPTED` stays false.
- G20 covers a subset of the requested failure scenarios, as listed above.
- The two-process cases are opt-in and are NOT_EXERCISED in the ordinary CI
  matrix, exactly like the existing process-fleet case.

## 10. Next development recommendation

Move one lifecycle procedure at a time onto the same send interface, starting
with Detach (it uses one protected uplink and one protected downlink), then
Service Request/paging. Each step should extend the deterministic peer and keep
the legacy paths unchanged. The default bearer user plane and a live Open5GS
Attach remain separate phases.