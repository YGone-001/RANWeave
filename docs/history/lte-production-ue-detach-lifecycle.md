# Production UE Detach and EPS lifecycle closure

Work order: the detach lifecycle work. Host morun. Branch develop.
Starting SHA cfa31264b9b109ef5d10e2c7ae3b93faf3f1aa48.
Commit for this phase: d6b351d900ca0a6acb8beeb6c29bc1d89eb78ac3.

## 1. Verdicts

```text
ENGINEERING_CODE_DELIVERY                  = ACCEPTED
PRODUCTION_UE_ATTACH_ACCEPTANCE            = ACCEPTED (deterministic MME)
PRODUCTION_UE_DETACH_REQUEST_ACCEPTANCE    = ACCEPTED (deterministic MME)
PRODUCTION_UE_DETACH_ACCEPT_ACCEPTANCE     = ACCEPTED (deterministic MME)
PRODUCTION_UE_NAS_SECURITY_CONTINUITY      = ACCEPTED
PRODUCTION_UE_EPS_LIFECYCLE_ACCEPTANCE     = ACCEPTED
DETERMINISTIC_TWO_PROCESS_LIFECYCLE_ACCEPTANCE = ACCEPTED
LEGACY_COMPATIBILITY_ACCEPTANCE            = ACCEPTED (executed legacy paths; see 7.5)
DEFAULT_BEARER_USER_PLANE_ACCEPTANCE       = NOT_EXECUTED
REAL_OPEN5GS_ATTACH_ACCEPTANCE             = NOT_EXECUTED
CORE_NETWORK_RESTORATION                   = NOT_APPLICABLE
```

The production `lte-ue` now attaches and detaches the same EPS session in one
process, one session and one Uu/SRB1 transport, against a deterministic MME in a
second operating-system process. `ENGINEERING_CODE_DELIVERY` is ACCEPTED:
every gate below is PASS on the exact pushed SHA (run 45352646118, six jobs). The
one coverage limitation is recorded in 7.5 and 12: the legacy `detach` scenario
itself has no end-to-end test.

## 2. Git identity

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | cfa3126 |
| Final HEAD | d6b351d |
| origin/master | 4f45e18 (frozen, untouched) |
| Branch | develop |
| Worktree | clean |
| Commit | `feat: detach the production ue eps session over srb1` |
| Baseline tests | 995 cases / 144468 assertions / 4 skipped |
| Final tests | 1001 cases / 144486 assertions / 4 skipped |

## 3. Actual code changes

- `src/lte/ue/app.cpp`
  - The Uu guard now accepts `ATTACH_ONLY` and `DETACH`; every other scenario is
    still refused at startup.
  - The Detach Request goes through the one `sendNas` interface (legacy socket or
    `UuNasTransport`), with an explicit failure instead of a silent legacy retry;
    the protected bytes stay in `pendingWire` for the bounded retransmission.
  - A procedure retransmission also goes through `sendNas` and fails loudly.
  - The legacy `EPS_SESSION_DELETED` control frame is not emitted for a Uu
    session (it is addressed to the legacy eNB), and the Detach Accept branch
    logs the transport release.
  - `EMM_DEREGISTERED` is still set only inside the verified Detach Accept path.
- `src/lte/ue/nas.{hpp,cpp}`
  - `DecodeDetachRequest` accepts only the EPS detach type (001), validates the
    GUTI and KSI, and refuses every other detach type.
  - `EncodeDetachAccept` produces the two-octet header-only Accept.
- `src/lte/ue/config.cpp`
  - `attach-detach` is accepted as an alias of `detach`; the scenario already
    means attach-then-detach, so no duplicate mode was introduced.
- `src/lte/enb/handover_live_ingress.{hpp,cpp}`, `test/lte/handover_live_ingress.cpp`
  - New `LTE_EPS_DETACH_OVER_SRB1_READY`, assessed true with the two-process
    lifecycle evidence; assessment count 33 -> 34.
- `tools/lte-uu-attach-peer.cpp`
  - Assigns a GUTI in the Attach Accept, stays registered after the Attach
    Complete, verifies the Detach Request with the production decoder, MAC and
    COUNT, sends a protected Detach Accept and releases the eNB association.
  - Modes: `attach-only` (default, the SRB1 attach work behaviour), `attach-detach`,
    `duplicate-attach-accept`, `exit-on-detach`, `bad-detach-mac`.
- `test/lte/production_uu_attach.cpp`
  - One lifecycle runner over dynamic ports; five lifecycle cases plus the
    duplicate, peer-exit, corrupted-MAC and attach-only cases; the unreachable
    case now also observes the legacy eNB endpoint with a real UDP socket.
- `test/lte/lifecycle.cpp`, `test/lte/ue.cpp`
  - Detach Request/Accept codec cases (13 assertions) and the `attach-detach`
    alias (2 assertions).
- `.github/workflows/test.yml`
  - New blocking job `Production UE Attach-Detach (two processes)`.
- `AGENTS.md`, `docs/user-plane/lte-production-ue-srb1-detach.md`,
  `docs/user-plane/lte-production-ue-srb1-attach.md`, `docs/architecture/lte-uu-endpoint-configuration.md`.
  The SRB1 attach work sentence that cited a non-existent `LTE_PRODUCTION_UE_SRB1_READY`
  registry entry was corrected to the real names.

## 4. Attach -> Detach flow as executed

```text
1  UE start, RRCConnectionRequest
2  RRCConnectionSetup
3  RRCConnectionSetupComplete carrying the Attach Request
4  Authentication Request / Response (production AKA)
5  Security Mode Command / Complete (EIA2/EEA0, UL COUNT 0)
6  Initial Context Setup Request / Response after AS security
7  Attach Accept (DL COUNT 1) with GUTI
8  Attach Complete (UL COUNT 1)
9  EPS REGISTERED, triggerAfterMs elapses
10 Detach Request (UL COUNT 2) in ULInformationTransfer
11 MME verifies MAC, COUNT, KSI, GUTI and the exact production bytes
12 Detach Accept (DL COUNT 2)
13 UE verifies it, enters EMM_DEREGISTERED, releases NAS/AS context, bearer, TUN
14 UE exits 0; the Uu transport is released at process exit
15 Peer releases the eNB association (OnS1AssociationLost)
```

Peer result of the accepted run (mode `attach-detach`):

```text
result=COMPLETE
mode=attach-detach
initial_ue_messages=1
uplink_nas_transports=4
attach_request=07417108490620000000400002a02000040201d011
auth_response_verified=1
smc_complete_verified=1
ics_response=1
rrc_as_security=1
attach_complete_verified=1
attach_accept_sent=1
detach_request=0745010bf664f02000010112345678
detach_protected_bytes=21
detach_request_verified=1
detach_ul_count=2
detach_dl_count=2
detach_accept_sent=1
enb_context_released=1
injected_corruption=0
```

The 15-octet `detach_request` is the production plain Detach Request for the
assigned GUTI; on the wire it travelled as a 21-octet protected NAS PDU.

UE log of the same run:

```text
[lte-ue] [INFO] State=ATTACH_REQUEST_SENT
[lte-ue] [INFO] NAS security activated: EIA2/EEA0 KSI=0
[lte-ue] [INFO] RRC AS security prepared from KASME at uplink NAS COUNT 0
[lte-ue] [INFO] State=EPS_REGISTERED
[lte-ue] [INFO] Protected EPS Detach Request sent; switch-off=false UL-COUNT=2
[lte-ue] [INFO] EPS Detach accepted; State=EMM_DEREGISTERED, bearer and TUN released
[lte-ue] [INFO] The Uu SRB1 transport is released with the process after the Detach
```

## 5. NAS security and COUNT continuity

| Message | Direction | COUNT |
|---|---|---|
| Security Mode Complete | UL | 0 |
| Attach Complete | UL | 1 |
| Attach Accept | DL | 1 |
| Detach Request | UL | 2 |
| Detach Accept | DL | 2 |

The Detach reuses the Attach context; no key is re-derived and no COUNT is reset.
The peer checks the recovered uplink COUNT is exactly 2 and verifies the MAC with
the active EIA2 key. The UE `ReceiveProtectedDownlink` rejects a replayed or
already-used downlink COUNT, which is what makes the duplicate downlink case
meaningful.

The injected case corrupts the first MAC octet of the Detach Accept. The UE logs
`Dropped unauthenticated/replayed NAS: EPS NAS integrity verification failed`,
stays registered, and the run fails; it never enters `EMM_DEREGISTERED`.

## 6. Two-process evidence

Process 1 is the real `lte-ue`, run unprivileged (control-plane only); process 2
is `lte-uu-attach-peer`. Both use UDP on dynamically chosen loopback ports. The
run directories are `/tmp/ranweave-uu-{lifecycle,duplicate,peer-exit,bad-mac,attach-only}`.

| Case | Result |
|---|---|
| Attach -> Detach lifecycle | 35 assertions, UE exit 0, peer exit 0 |
| Duplicate Attach Accept | 17 assertions, UE exit 0, replay dropped |
| Peer exit during Detach | 15 assertions, UE exit 1, no deregistration |
| Corrupted Detach Accept | 15 assertions, UE exit 1, integrity refusal |
| attach-only | 15 assertions, the SRB1 attach work behaviour unchanged |
| the SRB1 attach work attach (regression) | 25 assertions |
| Unreachable peer (regression) | 10 assertions, legacy socket silent |

## 7. Failure scenarios

### 7.1 Duplicate downlink (G17)
The peer sends the same protected Attach Accept twice (same DL COUNT). The UE
completes the Attach once and drops the second copy as a replayed COUNT; the peer
still sees exactly one Attach Complete and 4 uplink NAS transports, and the
Detach proceeds normally.

### 7.2 Mid-procedure peer exit (G18)
After verifying the Detach Request the peer exits without answering. The UE
retransmits, the transport refuses because the procedure cannot continue, and the
run exits 1 with `State=PROCEDURE_FAILED`. No `EPS Detach accepted` and no
`EMM_DEREGISTERED` appear.

### 7.3 Wrong address / unreachable peer (G19)
The UE is configured with a Uu peer that never answers, and a real UDP socket is
bound on the legacy eNB endpoint before it starts. The run exits 1 on its own
deadline, logs no `ATTACH_REQUEST_SENT`, and the legacy socket receives zero
datagrams: there is no silent fallback.

### 7.4 Injected security failure (G20)
The corrupted-MAC case above. This also closes the four failure items that the SRB1 attach work
left as PARTIAL (G20).

### 7.5 Legacy compatibility
The legacy Attach, Paging, Mobility, Handover and the four privileged TUN cases
all pass unchanged. `attach-only` under the detach-capable peer keeps the SRB1 attach work
behaviour. The legacy `detach` scenario shares the modified send path but is not
exercised by an end-to-end legacy test in this repository; that is stated as a
limitation rather than claimed as executed.

## 8. Test matrix

| Configuration | Result |
|---|---|
| GCC Release | **1001/1001 cases, 144486/144486 assertions**, 4 skipped |
| Clang 17 Release | **1001/1001 cases, 144486/144486 assertions**, 4 skipped |
| ASan + UBSan | **1001/1001 cases**, no finding; the two-process lifecycle also runs clean under ASan |
| Coverage (clean gcda) | **1001/1001 cases** |
| Four privileged LTE cases | 4/4 (49, 101, 135, 142 assertions) |
| Two-process lifecycle cases | 7/7, 132 assertions total |

## 9. GitHub CI

Workflow run **45352646118** (workflow Test, event push, branch develop) on head
SHA **d6b351d900ca0a6acb8beeb6c29bc1d89eb78ac3**: **completed, conclusion
success**, created 2026-11-24T08:02:09Z, updated 08:08:40Z. All six jobs are
success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 08:02:12 - 08:07:17 |
| Build and test (clang) | success | 08:02:11 - 08:07:08 |
| Test (ASan + UBSan) | success | 08:02:11 - 08:08:39 |
| Coverage | success | 08:02:11 - 08:07:28 |
| Production UE Attach-Detach (two processes) | success | 08:02:11 - 08:06:56 |
| Privileged LTE Mobility TUN Integration | success | 08:02:11 - 08:05:18 |

The lifecycle job (138302632899) ran its acceptance step to success, which
includes the per-case doctest checks, the peer result assertions and the
no-leftover-process check, so the seven two-process cases were executed on the
runner rather than skipped.

Remote state after the push: origin/develop = d6b351d, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build, test and two-process execution evidence for this phase. It
does not change the scope of the verdicts: the Attach and Detach ran against a
deterministic MME, and no live Open5GS Attach or SRB1 user plane was executed.

## 10. Capability matrix

| Capability | Value | Basis |
|---|---|---|
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | true (unchanged) | the SRB1 attach work evidence |
| `LTE_EPS_DETACH_OVER_SRB1_READY` | **true** | Attach and Detach on one session, one context |
| `LTE_DEFAULT_BEARER_OVER_SRB1_READY` | false | no user plane over SRB1 |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | false | no live MME contacted |
| `LTE_PRODUCTION_ENB_SRB1_READY` / `LTE_PRODUCTION_MULTIPLEXER_BRIDGE_READY` | true (unchanged) | the SRB1 integration evidence |

Handover readiness consumes the Attach capability and remains NOT_READY: the
other prerequisites are still false.

## 11. Gates

| Gate | Status |
|---|---|
| G1 Exact baseline | PASS |
| G2 NAS Detach audit | PASS |
| G3 Detach codec | PASS - encoder, decoder, refusals |
| G4 ATTACH_ONLY compatibility | PASS |
| G5 ATTACH_DETACH scenario | PASS - alias of the existing detach scenario |
| G6 Production UE Detach Request | PASS |
| G7 Uu uplink NAS transport | PASS - 4 uplink transports |
| G8 MME Detach Request verification | PASS - decode + MAC + COUNT + GUTI |
| G9 NAS security correctness | PASS |
| G10 NAS COUNT continuity | PASS - UL 0/1/2, DL 1/2 |
| G11 MME Detach Accept | PASS |
| G12 Uu downlink NAS transport | PASS |
| G13 Production UE Detach Accept processing | PASS |
| G14 EPS Detached transition | PASS - only after verification |
| G15 Release and lifecycle | PASS - UE resources and eNB association |
| G16 No legacy silent fallback | PASS - socket observation |
| G17 Duplicate downlink | PASS |
| G18 Mid-procedure peer exit | PASS |
| G19 Wrong address | PASS |
| G20 Injected security failure | PASS |
| G21 Two-process Attach -> Detach | PASS |
| G22 Legacy regression | PASS - see 7.5 limitation |
| G23 LTE/NR full regression | PASS |
| G24 GCC/Clang/Sanitizer/Coverage | PASS |
| G25 CI runs the two-process tests | PASS - job 138302632899 on the runner |
| G26 AGENTS and documentation | PASS |
| G27 Capability governance | PASS |
| G28 Exact-SHA GitHub CI | PASS - run 45352646118 on d6b351d, 6/6 |
| G29 Final report | PASS |

## 12. Not done, and what follows

Not executed or not covered by this phase: the legacy `detach` scenario end-to-end,
the RRC/S1 release after a Detach, Service Request, Paging, TAU, Recovery,
network-initiated Detach, the default bearer user plane, GTP-U, a live Open5GS
Attach, multi-UE scale and throughput.

Next phase should move one more lifecycle procedure onto the same send interface,
starting with Service Request / Paging (they share the access-restoration state
already exercised in ECM-IDLE), and extend the deterministic peer the same way.
The default bearer user plane and a live Open5GS campaign remain separate phases.
