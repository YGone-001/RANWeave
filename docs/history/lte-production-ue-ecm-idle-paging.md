# Production UE ECM-IDLE Service Request and paging

Work order: the ECM-IDLE work. Host morun. Branch develop.
Starting SHA d6b351d900ca0a6acb8beeb6c29bc1d89eb78ac3.
Commit for this phase: e1708fa80ad184891af094f202e6ca66377a7227.

## 1. Verdicts

```text
ENGINEERING_CODE_DELIVERY                          = PARTIALLY_ACCEPTED
PRODUCTION_UE_ECM_IDLE_ACCEPTANCE                  = ACCEPTED
PRODUCTION_UE_SERVICE_REQUEST_ACCEPTANCE           = ACCEPTED (deterministic MME)
PRODUCTION_UE_SERVICE_REQUEST_SECURITY_ACCEPTANCE  = ACCEPTED
PRODUCTION_UE_PAGING_PCCH_ACCEPTANCE               = ACCEPTED (deterministic cell)
PRODUCTION_UE_PAGING_IDENTITY_ACCEPTANCE           = ACCEPTED
PRODUCTION_UE_PAGING_TRIGGERED_SERVICE_REQUEST_ACCEPTANCE = ACCEPTED
PRODUCTION_UE_CONTEXT_RESTORATION_ACCEPTANCE       = ACCEPTED
PRODUCTION_UE_AS_SECURITY_RESTORATION_ACCEPTANCE   = ACCEPTED
DETERMINISTIC_TWO_PROCESS_SERVICE_REQUEST_ACCEPTANCE = ACCEPTED
DETERMINISTIC_TWO_PROCESS_PAGING_ACCEPTANCE        = ACCEPTED
LEGACY_COMPATIBILITY_ACCEPTANCE                    = ACCEPTED (executed paths)
DEFAULT_BEARER_USER_PLANE_ACCEPTANCE               = NOT_EXECUTED
REAL_OPEN5GS_ATTACH_ACCEPTANCE                     = NOT_EXECUTED
CORE_NETWORK_RESTORATION                           = NOT_APPLICABLE
```

The production `lte-ue` now enters ECM-IDLE with EMM-REGISTERED and its NAS
security context intact, and returns to ECM-CONNECTED through either a
UE-initiated Service Request or a network page, over a second real RRC
connection and a second Initial Context Setup. All of that runs in one process
against a deterministic MME in a second process.

`ENGINEERING_CODE_DELIVERY` is PARTIALLY_ACCEPTED for two reasons, both stated
below rather than hidden: the legacy `detach` scenario still has no end-to-end
test (G28), and G26 covers the duplicate-message family only partly (G27
is PASS for the duplicate Detach Accept). The exact-SHA CI is green (run
45366811170, six jobs).

## 2. Git identity

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | d6b351d |
| Final HEAD | e1708fa |
| origin/master | 4f45e18 (frozen, untouched) |
| Branch | develop |
| Worktree | clean |
| Commit | `feat: restore the production ue access from ecm-idle over uu` |
| Baseline tests | 1001 cases / 144486 assertions / 4 skipped |
| Final tests | 1013 cases / 144528 assertions / 4 skipped |

## 3. Architecture

### 3.1 State layers

ECM-IDLE is a new point in the existing lifecycle, not a second state machine.
`MobilityContext::onS1ContextReleased()` clears the S1AP identities and TEIDs and
sets ECM-IDLE; EMM stays REGISTERED, `mobility.guti`, the TAI list, the default
EBI and the NAS security context are untouched. `onServiceRequestAccepted()` is
the inverse: it requires a pending Service Request, a registration and a valid
security context, sets ECM-CONNECTED and clears the pending procedure.

### 3.2 Entering ECM-IDLE

The MME sends an S1AP UE Context Release Command. `EnbRrcBridge::
OnUeContextReleaseCommand` validates the identity pair, has the radio runtime send
a real `RRCConnectionRelease` (DL-DCCH, protected with the active AS profile),
emits the UE Context Release Complete, and then drops the RRC context while
retaining the UE's radio endpoint for paging. The UE decodes the release inside
the SRB1 receive path but defers its teardown to `Tick()`: the bearer that
delivered the PDU is still on the stack, and releasing it from inside its own
callback was a real use-after-free (found by the first run and fixed).

### 3.3 Service Request

The compact EPS Service Request already existed in `src/lte/ue/security.cpp`
(`EncodeServiceRequest` / `VerifyServiceRequest`: type `0xC7`, KSI and a five-bit
sequence, two-octet short MAC). It is reused unchanged.

```text
ECM-IDLE
  -> mobility.startServiceRequest()
  -> nas::EncodeServiceRequest(security)          KSI=0, COUNT=2
  -> UuNasTransport::ResumeAccess()               new RRCConnectionRequest
  -> RRCConnectionSetup
  -> SendNas(SR) in RRCConnectionSetupComplete
  -> eNB Initial UE Message carrying the RRC S-TMSI
  -> MME VerifyServiceRequest(nas, pdu, previousCount=1)
  -> Initial Context Setup, KeNB = KDF(KASME, 2)
  -> RRC Security Mode Command / Complete
  -> ECM-CONNECTED
```

The Service Request is the first NAS of the new connection, so it travels in
SetupComplete. `UuNasTransport` resets its "setup complete sent" latch on
`ResumeAccess()` so the second access carries its own first NAS.

### 3.4 Paging

`uu::LogicalChannel::PCCH` was added to the simulated Uu envelope. Two new
codecs encode and decode the real RRC messages with the generated ASN.1 types:
`rrc_paging.{hpp,cpp}` (`PCCH-Message / Paging / PagingRecord / S-TMSI`) and
`rrc_connection_release.{hpp,cpp}` (`DL-DCCH-Message / RRCConnectionRelease`).

```text
MME -> S1AP Paging (S-TMSI, TAI list, PS domain)
    -> eNB maps it to one cell-wide RRC Paging on PCCH
    -> PCCH frame (association + RRC Paging bytes) over the simulated Uu
    -> idle UE decodes it and matches its own S-TMSI
    -> the same Service Request path
```

The software link has no broadcast medium, so the eNB keeps the bounded set of
retained idle endpoints and delivers one page to each; the UE performs the
identity match, exactly as a real UE does. A page for another S-TMSI is decoded,
counted and ignored.

### 3.5 Identity

After the Attach Accept the UE adopts the assigned S-TMSI
(`UuNasTransport::SetIdentity`). The RRC request of the next access carries it,
`EncodeInitialUeMessage` reports it in the S1AP S-TMSI IE (already supported), and
`DecodeUplinkNas` now returns it, so the MME matches the reconnecting UE to its
retained context by identity rather than by assumption. The MMEC is bit-packed
in that IE; the decoder was written against the pinned APER vector in
`test/lte/enb.cpp`.

### 3.6 Scenario and trigger

`lifecycle.scenario: service-request` (also accepted as
`attach-idle-service-request`) and `paging` now run over Uu. The legacy S1
Context Release Request is not sent: the network owns the release. The UE arms
the Service Request after `triggerAfterMs` in the service-request scenario, and
only after a matching page in the paging scenario. A Uu configuration naming any
other scenario is still refused at startup.

## 4. Service Request evidence

Peer result of the accepted run (mode `service-request`):

```text
result=COMPLETE
mode=service-request
initial_ue_messages=2
uplink_nas_transports=3
attach_request=07417108490620000000400002a02000040201d011
auth_response_verified=1
smc_complete_verified=1
ics_response=1
rrc_as_security=1
attach_complete_verified=1
attach_accept_sent=1
release_command_sent=1
release_complete=1
idle_retained=1
service_request=c702fb40
service_request_verified=1
sr_ksi=0
sr_count=2
injected_bad_service_mac=0
context_restored=1
ecm_connected=1
```

- Two Initial UE Messages: the Attach Request and the Service Request. The three
  Uplink NAS Transports are still the Attach exchange's; the Service Request is
  the first NAS of the second connection.
- The Service Request is four octets: `C7` (compact form), `02` (KSI 0 in the
  top three bits, sequence 2), `FB 40` (the two-octet short MAC).
- `sr_count=2`: the COUNT continued from Attach Complete's 1 and was not reset.

UE log:

```text
[lte-ue] [INFO] RRC connection released by the network; EMM-REGISTERED and the NAS security context are preserved (ECM-IDLE)
[lte-ue] [INFO] ECM-IDLE access restoration: RRC connection establishment started for the Service Request
[lte-ue] [INFO] EPS Service Request sent in RRCConnectionSetupComplete: KSI=0 COUNT=2 short-MAC=0xFB40
[lte-ue] [INFO] EPS Service Request accepted; AS security restored; ECM-CONNECTED
```

## 5. Paging evidence

Peer result (mode `paging`): `paging_sent=1`, `paging_wrong_identity=0`,
`service_request_verified=1`, `context_restored=1`, `ecm_connected=1`, and the
same `c702fb40` Service Request after the page.

UE log:

```text
[lte-ue] [INFO] PCCH Paging matched the UE identity (MMEC=1 M-TMSI=0x12345678)
[lte-ue] [INFO] ECM-IDLE access restoration: RRC connection establishment started for the Service Request
[lte-ue] [INFO] EPS Service Request sent in RRCConnectionSetupComplete: KSI=0 COUNT=2 short-MAC=0xFB40
[lte-ue] [INFO] EPS Service Request accepted; AS security restored; ECM-CONNECTED
```

## 6. Two-process evidence

Process 1 is the real `lte-ue`, unprivileged; process 2 is
`lte-uu-attach-peer` (production `EnbRrcBridge` + deterministic MME) on
dynamically chosen UDP ports.

| Case | Assertions | Outcome |
|---|---|---|
| ECM-IDLE -> Service Request | 26 | UE exit 0, peer exit 0 |
| Paging -> Service Request | 22 | UE exit 0, peer exit 0 |
| Page for another S-TMSI | 14 | UE exit 1, no restoration |
| No page | 12 | UE exit 1, bounded deadline |
| Corrupted short MAC | 13 | UE exit 1, MME refused |
| Peer exits after paging | 11 | UE exit 1, no restoration |
| Duplicate Detach Accept | 13 | UE exit 0, one completion line |
| the SRB1 attach work/the detach work lifecycle and acceptance | 145 | unchanged |

## 7. Security

| Message | Direction | COUNT |
|---|---|---|
| Security Mode Complete | UL | 0 |
| Attach Complete | UL | 1 |
| Detach Request (the detach work) | UL | 2 |
| Service Request | UL | 2 |
| Service Request KeNB | - | KDF(KASME, 2) |

The Service Request reuses the Attach context; no key is re-derived and the COUNT
is rebuilt from the last accepted value (1) and the five-bit sequence. The MME
refuses a COUNT that did not advance, so a replayed Service Request cannot restore
the context twice. The corrupted-short-MAC case proves the verifier runs:
`VerifyServiceRequest` refuses the tampered copy and no Initial Context Setup is
sent, so the UE never reaches ECM-CONNECTED.

The AS security context is re-established, not reused: the second Initial Context
Setup carries a new KeNB derived at the Service Request's COUNT, and the second
RRC Security Mode procedure runs over the new connection. The old PDCP entities
were destroyed with the old bearer.

## 8. Failure matrix

- Wrong paging identity: the page is delivered to the cell, decoded, and ignored;
  the UE stays idle and exits 1 on its paging deadline.
- No page: same bounded outcome, with no Service Request sent.
- Corrupted Service Request short MAC: MME refuses, no ICS, UE exits 1 with
  `Timed out waiting for the network to restore the AS security context`.
- Peer exits after paging: the UE starts RRC and then fails its restoration
  deadline; it never claims ECM-CONNECTED.
- Duplicate Detach Accept (the detach work carry-forward): the same protected accept is sent
  twice; the UE completes the Detach exactly once (one completion line, exit 0),
  and the replayed downlink COUNT is refused by `ReceiveProtectedDownlink`.
- Duplicate Paging / Service Request / Context Restoration Response: not driven
  by a dedicated two-process case. Their refusals exist (a page is only acted on
  in RRC_IDLE; a Service Request whose COUNT did not advance is refused and unit
  tested; the bridge commits one Initial Context Setup per association), and this
  is why G26 is PARTIAL rather than PASS.
- Network never releases: bounded by `procedureTimeoutMs`, exit 1.
- Legacy Attach/Paging/Mobility/Handover: unchanged and green.

## 9. Test matrix

| Configuration | Result |
|---|---|
| GCC Release | **1013/1013 cases, 144528/144528 assertions**, 4 skipped |
| Clang 17 Release | **1013/1013 cases**, 4 skipped |
| ASan + UBSan | **1013/1013 cases**, no finding; the two-process idle cases also run clean under ASan |
| Coverage (clean gcda) | **1013/1013 cases** |
| Four privileged LTE cases | 4/4 (49, 101, 135, 142 assertions) |
| Two-process lifecycle/idle/acceptance | 14/14, 243 assertions |

New tests: three RRC codec cases (Paging, Release, PCCH envelope), one Service
Request security case, one S-TMSI S1AP decode extension, one scenario alias, and
seven two-process cases.

## 10. GitHub CI

Workflow run **45366811170** (workflow Test, event push, branch develop) on head
SHA **e1708fa80ad184891af094f202e6ca66377a7227**: **completed, conclusion
success**, created 2026-11-24T09:36:30Z, updated 09:43:59Z. All six jobs are
success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 09:36:33 - 09:40:54 |
| Build and test (clang) | success | 09:36:33 - 09:40:42 |
| Test (ASan + UBSan) | success | 09:36:33 - 09:43:58 |
| Coverage | success | 09:36:33 - 09:40:14 |
| Production UE EPS lifecycle (two processes) | success | 09:36:33 - 09:40:30 |
| Privileged LTE Mobility TUN Integration | success | 09:36:33 - 09:39:46 |

The lifecycle job (138350532461) ran its acceptance step to success. That step
runs the fourteen two-process cases and asserts, from the peer result files, the
release, the Service Request (verified, COUNT 2), the page, the wrong-identity
refusal, the corrupted short MAC and the single Detach completion, so the new
ECM-IDLE cases really executed on the runner rather than being skipped.

Remote state after the push: origin/develop = e1708fa, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build, test and two-process execution evidence for this phase. It
does not change the scope of the verdicts: the Attach, Detach, Service Request and
Paging ran against a deterministic MME, and no live Open5GS Attach or Uu user
plane was executed.

## 11. Capability matrix

| Capability | Value | Basis |
|---|---|---|
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | true (unchanged) | the SRB1 attach work |
| `LTE_EPS_DETACH_OVER_SRB1_READY` | true (unchanged) | the detach work |
| `LTE_EPS_SERVICE_REQUEST_OVER_SRB1_READY` | **true** | verified short MAC, COUNT 2, restored context |
| `LTE_PRODUCTION_UE_PAGING_PCCH_READY` | **true** | real PCCH Paging, identity match |
| `LTE_ECM_IDLE_ACCESS_RESTORATION_READY` | **true** | full lifecycle in one session |
| `LTE_DEFAULT_BEARER_OVER_SRB1_READY` | false | no user plane over the Uu path |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | false | no live MME contacted |

Handover readiness remains NOT_READY.

## 12. Gates

| Gate | Status |
|---|---|
| G1 Baseline | PASS |
| G2 ECM/EMM/RRC audit | PASS - documented in 3.1 |
| G3 ECM-IDLE entry | PASS - real S1 release command + RRC release |
| G4 EMM-REGISTERED retained | PASS |
| G5 NAS security context retained | PASS |
| G6 Access resources released | PASS - RRC bearer, PDCP and eNB context |
| G7 Service Request codec | PASS - existing codec reused and unit tested |
| G8 Short MAC correctness | PASS |
| G9 KSI and sequence | PASS - KSI 0, COUNT 2 |
| G10 NAS security continuity | PASS |
| G11 Production UE Service Request | PASS |
| G12 RRC bearer of the Service Request | PASS - SetupComplete |
| G13 MME Service Request verification | PASS |
| G14 Network context restoration | PASS - second ICS and KeNB |
| G15 AS security restoration | PASS |
| G16 ECM-CONNECTED restoration | PASS |
| G17 MME Paging trigger | PASS |
| G18 S1AP Paging | PASS - existing codec, new ingress path |
| G19 RRC Paging / PCCH | PASS |
| G20 Paging identity match | PASS |
| G21 Wrong paging identity refused | PASS |
| G22 Paging triggers RRC connection | PASS |
| G23 Paging -> Service Request | PASS - one continuous case |
| G24 NAS security failure | PASS - corrupted short MAC |
| G25 Paging timeout / peer exit | PASS |
| G26 Duplicate messages | PARTIAL - duplicate Detach Accept is executed end-to-end; duplicate Paging, duplicate Service Request and duplicate Context Restoration Response are covered by their state-machine refusals and unit tests, not by separate two-process cases |
| G27 Duplicate Detach Accept | PASS |
| G28 Legacy Detach end-to-end | PARTIAL - no legacy MME fixture exists; the legacy branch is shared and reviewed but not executed end-to-end |
| G29 Legacy Attach/Paging/Mobility/Handover | PASS |
| G30 the SRB1 attach work/the detach work production UE regression | PASS |
| G31 LTE/NR full regression | PASS |
| G32 GCC/Clang/Sanitizer/Coverage | PASS |
| G33 Two-process tests in CI | PASS - job 138350532461 on the runner |
| G34 AGENTS and docs | PASS |
| G35 Capability matrix | PASS |
| G36 Exact-SHA CI | PASS - run 45366811170 on e1708fa, 6/6 |
| G37 Final report | PASS |

## 13. Not done, and what follows

Not executed or not covered: the legacy `detach` scenario end-to-end (G28);
the duplicate Paging, duplicate Service Request and duplicate Context Restoration
Response cases (G26);
DRX and paging-occasion calculation (this is deterministic cell-wide delivery);
CS-domain and IMSI paging; network-initiated Service Request; TAU and Recovery
over Uu; the default bearer user plane; GTP-U; a live Open5GS Attach; multi-UE
scale and throughput.

Next phase should extend the same path to TAU (the MobilityContext already models
normal and periodic updates) or to the user plane, which is now the largest
missing piece of a real EPS session.