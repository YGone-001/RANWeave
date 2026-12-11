# NAS over SRB1, S1AP and AS security

Work order: the NAS-over-SRB1 work. Host morun. Branch develop.
Starting SHA 57af18e46edfd8bb90fbdcf9359759d71b623839.
Commit for this phase: 3aec68b9b9f1acfe9a5431b4e31d8048ce5c208a.

**Engineering: `PARTIALLY_ACCEPTED`.** Workflow run 45123570148 is 5/5 on the
exact SHA of this commit, so every build and test configuration is green; the
verdict is unchanged because the integration and live-acceptance gaps below are
behavioural, not build failures. The radio and S1AP half of the work order
is implemented and accepted: UL/DLInformationTransfer carry opaque NAS over the
real SRB1 socket, the eNB bridge turns the SetupComplete NAS into a real S1AP
Initial UE Message and a Downlink NAS Transport into a DLInformationTransfer, an
eNB-owned KeNB context replaces the UE context on the eNB side, and the RRC AS
Security Mode procedure runs over that bearer with MAC-I verification and
ciphering activation. The complete Attach sequence executes against a
deterministic MME fixture.

It is not `ACCEPTED` because three things the work order requires are not done:
the production UE application still carries NAS over the legacy link, the
`EnbMultiplexer` is not wired to the bridge (so no E-RAB or GTP-U setup comes
from this path), and no live Open5GS Attach was executed
(`REAL_OPEN5GS_ATTACH_ACCEPTANCE = NOT_EXECUTED`). The UE NAS state machine is
not driving the messages; a fixture supplies the downlink NAS.

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | 57af18e |
| origin/master | 4f45e18 (frozen) |
| Previous CI | run 45106436875, 5/5 on 57af18e |
| Baseline | 968 cases / 144192 assertions |

## 2. Production UE/eNB RRC integration

`EnbRrcBridge` (`src/lte/enb/enb_rrc_bridge.{hpp,cpp}`) is a production
component: it owns an `EnbSrb1Runtime`, encodes and decodes the S1AP containers
with the accepted codec, binds each radio association to one eNB-UE-S1AP-ID and
learns the MME-UE-S1AP-ID from the first downlink NAS. It owns no SCTP
association; S1AP PDUs leave through a sink and arrive through two entry points,
so the existing association epoch and sender binding stay where they are.

The production UE application is **not** wired: `src/lte/ue/app.cpp` still sends
every NAS over the legacy link. That is the first blocker in section 28.

## 3. UL/DLInformationTransfer codec evidence

`rrc_information_transfer.{hpp,cpp}` encodes and decodes both messages with the
generated UL-DCCH/DL-DCCH definitions. A test pins the round trip, refuses an
empty NAS, refuses a SetupComplete as either message, and refuses a truncated
PDU. On the wire the NAAS payload is byte-identical at both ends.

## 4. Initial UE Message evidence

The SetupComplete NAS is placed unchanged in `EncodeInitialUeMessage`. The test
asserts the decoded NAS equals `lte::ue::nas::EncodeAttachRequest(config)`, that
the message carried no MME-UE-S1AP-ID, and that exactly one Initial UE Message
was sent for the association.

## 5. Uplink/Downlink NAS Transport evidence

Three Uplink NAS Transports (authentication response, NAS Security Mode Complete,
Attach Complete) and three Downlink NAS Transports (authentication request, NAS
Security Mode Command, Attach Accept) crossed the slice. Every NAS byte matched
the fixture at the far end, and the identity pair matched on every uplink.

## 6. NAS state machine reuse

The production NAS encoders/decoders are used where they exist: Attach Request
encoding, and on the UE side the Security Mode Command decoder and the downlink
EMM decoder for the Attach Accept. The MME-side NAS messages are pinned fixtures
because the repository has no MME NAS encoder; the UE NAS state machine is not
driven end to end. This is a documented blocker, not a pass.

## 7. UE KASME -> KeNB derivation evidence

The UE context is created from a 32-octet KASME and the UL NAS COUNT 7 through
`AsSecurityContext::Create`. The MME fixture derives the same KeNB with
`DeriveKenb(KASME, 7)` and sends it in `securityKey`.

## 8. eNB KeNB-only context evidence

`EnbAsSecurityContext` accepts only a KeNB and an S1 generation, has no KASME
member and no NAS COUNT, refuses a zero key and a zero UE id, refuses a stale
generation on replacement, and wipes on reset. It implements `AsKeySource`, the
interface the AS procedure now takes, so `EnbAsSecurityProcedure` cannot ask for a
KASME. A test proves the UE and eNB contexts derive identical K_RRCint and
K_RRCenc for the same KeNB and algorithms.

## 9. UESecurityCapabilities bit mapping evidence

`MapUeSecurityCapabilities` bit-reverses the 16-bit string, because TS 36.413
numbers it from the first, leftmost bit with EEA0/EIA0 in bit 0 while
`UeAlgorithmCapabilities` stores identity n in bit n. Pinned: `0xE0 0x00` ->
identities 0,1,2; `0xA0 0x00` -> 0 and 2; `0x80 0x00` -> 0 only; a bit in the
second octet lands on identity 9. A test proves a UE advertising EEA0+EEA2 never
gets EEA3, even when EEA3 heads the allowlist.

## 10. AS algorithm selection evidence

The bridge uses an explicit policy: ciphering {EEA2, EEA1, EEA0}, integrity
{EIA2, EIA1, EIA0}, NAS integrity EIA2, generation 5. Selection is by allowlist
order and capability, never numeric order; EIA0 without null NAS integrity is
refused; a missing or empty capability set fails closed.

## 11. RRC SecurityModeCommand/Complete evidence

The command is the first secure downlink PDCP PDU (one-octet SRB header, MAC-I,
three-octet RRC message) on the real SRB1 socket; the completion is the first
uplink one. Both were produced and verified by the initial AS security work procedures; the test
records the transaction identifier 0 and the selected EEA2/EIA2.

## 12. MAC-I verification

A corrupted command is answered with a SecurityModeFailure and activates
nothing; an unverifiable completion leaves the eNB FAILED. Both are pinned by the
existing the initial AS security work tests, and the runtime path adds the case where the command is lost
by RLC (section 17).

## 13. PDCP COUNT and ciphering activation

| Message | COUNT | Integrity | Ciphering |
|---|---|---|---|
| SecurityModeCommand | DL 0 | yes | no |
| SecurityModeComplete | UL 0 | yes | no |
| next DLInformationTransfer | DL 1 | yes | yes |
| next ULInformationTransfer | UL 1 | yes | yes |

The entities that carried the command and the completion are moved into the
steady-state bearer (`TakeTx/TakeRx`), not recreated, so the COUNT continues.

## 14. Exact Attach message sequence

```text
UE                                    eNB                       MME fixture
RRCConnectionRequest        --CCCH-->
                           <--CCCH--  RRCConnectionSetup
SetupComplete(AttachRequest)--SRB1-->  Initial UE Message   -->
                                        <--  Downlink NAS (Auth Request)
DLInformationTransfer       <--SRB1--
ULInformationTransfer       --SRB1-->  Uplink NAS Transport  -->
                                        <--  Downlink NAS (NAS SMC)
DLInformationTransfer       <--SRB1--
ULInformationTransfer       --SRB1-->  Uplink NAS Transport  -->
                                        <--  Initial Context Setup (KeNB)
RRC SecurityModeCommand     <--SRB1--
RRC SecurityModeComplete    --SRB1-->  (MAC-I verified, ciphering on)
                                        (Initial Context Setup Response)
DLInformationTransfer       <--SRB1--   Attach Accept
ULInformationTransfer       --SRB1-->  Uplink NAS Transport  -->  Attach Complete
```

## 15. Attach Accept/Complete evidence

The Attach Accept crossed as a protected DLInformationTransfer, was decrypted and
decoded by the production UE downlink decoder (type ATTACH_ACCEPT), and the Attach
Complete crossed as a protected ULInformationTransfer and reached the MME fixture
as an Uplink NAS Transport. Each appeared exactly once.

## 16. S1AP Initial Context Setup outcome

The response is sent only from `CompleteInitialContextSetup`, after
`AsSecurityActive` is true for that association; a request that arrives for an
unknown identity pair, a duplicate request or a request with no E-RAB is refused.
The E-RAB items come from the caller (the multiplexer owns GTP-U); the bridge
does not allocate endpoints.

## 17. RLC AM loss recovery

With the first downlink AMD dropped, the SecurityModeCommand is recovered by
t-PollRetransmit and the slice completes with the same NAS messages; the UE sent
the NAS Security Mode Complete once, so the radio loss did not create a second
NAS message or consume another NAS COUNT.

## 18. Multi-UE isolation

Two UE contexts on two independent eNBs each complete the slice with their own
association, S1AP identity pair, KeNB context and PDCP state; each bridge maps its
own eNB-UE-S1AP-ID back to its own association. (One multiplexed eNB serving two
UEs is not tested; the bridge supports it by association, but no test drives it.)

## 19. Separate-process evidence

Not implemented for this phase. The EPS attach programme-B2 separate-process RRC establishment
still passes; the Attach slice itself runs in one process.

## 20. Existing EPC and user-plane regression

No live EPC was contacted. The legacy user-plane, GTP-U, bearer and S1 tests all
pass unchanged; the new path does not touch them.

## 21. Existing mobility and handover regression

The four privileged LTE cases and every handover test pass. The capability
assessment gained five entries and two existing ones flipped to true; the
handover gaps are unchanged.

## 22. Four validation configurations

| Configuration | Result |
|---|---|
| GCC Release | **982/982 cases, 144350/144350 assertions**, 4 skipped |
| Clang 17 Release | **982/982 cases, 144350/144350 assertions** |
| ASan + UBSan | **982/982 cases, 144350/144350 assertions**, no finding |
| Coverage (gcov, clean run) | **982/982 cases, 144350/144350 assertions** |

The baseline was 968 cases / 144192 assertions. The 14 new cases are in
`s1ap_security_capabilities.cpp` (4), `enb_as_security_context.cpp` (5) and
`lte_cp_runtime.cpp` (5); the capability test was extended.

## 23. Four privileged LTE cases

| Case | Result |
|---|---|
| connected-mode handover between two real eNBs | 1/1, 135 assertions |
| MME-controlled core path migration and source release | 1/1, 142 assertions |
| real TUN mobility restoration and user-plane round trip | 1/1, 49 assertions |
| dedicated bearer surviving three paging restorations | 1/1, 101 assertions |

## 24. Exact-SHA CI

Workflow run **45123570148** (workflow Test, event push, branch develop) on head
SHA **3aec68b9b9f1acfe9a5431b4e31d8048ce5c208a**: **completed, conclusion
success**, created 2026-11-23T06:21:40Z, updated 2026-11-23T06:28:39Z. All five
jobs are success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 06:21:42 - 06:26:56 |
| Build and test (clang) | success | 06:21:43 - 06:25:59 |
| Test (ASan + UBSan) | success | 06:21:42 - 06:28:38 |
| Coverage | success | 06:21:42 - 06:25:27 |
| Privileged LTE Mobility TUN Integration | success | 06:21:42 - 06:24:24 |

Remote state after the push: origin/develop = 3aec68b, origin/master still
4f45e18 (frozen), worktree clean.

A green CI closes the build and test evidence for this commit. It does not change
section 28 or any gate marked NOT DONE or PARTIAL: the production UE application
and the multiplexer are still not wired to this path, the NAS state machine still
runs on fixtures, and no live Open5GS Attach was executed.

## 25. Live Open5GS result

**REAL_OPEN5GS_ATTACH_ACCEPTANCE = NOT_EXECUTED.** No authorized live Open5GS
Attach was run in this phase, and no synthetic MME response is presented as one.
The MME in the acceptance test is a deterministic in-process fixture built from
the S1AP codec and pinned NAS messages.

## 26. Capability state

| Capability | Value | Evidence |
|---|---|---|
| `RRC_INFORMATION_TRANSFER_READY` | true | codec + slice |
| `NAS_S1AP_OVER_SRB1_READY` | true | bridge + slice |
| `ENB_KE_NB_SECURITY_CONTEXT_READY` | true | KeNB-only context + key agreement test |
| `AS_SMC_RUNTIME_READY` | true | SMC over the actual SRB1 |
| `AS_INITIAL_SECURITY_ACTIVATION_READY` | true | ciphering on after verified completion |
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | **false** | the UE NAS state machine is not wired |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | **false** | not executed |
| `SRB2_READY`, `DRB_PDCP_READY`, `USER_PLANE_PDCP_SECURITY_READY`, `RRC_REESTABLISHMENT_READY`, `UE_RADIO_EXECUTION_READY`, `PHYSICAL_RF_READY`, `LIVE_HANDOVER_SECURITY_READY` | false | not implemented |

## 27. Acceptance gate matrix

| Gate | Status |
|---|---|
| C-G1 Exact the EPS attach programme-B2 baseline verified | PASS |
| C-G2 Production UE RRC integration | **NOT DONE** - app.cpp still uses the legacy link |
| C-G3 Production eNB RRC integration | PARTIAL - bridge exists, multiplexer not wired |
| C-G4 ULInformationTransfer UPER | PASS |
| C-G5 DLInformationTransfer UPER | PASS |
| C-G6 NAS payload preservation | PASS |
| C-G7 SetupComplete carries actual Attach Request | PASS |
| C-G8 Initial UE Message sent through existing S1AP | PASS |
| C-G9 Uplink NAS Transport through existing S1AP | PASS |
| C-G10 Downlink NAS Transport delivered over SRB1 | PASS |
| C-G11 S1AP UE identity binding correct | PASS |
| C-G12 Initial Context Setup integrated | PASS - at the bridge, E-RABs from the caller |
| C-G13 S1AP SecurityKey ownership correct | PASS |
| C-G14 No KASME exposure to eNB | PASS - type has no KASME input |
| C-G15 Correct UESecurityCapabilities bit mapping | PASS |
| C-G16 Explicit AS algorithm policy | PASS |
| C-G17 No silent algorithm downgrade | PASS |
| C-G18 NAS SMC remains independent | PARTIAL - decoded by the UE NAS, MME side is a fixture |
| C-G19 UE AS context reused correctly | PASS |
| C-G20 eNB KeNB-only context implemented | PASS |
| C-G21 RRC SecurityModeCommand over actual SRB1 | PASS |
| C-G22 RRC SecurityModeComplete over actual SRB1 | PASS |
| C-G23 Integrity verification | PASS |
| C-G24 Correct ciphering activation | PASS |
| C-G25 Secure PDCP COUNT continuity | PASS |
| C-G26 Protected DLInformationTransfer | PASS |
| C-G27 Protected ULInformationTransfer | PASS |
| C-G28 Attach Accept delivered correctly | PARTIAL - fixture NAS, transport verified |
| C-G29 Attach Complete delivered correctly | PARTIAL - fixture NAS, transport verified |
| C-G30 Initial Context Setup outcome correct | PASS |
| C-G31 Default bearer regression preserved | PASS - legacy suite unchanged |
| C-G32 Existing GTP-U/user-plane behavior preserved | PASS - untouched, tests pass |
| C-G33 RLC AM loss recovery | PASS |
| C-G34 No duplicate NAS delivery | PASS |
| C-G35 Multi-UE security isolation | PARTIAL - two eNBs, not one multiplexed eNB |
| C-G36 Separate-process Attach | **NOT DONE** |
| C-G37 S1 association loss and recovery | PASS |
| C-G38 Stale context rejection | PASS |
| C-G39 Existing the EPS attach programme-A/the EPS attach programme-B1/the EPS attach programme-B2 regressions | PASS |
| C-G40 Existing AS security and PDCP security vectors | PASS |
| C-G41 Existing LTE NAS and S1AP tests | PASS |
| C-G42 Existing LTE mobility and handover tests | PASS |
| C-G43 Existing NR regression | PASS |
| C-G44 GCC Release | PASS |
| C-G45 Clang Release | PASS |
| C-G46 ASan + UBSan | PASS |
| C-G47 Coverage | PASS |
| C-G48 Four privileged LTE cases | PASS |
| C-G49 No live EPC modification | PASS - no EPC contact |
| C-G50 AGENTS.md and documentation updated | PASS |
| C-G51 Capability governance correct | PASS |
| C-G52 Exact-SHA CI 5/5 | PASS - run 45123570148 on 3aec68b |
| C-G53 Final report completed | PASS |

## 28. Remaining limitations

1. **Production UE wiring is the main gap.** `lte-ue` still sends NAS over the
   legacy link. Wiring it needs a Uu socket in the UE configuration, a transport
   switch in the NAS send/receive path, and the legacy idle/mobility paths kept
   separate. Until that lands, `LTE_EPS_ATTACH_OVER_SRB1_READY` stays false.
2. **The multiplexer is not connected.** E-RAB setup, GTP-U endpoint allocation
   and the Initial Context Setup response still belong to `EnbMultiplexer`; the
   bridge exposes `CompleteInitialContextSetup` for it to call, and nothing calls
   it in production yet.
3. **No MME-side NAS encoder exists in the repository**, and no live MME was
   available, so the NAS state machine runs on fixtures. The eNB is opaque to NAS
   either way, which is why the transport evidence is still meaningful.
4. Separate-process Attach is not implemented.
5. The E-RAB items in the response are caller-supplied; the slice does not
   allocate a GTP-U endpoint.
6. No SRB2, no DRB PDCP, no re-establishment, no handover security change, no
   radio execution.

## 29. the EPS attach programme-D handoff

The next workstream should finish what this phase started rather than add a new
layer: wire `UeSrb1Runtime` into `src/lte/ue/app.cpp` behind an explicit Uu
configuration, connect `EnbRrcBridge` to `EnbMultiplexer` so the E-RAB setup and
the Initial Context Setup response come from the existing transaction, and then
run an authorized live Open5GS Attach to turn
`LTE_EPS_ATTACH_OVER_SRB1_READY` and `LTE_OPEN5GS_ATTACH_ACCEPTED` true. The
elements this phase built - InformationTransfer, the S1AP binding, the KeNB-only
eNB context and the SRB1 AS security procedure - are the parts it should reuse.
