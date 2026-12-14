# NR UE Access Failure Recovery

Status: isolated deterministic closure accepted; production multi-process
verification is available for the T3517-expiry and protected-Service-Reject
paths through the existing `service-request-timeout` / `service-request-reject`
fixtures. RRC-establishment-failure and radio-link-failure production fault
injection is `NOT_IMPLEMENTED` at the gNB fixture and remains
`BLOCKED_AUTHORIZATION` against a shared core. This record covers the NR UE NAS
and RRC access-failure paths in `nr-ue` / `nr-gnb` and the synthetic AMF/UPF
fixture.

## Objective

A registered NR UE must survive temporary access failures — an RRC
establishment failure, a normal RRC release, a radio link failure, a Service
Request timeout (T3517) or a Service Reject — without corrupting its 5GMM/5GCM/
5GRM state, NAS security context, ngKSI/TSC, NAS COUNT, registration context or
its valid PDU sessions. When the protocol permits recovery, the UE recovers
through the production RRC/NAS path on the next access; when it does not, it
enters the correct restricted or deregistered state.

Access release is never PDU-session release: a lost access connection clears
only access-owned state (DRB bindings, PDCP/RLC entities, AS keys, SRB0/SRB1,
radio epoch and pending access transactions). The 5G-GUTI, NAS security
context, NAS COUNT, PSI/DNN/QoS/TUN and negotiated addresses stay.

## NAS COUNT across an RRC establishment failure

The uplink NAS COUNT is raised once per protected outbound NAS message by
`nas_enc::Encrypt()` (`countOnEncrypt()` in `src/nr/ue/types.hpp`). When a
protected **initial** NAS message (Registration Request, Service Request or a
UE-originating De-registration Request) is sent while CM-IDLE, it is the message
that starts a fresh RRC connection. `NasMm::sendNasMessage()` records that
single pending increment in `m_pendingInitialNasCountRollback`.

- `NasMm::handleRrcConnectionSetup()` clears the marker: once the RRC connection
  is established the message was carried, so the increment is final.
- `NasMm::handleRrcEstablishmentFailure()` rolls the marker back exactly once
  (`rollbackCountOnEncrypt()`) and clears it. A duplicated failure indication,
  or a failure after the message already travelled over an established
  connection, cannot decrement the COUNT again.

This distinguishes the four lower-layer cases the task required:
1. PDU never transmitted because establishment failed — roll back (initial
   message only).
2. PDU transmitted over an established connection — never roll back.
3. PDU transmitted with no network response (T3517) — never roll back.
4. PDU retransmitted — the same COUNT is reused, because the failed attempt was
   rolled back.

Consequently a subsequent protected message (Service Request retransmission, a
later Registration Update) carries the restored COUNT and the unchanged native
ngKSI/TSC and MAC; the security context is neither deleted nor re-keyed.

## RRC release

`NasMm::handleRrcConnectionRelease()` moves CM-CONNECTED to CM-IDLE and lets
`NasMm::onSwitchCmState()` apply the procedure-specific abnormal-case handling:

- **Registered, no procedure running**: 5GMM stays REGISTERED (normal or
  limited service per the cell), RM stays REGISTERED, and T3512 restarts when a
  prior Registration Accept supplied a value and no backoff timer is running.
- **Initial Registration running** (`5GMM-REGISTERED-INITIATED`, initial type):
  `handleAbnormalInitialRegFailure()` aborts the procedure and applies the
  T3511 / T3502 retry counter.
- **Mobility / periodic Registration Update running**: `handleAbnormalMobilityRegFailure()`.
- **Service Request running** (`5GMM-SERVICE-REQUEST-INITIATED`):
  `abortServiceRequestOnLowerLayerFailure()` stops T3517 and returns to
  5GMM-REGISTERED without destroying the registration, security context or PDU
  sessions.
- **De-registration running**: `5GMM-NULL` for disable-5GS, otherwise
  5GMM-DEREGISTERED.

A normal RRC release never deletes the NAS security context or a PDU session.

## Radio link failure

`UeRrcTask::handleRadioLinkFailure()` and `declareRadioLinkFailure()` retire the
RRC bearer resources and `resetBearers()`, set RRC-IDLE, and report
`NmUeRrcToNas::RADIO_LINK_FAILURE`. `NasMm::handleRadioLinkFailure()` clears the
pending-COUNT marker and drives the same CM-CONNECTED → CM-IDLE transition as a
release, so an in-flight Service Request is aborted, an in-flight registration
update is repaired, and a registered UE restarts T3512. RLF is therefore not
treated as identical to a normal release at the NAS level, but it shares the
access-only cleanup: AS keys are retired, the radio epoch is advanced on the next
access, stale SRB/DRB traffic is refused by the epoch/generation fences, and
existing PDU sessions and UE addresses remain valid.

## Service Request, T3517 and T3525

- `NasMm::sendServiceRequest()` starts T3517 after the protected request is
  accepted for transmission and enters 5GMM-SERVICE-REQUEST-INITIATED.
- `NasMm::receiveServiceAccept()` stops T3517, resets the Service Request
  attempt counter and returns to 5GMM-REGISTERED.
- On T3517 expiry (`NasMm::onTimerExpire()`), the UE returns to 5GMM-REGISTERED
  and, for an ordinary (non-paging, non-emergency, non-high-priority) request,
  increments the attempt counter. At the fifth failure it starts T3525; while
  T3525 runs an ordinary Service Request is not sent, preventing a busy retry.
  Paging/notification, emergency and high-priority causes are exempt.
- A lower-layer failure (establishment failure, RLF or RRC release) aborts the
  procedure via `abortServiceRequestOnLowerLayerFailure()`: T3517 is stopped and
  the UE returns to 5GMM-REGISTERED. It does not fabricate a Service Accept or a
  restored DRB; Service Request success and user-plane restoration remain
  separate conditions.

A late Service Accept or Service Reject after the procedure has ended is refused
with `5GMM STATUS` because the MM state is no longer
5GMM-SERVICE-REQUEST-INITIATED.

## Service Reject

`NasMm::receiveServiceReject()` keeps cause-specific behaviour (TS 24.501):

- **CONGESTION**: return to 5GMM-REGISTERED, stop T3517, start T3346 from the
  network value (protected message) or a bounded default; the registration and
  PDU sessions stay.
- **RESTRICTED_SERVICE_AREA**: enter 5GMM-REGISTERED / NON-ALLOWED-SERVICE and
  trigger a mobility update.
- **IMPLICITLY_DEREGISTERED**: drop the non-current security context, return to
  5GMM-DEREGISTERED / NORMAL-SERVICE and initiate initial registration.
- **ILLEGAL_UE / ILLEGAL_ME / 5GS services not allowed / PLMN not allowed / TA
  not allowed / roaming or no-suitable-cells in TA / N1 mode not allowed /
  identity not derivable / serving network not authorised**: the applicable
  forbidden-list, GUTI, TAI-list and/or security-context deletion runs, and the
  state moves to the limited-service, PLMN-search, NULL or deregistered state
  the cause requires.

A protected PDU Session Status in the reject releases only the sessions the
network excludes; an absent status keeps the retained sessions.

## Security and session preservation

After a recoverable access failure the following are retained or correctly
re-derived:

- SUPI / 5G-GUTI, ngKSI/TSC and the native NAS security context.
- The uplink/downlink NAS COUNT (see the rollback rules above).
- K_AMF; a fresh K_gNB is derived on the next access from K_AMF and the new
  uplink NAS COUNT; old AS keys are retired and the new radio epoch is distinct.
- Existing PSI, DNN, UE IPv4/IPv6 addresses, QoS state and TUN ownership.

Nothing fabricates a Service Accept, a DRB restoration or user-plane traffic,
nor creates a duplicate PDU session, resets the NAS COUNT without normative
justification, reuses a stale AS key or a PDCP COUNT under the same key, or
deletes a valid session on a temporary failure.

## Evidence

- `test/ue/nas/mm/access_failure_recovery.cpp` (`--test-case="ue/nas/mm/access-failure:*"`,
  13 cases): establishment failure during a Registration Update and a Service
  Request (COUNT rollback + same-COUNT retransmit + no double rollback); RRC
  release while registered and during a Service Request; RLF while registered,
  during a Service Request and duplicated; T3517 expiry / T3525 threshold and
  blocking; Service Accept; congestion and permanent Service Reject; and an
  active PDU session preserved across an RLF and a fresh access.
- Production multi-process (isolated, Profile 2, no shared core):
  `tools/nr-deterministic-integration.py --full-bearer --scenario
  service-request-timeout` (T3517 expiry) and `service-request-reject`
  (protected congestion Service Reject, T3346), plus `service-request-repeat`
  (same-session repeated restoration). These run the real `nr-gnb`/`nr-ue`
  binaries.
- Existing CM-IDLE restoration and Registration Update records
  ([nr-cm-idle-service-restoration](nr-cm-idle-service-restoration.md),
  [nr-registration-update-lifecycle](nr-registration-update-lifecycle.md)) remain
  regression baselines.

## Boundaries

RRC-establishment-failure and RLF fault injection at the gNB fixture is
`NOT_IMPLEMENTED`; those two paths are verified deterministically at the NAS
layer and their logic is production code, but a multi-process RRC-Reject / RLF
run requires a gNB fault injector. Real-core failure campaigns remain
`BLOCKED_AUTHORIZATION`. N2/Xn handover, RRC_INACTIVE, Resume, Reestablishment,
inter-system change, SCTP recovery, core-NF configuration, QoS redesign and
performance/scale work are out of scope.

## Protocol anchors

TS 24.501 §4.4.2.2/§5.4.3.3 (NAS COUNT and initial-message exception), §5.5.1.2.7
(initial registration abnormal cases), §5.5.1.3.7 (mobility/periodic abnormal
cases), §5.6.1.7 (Service Request abnormal cases, T3517/T3525), §5.6.1.5
(Service Reject causes); TS 24.501 §5.3.1.4 (T3525); TS 33.501 (K_gNB
re-derivation); TS 38.323 (PDCP COUNT); TS 38.331 (RRC Setup/Reject/Release).
