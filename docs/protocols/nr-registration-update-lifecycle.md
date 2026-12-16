# NR Registration Update lifecycle

This record covers UE-originated 5GMM Registration Update in the production
`nr-ue` NAS. The isolated production fixture verifies the periodic and mobility
triggers, protected NAS, TAI-list refresh and backoff. Real-core triggers remain
`BLOCKED_AUTHORIZATION`.

## State model

A successful Registration Accept resets the registration attempt counter,
enters `5GMM-REGISTERED.NORMAL-SERVICE` and sets the 5GS update status to
`5U1 UPDATED`. A mobility or periodic update then enters
`5GMM-REGISTERED-INITIATED` until the Accept, Reject or timer expiry.

The NAS security context is not reset by CM-IDLE. A protected Registration
Request carries the current native ngKSI/TSC and the next uplink NAS COUNT.
When the request is sent in CM-IDLE, the UE also derives a fresh K_gNB from
K_AMF and that request's uplink COUNT and stages it for the new access. The
previous CM-IDLE Service Request path is unchanged.

## Periodic Registration Update

`T3512` is armed only from a Registration Accept value:

| Accept content | Interval | At CM-CONNECTED → CM-IDLE |
|---|---|---|
| T3512 present and not deactivated | network value | start, if registered in normal service and no T3511/T3502/T3346 is running |
| T3512 absent, a value stored earlier | stored value | start under the same conditions |
| T3512 absent, nothing stored | none | stop; the 54-minute constructor default is not used |
| T3512 present and deactivated | none | stop; a prior value is not restored |
| T3512 present with zero/reserved value | none | treat as deactivated and log the invalid value |

`T3512` is stopped on CM-IDLE → CM-CONNECTED, on entering
`5GMM-DEREGISTERED`/`5GMM-NULL`, and when a deactivated IE arrives. A failed
registration does not restart it: the T3511/T3502/T3346 path owns the retry.

On expiry in CM-IDLE the UE sends exactly one
`PERIODIC_REGISTRATION_UPDATING` request. The request includes PDU Session
Status and omits MM Capability. The Accept refreshes the registration context
and the next interval follows the same present/absent/deactivated rules.

## Mobility Registration Update

`NasMm::handleActiveCellChange` and the MM-cycle TAI check use the production
RRC-to-NAS `ACTIVE_CELL_CHANGED` event. A duplicate notification for the same
TAI is ignored. A serving TAI outside the registered TAI list schedules one
`MOBILITY_REGISTRATION_UPDATING` request; a TAI inside the list only refreshes
the last visited registered TAI.

The request carries the last visited registered TAI, PDU Session Status, MM
Capability, the current GUTI and the requested NSSAI. A mobility Accept
replaces the TAI list when present, keeps the old list when absent, resolves
the last visited TAI against the new list, applies Equivalent PLMN and Service
Area IEs, and sends Registration Complete only when a GUTI or another
acknowledgement condition requires it.

## KSI, COUNT and protection

`sendMobilityRegistration()` assigns `nasKeySetIdentifier` from the current
NAS security context. A protected request therefore carries the context's
ngKSI and TSC, never the default `7`. Tests independently decode the outer
integrity-protected header, verify the MAC, decrypt the NAS container and
check the ngKSI, registration type and PDU Session Status.

The Uplink NAS COUNT advances once per protected request. The CM-IDLE request
is integrity protected without ciphering at the outer layer and carries the
complete protected Registration Request in the NAS container, matching the
Service Request construction. `rlsBearerAware` stages the K_gNB before RRC
setup; the peer derives the same value from the verified COUNT.

## Retry, backoff and duplicates

- T3510 is stopped on Accept or Reject and on the abnormal-failure path.
- T3511 expiry retries the update; while it runs, TAI changes and T3512 expiry
  are deferred.
- T3502 after five failed attempts blocks further updates until it expires.
- T3346 congestion backoff blocks updates in CM-IDLE unless high priority or
  emergency applies; the deferred mobility cause survives the backoff.
- A trigger that arrives while T3510, T3511, T3502 or T3346 is active is
  recorded once and resumed by the relevant expiry. No second active
  Registration Update transaction is created.
- A duplicate cell-change notification for the same TAI is ignored, including
  while a registration procedure is running.

## Reject handling

Congestion uses the network T3346 when the Reject is protected and a bounded
default otherwise, sets `5U2 NOT UPDATED` and keeps the registered context.
Permanent and area causes follow the existing cause-specific transitions:
TA/PLMN restrictions update forbidden lists and service area, identity and
security failures clear the affected registration and security state, and an
implicitly deregistered UE returns to `5GMM-DEREGISTERED`. The task does not
collapse these causes into one path.

## Test coverage

Unit cases (Release, ASan/UBSan and coverage builds):

```text
--test-case="ue/nas/mm/registration:*"
```

They cover the valid/absent/deactivated T3512 lifecycle, connected-mode stop,
the periodic wire format and ngKSI, COUNT continuity, in-list and out-of-list
mobility, TAI-list refresh, Registration Complete on a new GUTI, T3511/T3502
and T3346 backoff, duplicate suppression and the five-bit timer codec.

The production fixture runs real `nr-gnb`, `nr-ue`, Profile 2, protected
DRB12/AM12, real TUN and the simulated AMF/UPF in fresh namespaces:

```text
registration-periodic   3/3
registration-mobility   3/3
registration-in-list    1/1
```

`registration-mobility` and `registration-in-list` move the serving TAI through
the production RRC-to-NAS event with `nr-cli simulate-cell-change 2`. The
command is enabled only by `RANWEAVE_NR_FIXTURE_CELL_CHANGE=1`; the RRC cell
selection applies that fixture TAC after SIB1 so the new access keeps the
simulated serving TAI. The peer checks the protected request, exact ngKSI,
COUNT, PDU Session Status, TAI list refresh, one initial registration and one
PDU session, then verifies no TUN leaks.

Determinism notes from the fixture hardening:

- `simulateServingCellChange` keeps the existing, already-known serving
  `cellId` and only changes the TAC. UAC (`UeRrcTask::performUac`) bars access
  whenever `currentCell.cellId` is absent from `m_cellDesc`; an earlier version
  bumped the cellId to an unknown value, so the mobility update was barred until
  `performCellSelection` re-selected the real cell — a delay driven by the
  cell-selection timer that became a load-dependent race under the coverage
  build. The TAI change itself is detected by `NasMm::performMmCycle`, so the
  cellId bump was unnecessary.
- The harness waits for the UE's own completion line (for example
  `Mobility Registration is successful`) instead of sampling the UE log once
  right after the peer confirms; the UE processes the accept asynchronously, so
  a one-shot read raced the accept delivery.

## Not covered

RRC_INACTIVE/Resume/Reestablishment, N2/Xn handover, inter-system change,
connected-mode NR mobility, non-3GPP registration and real shared-core
Registration Update triggers are outside this record. A real-core trigger
requires separate explicit authorization; isolated results are not real-core
interoperability.
