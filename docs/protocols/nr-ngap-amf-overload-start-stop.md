# NR gNB — AMF Overload Start/Stop and cause-aware RRC admission recovery

Status: `ACCEPTED_IN_ISOLATED_MULTIPROCESS` for one current READY AMF sending an AMF-wide action-only
`OVERLOAD START`/`OVERLOAD STOP` on non-UE stream 0, ordinary reject-signalling RRC admission for a new UE, and
genuine UE waitTime/T302 plus NAS retry recovery. The four AMF-wide action/cause mappings and unsupported-shape
handling are verified at the deterministic component level; the real isolated scenario covers reject-signalling only.

## Standard semantics (TS 38.413 V18.4.0 §§8.7.7–8.7.8/§§9.2.6.14–9.2.6.15/§§9.3.1.104–9.3.1.106)

`OverloadStart` (procedure 22, initiating message, criticality ignore) and `OverloadStop` (procedure 23, initiating
message, criticality reject) are AMF-to-NG-RAN one-way non-UE-associated procedures. They are received on the current
SCTP association's non-UE signalling stream 0, belong to that READY attempt, and have **no procedure-specific success
response or ACK**. `OverloadStart` carries `AMFOverloadResponse` (`overloadAction`), optional
`AMFTrafficLoadReductionIndication` percentage and optional `OverloadStartNSSAIList`. A later valid `OverloadStart`
replaces earlier overload information for that AMF; a valid `OverloadStop` clears the current policy.

This stage implements only the AMF-wide action-only shapes with **neither** a traffic-load-reduction percentage
**nor** an NSSAI list:

| Action (vendored ASN.1 symbol) | Rejected NR RRC establishment causes | Causes still eligible |
|---|---|---|
| `reject_non_emergency_mo_dt` | `mo-Data`, `mo-SMS`, `mo-VoiceCall`, `mo-VideoCall` | Recognized causes not indicated (including `emergency`, `mt-Access`, `mo-Signalling`, priority) |
| `reject_rrc_cr_signalling` | `mo-Data`, `mo-SMS`, `mo-Signalling`, `mo-VoiceCall`, `mo-VideoCall` | Recognized causes not indicated (including `emergency`, `mt-Access`, priority) |
| `permit_emergency_sessions_and_mobile_terminated_services_only` | Every recognized cause other than `emergency` and `mt-Access` | `emergency`, `mt-Access` |
| `permit_high_priority_sessions_and_mobile_terminated_services_only` | Every recognized cause other than high-priority and `mt-Access` | `highPriorityAccess`, `mps-PriorityAccess`, `mcs-PriorityAccess`, `mt-Access` |

`IsRecognizedEstablishmentCause` and `EvaluateOverloadAdmission` in `src/nr/gnb/overload.hpp` implement the exact
vendored enum values. Unspecified, reserved, spare or out-of-range causes are not recognized and therefore remain
eligible; there is no arbitrary privileged/blocked mapping and no blanket reject-all. A missing/unknown action, any
percentage indication, any slice list, or a mixed shape is accepted as an explicit **unsupported** current policy:
it supersedes any earlier supported action, does not enforce rejection, and never retains stale policy fields.
Percentage-based control, slice-specific overload, general multi-AMF load sharing/failover, real emergency/SMS/voice/
priority services and general UAC are out of scope.

## Current-owner policy, replacement and lifecycle

`NgapAmfContext::overloadInfo` (`src/nr/gnb/types.hpp`) is immutable policy state owned only by the NGAP task FIFO:
current owner `ctxId`, attempt `generation`, action/status, support kind, presence flags and policy revision.
`NgapTask::receiveOverloadStart` / `receiveOverloadStop` (`src/nr/gnb/ngap/interface.cpp`) reject non-zero stream,
zero/stale generation and non-`CONNECTED` or non-`ngapReady` AMFs before changing state. Every accepted Start takes
a fresh monotonic revision, replaces the whole record and publishes a snapshot; there is no ACK send. Stop is
idempotent when no policy is active (no revision bump), otherwise clears only that owner and publishes, again with
no ACK. Association shutdown, new connect attempts, attempt retirement and fresh NG Setup clear the policy so a new
attempt never inherits overload state. Existing Full Reset admission freeze and cell-barred restrictions remain
independent.

Only a single READY (`CONNECTED && ngapReady && generation != 0`) AMF with a supported policy produces an enforcing
immutable `OverloadAdmissionPolicy` snapshot published to RRC through
`NmGnbNgapToRrc::AMF_OVERLOAD_POLICY`. Unsupported policy, no policy, or multiple READY AMFs publish a non-enforcing
snapshot with an explicit reason; no general multi-AMF behavior is claimed. The RRC task only stores this
revisioned snapshot (`GnbRrcTask::applyOverloadPolicy`) and ignores stale revisions; it never reads mutable NGAP
containers and never blocks the NGAP task.

## Early RRC admission and phase-correct cleanup

RRC admission is evaluated in the RRC task FIFO after decoding the actual `RRCSetupRequest` establishment cause and
**before** `createUe()`/RRCSetup/SRB creation (`src/nr/gnb/rrc/connection.cpp`). A rejected request receives one
lawful DL-CCCH `RRCReject` with optional `waitTime = 5` seconds (`kOverloadRejectWaitTimeSeconds`, TS 38.331
V18.1.0 §6.2.2 range 1..16) and leaves no UE/NGAP/GTP context, SRB or UE index. The FIFO order is the linearization
point: a Start before the request decision applies, while a queued later Start cannot retroactively reject an
already-issued RRCSetup. The existing cell-barred reject retains its no-`waitTime` behavior; SRB0/bearer framing and
the Full Reset guard are unchanged.

At the later `InitialUEMessage` send boundary, `NgapTask::handleInitialNasTransport` (`src/nr/gnb/ngap/nas.cpp`)
selects the AMF first, revalidates READY state and the exact current owner/generation overload snapshot, and only
then allocates an NGAP UE context/RAN ID and sends. If this pre-`InitialUEMessage` guard rejects, no context, NGAP
index or `InitialUEMessage` is created; RRC is told to perform a phase-correct DL-DCCH `RRCRelease` cleanup bound to
that UE/radio epoch rather than a retrospective DL-CCCH Reject or a silent NAS drop. A Start queued after an already
sent `InitialUEMessage` is honestly outside this boundary.

## UE waitTime, T302 and normal recovery

The production UE RRC task decodes `RRCReject`'s optional `waitTime` (`1..16`) in
`UeRrcTask::receiveRrcReject`, reports the existing establishment failure to NAS, and arms a monotonic T302 timer
(`startWithInterval`, `RrcTimers::t302`). While T302 runs, a new establishment request is blocked and logged without
forcing a retry; real expiry is accepted only through `performTick`, ignoring stale old timers, and logs access
eligibility. Local release, connection completion and shutdown stop/cancel the gate. Normal NAS T3511 retry
backoff is preserved; a gNB Stop does not clear the UE's T302, so recovery happens only after both UE eligibility
and the real upper-layer retry become due. Rejects without `waitTime` remain compatible and do not arm T302.

## Evidence and limits

- Component coverage:
  `./cmake-build-release/nr-tests --no-version --test-case="nr/gnb/ngap: overload*,nr/gnb/rrc: overload*,nr/ue/rrc: T302*,nr/ue/rrc: RRCReject*"`
  covers real NGAP wire/dispatch, replacement/idempotence/no-ACK ownership and lifecycle, the complete four-action
  cause matrix and unsupported shapes, the early RRC reject/cleanup/FIFO boundary, selector/pre-send ordering, and
  UE T302 arm/expiry/stale/teardown plus existing no-waitTime compatibility.
- Independent wire verification: `tools/nr_partial_reset_aper_pycrate.py --verify-gnb-overload --start-hex ... --stop-hex ...`
  decodes the actual synthetic-AMF `OverloadStart`/`OverloadStop` bytes with Pycrate (procedures 22/23, action,
  absent reduction/NSSAI, empty Stop, no ACK expectation); `--decode-rrc-setup-request` and `--decode-rrc-reject`
  independently check B's actual `mo-Signalling` request and `waitTime = 5` rejection.
- Isolated multiprocess: `tools/nr-deterministic-integration.py --full-bearer --scenario overload-start-stop` runs
  production `nr-gnb`/`nr-ue`, one READY association/NG Setup, real TUN, synthetic AMF/UPF and per-UE relay/oracle.
  A keeps its original bearer/AS key/PDU/DRB/PSI/QFI/TEIDs and sampled protected UL/DL before/during/after; B's
  actual RRC request is rejected early, its T302 expires, its normal NAS retry succeeds only after Stop, and fresh
  protected UL/DL follows. `overload-no-start-control` runs the same ordinary A/B access without overload, and the
  prior `gnb-partial-reset` representative confirms shared regressions.

Actual isolated multi-process evidence is local and ignored under
`reports/evidence/nr-ngap-amf-overload-start-stop/`; raw logs and hashes are not committed. Synthetic protected
samples prove sampled preservation in this controlled interval, not permanent zero interruption or performance.
Real core qualification is `REAL_CORE=NOT_RUN / OUT_OF_SCOPE`; RRC_INACTIVE/Resume, handover, percentage/slice
overload and general multi-AMF behavior are not implemented.