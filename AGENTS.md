# AGENTS.md

Development and safety requirements. Rules state what a change must not
weaken; paths, symbols, constants, log strings, flags and test filters are
normative and exact.

## Layout, build and test

`src/apps/` (`nr-gnb`, `nr-ue`, `nr-cli`, `lte-enb`, `lte-ue`), `src/nr/`,
`src/lte/`, RAT-neutral `src/platform/` (`ip/`,`qos/`,`tun/`), `src/asn/`,
`src/lib/`, `src/utils/`, `src/ext/`, `test/` (doctest via `ctest`), `config/`
(`*.local.yaml` private, git-ignored), `docs/` plus `docs/history/`, `tools/`,
`.github/workflows/test.yml`. RAT ownership: `docs/architecture/source-tree.md`;
LTE/NR keep separate implementations.

`make build` (Release; clears `build/`, reconfigures `cmake-build-release`,
copies binaries); `make test` (Release tests + ctest). Binary
`cmake-build-release/nr-tests`; filters like
`./cmake-build-release/nr-tests --no-version --test-case="lte/paging/wait:*"`.
CI is the bar: every job on the exact pushed commit (GCC, Clang, ASan+UBSan,
coverage, privileged TUN, multi-process production UE). Locally: Release per
compiler; Debug `-DRANWEAVE_SANITIZE=address,undefined`; Debug
`-DRANWEAVE_COVERAGE=ON`; privileged under `unshare --net` with
`RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`. Options `RANWEAVE_SANITIZE`,
`RANWEAVE_COVERAGE`; legacy aliases removed. A `doctest::skip()` has no `ctest`
entry; the privileged job runs `nr-tests --no-skip --test-case="<exact
title>"` as root in a private netns with real `/dev/net/tun`, one invocation
per case with its own log and execution/completion sentinels; missing
sentinels = failure whatever the exit code.

## Acceptance and testing

- Isolated acceptance is mandatory for protocol/bearer/user-plane changes;
production interoperability also needs bounded regression against the
deployed EPC/5GC via actual production simulator entrypoints. Synthetic peers
satisfy the isolated gate; historical live evidence cannot qualify a changed
implementation. Scope to the production diff; shared infrastructure needs
live smoke in both RATs. Also verify registration/security, addresses, real
bidirectional TUN traffic, feature behavior, protocol release and cleanup;
use simulated Uu with LTE PDCP/RLC and NR Profile 2 with required/performed
UP protection. All hosted CI jobs must pass on the final exact SHA and never
depend on private cores. An incomplete/blocked live gate keeps acceptance
open.
- Standing owner scope: routine bounded attach/registration, sessions, probes,
release and cleanup with verified designated subscribers and existing
profiles. Shared NF changes, subscriber writes, dedicated policy/charging,
real phone actions, shared network changes and performance/scale campaigns
need separate explicit authorization. Check headroom/co-tenant health; keep
live evidence private. See `docs/operations/dual-rat-real-core-acceptance.md`.
- Never assert on a `LogCapture` while capturing; record, `finish()`, assert.
A production-run test uses that run's clean shutdown; failure-path exits
print no statistics block. No hand-built success that skips the transition.
Paging: a valid S1AP Paging PDU goes through the eNB's real S1AP dispatcher
on non-UE-associated SCTP stream zero; each UE matches its own S-TMSI; never
inject `PAGING_INDICATION`. Restoration proof is independent user-plane
traffic on **every** claimed bearer (default plus dedicated, using its TEID);
control-plane-only or socket-pair loopback is not proof. Wait for a fake
peer's synchronised event, not the "sent" line.

## NR

- gNB GTP owns each UE/PSI, downlink TEID and reverse UE/PSI indexes; release
clears both AMBR buckets and both indexes; duplicate PSI/TEID preserves the
resource. AMBR is bits/s; the 1 s allowance is separate from burst; legacy
uses the first flow, Profile 2 the authenticated SDAP QFI.
- NAS slice selection may remove only Requested NSSAI from a plain
Registration Request; preserve other bytes incl. the security capability form;
protected NAS untouched. Fixture: SCTP N2, UDP RLS/N3, real IPv4 TUN in a fresh
netns per run; synthetic credentials; require registration, both sessions,
exact UL/DL payloads, old-TEID drops and cleanup; coverage 3 runs.
- Single-AMF NG Setup lifecycle: `ctxId` (configured owner), decoded
  `associationId` (observational) and immutable `generation` (attempt token) stay
  distinct. Each Setup/reconnect arm is uniquely identified and consumed once;
  only a current-generation response while `WAITING_NG_SETUP` becomes READY once;
  silent timeout, decoded Failure and association loss retire the attempt's
  transport before one bounded retry; a non-blocking connect is cancellable and a
  stop while CONNECTING/WAITING does not wait out the budget or a hard kill.
  Connect 3 s / Setup 5 s / stop bounded; sync getaddrinfo is out of the hard
  stop bound for hostname peers. See
  `docs/protocols/nr-gnb-amf-ng-setup-lifecycle.md`; cases `nr/gnb/ngap:*`,
  `nr/gnb/sctp:*`, harness `tools/nr-ngsetup-lifecycle-acceptance.py`.
- AMF-initiated partial NG Reset: `NGReset` with `ResetType=partOfNG-Interface`
  on non-UE stream 0 is handled only on a current, ready association. Resolution
  is read-only and association-scoped (`resolveUe`, accept only `Found` — never
  bind or send per-UE Error Indication); on-wire echo (ordered, ID presence+value,
  unknown included) is kept separate from the actual targets. Each target runs a
  reset-owned RRC+GTP cleanup under a distinct transaction that freezes the old
  UE's pendingData/Context/UeRate; an in-progress normal release is adopted and a
  release command for a reset-owned UE is ignored (no second cleanup, no
  `UEContextReleaseComplete`); the ACK is bound to the receiving attempt generation
  (dropped if retired; original generation through the SCTP send guard;
  `clearResetStateForAmf` on shutdown) and is sent once every matched target's NG
  resources and UE NGAP IDs are removed (radio cleanup is not an ACK gate). A Full
  (nG-Interface / reset-all) reset selects the implicit set of ALL UEs owned by the
  receiving AMF/attempt (a snapshot; never another AMF or a newly admitted UE), reuses
  the same reset-owned cleanup/freeze, and returns a Full `NGResetAcknowledge` with NO
  Partial target list; only a Full successfulOutcome is used. Standard APER per ITU-T X.691
  §11.9.3: `SIZE(1..65536)` is kept; because ub=65536 is not < 64K its length uses
  the general length determinant. asn1c 0.9.29 decodes `range=65536` as NSNNWN
  (2-octet) while its encoder already emits the (standard) general determinant, so
  `ngap_partial_reset_aper_length_fix()` clears this one type's PER size-constraint
  mapping at process start (before inbound decode) to restore the standard branch on
  both directions. See `docs/protocols/nr-ngap-amf-initiated-partial-reset.md` and
  the independent Pycrate reference `tools/nr_partial_reset_aper_pycrate.py`; cases
  `nr/gnb/ngap:*reset*`,`*APER-1*`. Real dual-UE multiprocess partial reset is
  verified in isolation (positive 3/3 + no-Reset control 3/3, full-bearer): A's
  NGAP/GTP/RRC resources cleaned, ACK owner-correct, A re-accesses and exchanges
  bidirectional UL/DL, B keeps its original DRB/PSI/QFI/UL-DL TEID before/after with
  independent protection decrypt and no rebuild. A Full (nG-Interface / reset-all)
  reset is verified in isolation (positive 3/3 + no-Reset control 1/1, full-bearer):
  both UEs' NGAP/GTP/RRC retired, Full ACK without list, both re-access with
  bidirectional UL/DL and independent per-lifecycle protection decrypt (relay-stamped
  capture generation), no rebuild. See `docs/protocols/nr-ngap-amf-initiated-full-reset.md`.
- gNB-initiated Full NG Reset (nG-Interface/reset-all): explicit, opt-in local management
  only (`nr-cli gnb-full-reset <amf-id>` / `gnb-reset-status <amf-id>`, routed as an
  `NmGnbNgapMgmt` event to the NGAP task FIFO — never under the pause path, never a
  network request). The NGAP task rejects unknown / non-READY / second-op /
  inbound-in-progress (no wire send, no cleanup), snapshots the immutable AMF owner +
  attempt `generation` + old UEs, sends a legal `Cause=radioNetwork/release-due-to-ngran-
  generated-reason` + `ResetType=nG-Interface/reset-all` on non-UE stream 0 through
  `sendNgapNonUeAttempt(generation)`, and freezes/retires old contexts via
  `beginResetCleanup(..., outboundToken)` (no gNB-side ACK). One operation per transport
  attempt (terminal guard until the attempt retires; the local token is never a wire id).
  `receiveNgResetAcknowledge` (successfulOutcome procedure 20) accepts a Full ACK only when
  the connection-list IE is strictly absent (present-empty and present non-empty rejected)
  on the current WAITING attempt; completion needs the wire ACK **and** every old target's
  NGAP/GTP **and** RRC retirement. Full and Partial share one per-attempt quota via
  `GnbResetOp`/`m_gnbReset`. A 5 s generation-bound deadline → terminal `UNCONFIRMED`
  (no auto-resend, admission frozen); admission is frozen while WAITING/UNCONFIRMED and
  reopened on COMPLETED (failure needs a new attempt); a crossed inbound reset terminates
  it without false success; `clearGnbResetForAmf` retires it on shutdown. Independent
  Pycrate `--decode-request`/`--decode-ack-presence`/`--verify-gnb-full` verify the real gNB
  request + Full ACK. Historical isolation positive 3/3 + current shared-path representative
  1/1 (the gNB management entry sends, the synthetic AMF resource table retires its UE NGAP
  IDs before ACK, both UEs re-access with per-lifecycle protection decrypt; no-Reset control
  1/1; AMF-initiated Full representative 1/1). Cases `nr/gnb/ngap:*GNB-RESET*`; see
  `docs/protocols/nr-ngap-gnb-initiated-full-reset.md`.
- gNB-initiated Partial NG Reset (`partOfNG-Interface`): explicit local management only
  (`nr-cli gnb-partial-reset <amf-id> <ran-ue-ngap-id> <amf-ue-ngap-id>`;
  `gnb-reset-status <amf-id>`), routed to the NGAP task FIFO; existing local IPC has no
  independent auth and no new network surface. Exact current-attempt dual-ID selection on a
  READY AMF (no fallback to Full; rejects ambiguous/zero-epoch/already-owned/invalid IDs,
  non-READY/inbound-in-progress and any second Full/Partial on the same attempt). Sends
  legal `Cause + partOfNG-Interface` ordered list on non-UE stream 0, freezes only the
  selected owner/ctx/epoch, and settles outbound cleanup by `ueId+amf+generation+token+epoch`
  without touching inbound `m_resetWaiters`; strict ordered ACK (presence+value per index),
  wire ACK **and** local NGAP/GTP/RRC retirement before recovery-ready, 5 s terminal
  `UNCONFIRMED`, no admission freeze for Partial. Synthetic-AMF actual resource table
  retires only the selected UE before ACK and preserves the other UE's map; real isolated
  positive 1/1 + no-Reset control 1/1 + gNB Full representative 1/1 on one NG Setup with
  per-lifecycle protected UL/DL binding and `B_DURING_WINDOW`; independent Pycrate
  `--verify-gnb-partial`/`--verify-gnb-full`. Cases `nr/gnb/ngap:*GNB-PARTIAL*` plus reused
  FULL/GNB-RESET/release regressions; see
  `docs/protocols/nr-ngap-gnb-initiated-partial-reset.md`.
- `nr-rlc` is NR-only; production keeps raw IPv4 profiles 0/1 and AM12 for DRB
profile 2; CMake keeps it out of `nr-cli`/LTE-only closure. TS 38.322
V18.2.0: TM no SN, UM 6/12, AM 12/18; reserved bits zero on TX, ignored on
RX. No ACK over a missing SN; AM feedback only for submitted data; UM/AM
discard only untransmitted SDUs; protect window/byte ranges/charges/timers;
callers use `tryReceiveSdu`, writable grants, monotonic deadlines and
generation fencing. Run `--test-case="lib/rlc/*"`.
- `nr-pdcp`/`nr-security`: TS 38.323 V18.4.0 SRB12/DRB12/DRB18; SRB no D/C,
4-octet MAC-I; DRB D/C=0 unsupported; TS 33.501 V18.8.0 NEA2/NIA2; BEARER =
RB − 1; only K_gNB crosses UE NAS→RRC. One sealed PDU/COUNT survives retries;
reject exhaustion; failures/duplicates/stale traffic cannot update receive
state; generation fencing; no same-key COUNT reset. `rlsBearerAware` uses SRB0
TM and SRB1 PDCP12/AM12; an RLS TX ACK is never RLC STATUS; SMC/Complete are
NIA2 and unciphered. `--test-case="nr/security/*,nr/pdcp/*"`.
- `rlsFullBearer`: profile 2 keeps the SRB format, uses explicit
DRB/LCID/epoch/generation, refuses raw RLS DATA, keeps `nr-sdap` outside LTE
and `nr-cli`. Bounded IPv4/IPv6/IPv4v6, one default plus at most one extra
non-GBR QFI on one DRB/session, PDCP12/AM12/NEA2/NIA2; resolve PSI/QFI from
authenticated NAS/NGAP and protected RRC; never reuse a DRB identity under
one AS key or treat an RLS ACK as RLC STATUS. The SDAP octet stays clear and
in the integrity input; cipher only IP+MAC-I; keys stay in RRC/PDCP. Matching
RRC completion and a confirmed GTP batch precede NGAP success; release clears
bearer/NAS/TUN/TEID indexes/limiters. Harness: three private-namespace runs,
exact TUN/N3 traffic, independent OpenSSL verification, cleanup.
- QoS: `qos-platform` stays RAT-neutral; charge each inner IP byte once after
identity/extent validation; retransmissions do not debit; monotonic updates
settle the previous policy and clamp credit; finite zero/absent/unlimited
stay distinct. LTE eNB scopes UE-AMBR to non-GBR and MBR to valid GBR; the UE
applies APN-AMBR to uplink non-GBR. NR GTP owns UE-AMBR and the simulated
Session-AMBR guard; a rate-only NGAP change preserves DRB/QFI/COUNT/TUN.
- Modification: LTE E-RAB Modify and protected NAS are separate; NR uses PTI 0
and keeps the added QFI on the existing DRB/LCID/generation. See
`docs/operations/nr-deterministic-integration-testing.md`.
- IPv6: `ip-platform` stays RAT-neutral; preserve extent validation, bounded
extension traversal and opaque fragments; keep requested/negotiated type
distinct. IPv6/IPv4v6 use LTE simulated Uu or NR profile 2; raw profiles keep
IPv4; preserve protection/generation/EBI-or-PSI/QFI/GTP-U peer/TEID. Configure
the NAS IID on the owned TUN; an in-band RA establishes the /64; keep
per-interface ownership and host sysctls. An IPv4v6 session owns both addresses
and one TUN.
- Real NR Open5GS: network/database mutations need separate owner
authorization; prefer test-owned namespaces and one synthetic subscriber.
Preserve the 512 MiB MemAvailable floor and verify PID/time/namespace before
cleanup. Validate the setup batch before spending DRB IDs 1–29; require
N2/N3/N4/N6 evidence with both `required`/`performed`. See
`docs/operations/nr-open5gs-interoperability.md`.
- CM-IDLE: UE Context Release releases access only. Keep 5GMM REGISTERED, the
PDU session's PSI/address/QoS/TUN and NAS security; clear DRB bindings, AS
keys, SRB and radio epoch. A CM-IDLE Service Request is integrity protected
without ciphering; derive a fresh K_gNB from K_AMF and its uplink NAS COUNT and
stage it across RRC setup. Accept a restored DRB only for an ACTIVE session
with matching default/additional QFI and no new NAS Accept; a new epoch permits
a fresh PDCP COUNT, never a same-key reset. T3517 expiry or Service Reject must
not fabricate restoration or delete the session. CI keeps the blocking idle
Release job. See `docs/protocols/nr-cm-idle-service-restoration.md`; real-core
triggers are authorization-gated.
- AMF overload: TS 38.413 OverloadStart/Stop are one-way non-UE stream-0
messages for the current READY attempt, with no NGAP ACK. Only a single READY
AMF with an action-only AMF-wide Start (no traffic-load-reduction percentage,
no NSSAI list) enforces `EvaluateOverloadAdmission` in `src/nr/gnb/overload.hpp`;
unsupported/missing/unknown shapes supersede stale policy without reject-all,
and unrecognized causes stay eligible. Every accepted Start/Stop publishes an
immutable revisioned `OverloadAdmissionPolicy` to the RRC FIFO; Stop is
idempotent per owner and retirement/fresh NG Setup clears it. RRC rejects
eligible new requests before `createUe()` with lawful DL-CCCH RRCReject and
`waitTime=5`; `handleInitialNasTransport` revalidates before allocating NGAP
context and uses phase-correct DL-DCCH release, never late RRCReject or orphan
state. UE RRC consumes `waitTime` via monotonic T302 (stale timers cannot
affect a later arm) and preserves normal NAS retry. Cases `nr/gnb/ngap: overload*`,
`nr/gnb/rrc: overload*`, `nr/ue/rrc: T302*`/`RRCReject*`; isolated scenarios
`overload-start-stop`/`overload-no-start-control`; see
`docs/protocols/nr-ngap-amf-overload-start-stop.md` (one-AMF ordinary
reject-signalling isolated; other actions component-only; no percentage,
slice, multi-AMF/failover, emergency-service or real-core claim).
- AMF configuration update: TS 38.413 procedure 0 is accepted only for the
current READY CONNECTED non-UE stream-0 generation. `stageAmfConfigurationUpdate`
validates/stages supported AMF Name/Extended AMF Name, Relative AMFCapacity,
ServedGUAMIList and PLMNSupportList into owned values without live mutation
(omitted fields retained, supplied lists wholly replaced, exact PLMN/backup/
SST/SD presence preserved); metadata-only ACK has neither TNL result-list IE
(present empty is invalid). `prepareNgapNonUeAttempt`/`publishAmfConfigUpdate`
validate/encode before commit+generation-bound enqueue and roll back on queue
rejection; unsupported TNL Add/Remove/Update yields a lawful Failure
`transport/unspecified` with no metadata/TNL change. Readback is the real
`amf-info`; actual selection uses only Set/Pointer and SST with connected-AMF
fallback (no PLMN/SD/capacity weighting). Cases `nr/gnb/ngap: AMF configuration*`;
Pycrate `--verify-amf-config`; isolated scenarios
`amf-config-update`/`amf-config-update-control` plus prior `overload-start-stop`
representative; see `docs/protocols/nr-ngap-amf-configuration-update.md` (one
READY AMF/association; no actual TNL, multi-AMF, real-core or continuous
zero-interruption claim).

## GTP-U receive path

`S1uEndpoint::handleDatagram` is a safety boundary.

- `gtpu::Decode` accepts only Echo Request (1), Echo Response (2), End Marker
(254), G-PDU (255). Dispatch: Echo → `handleEchoRequest`, End Marker →
`handleEndMarker`, **only** G-PDU → `handleGPdu`; only a G-PDU reaches the UE
link/counters.
- An End Marker names the TEID whose stream ends; it releases nothing, changes
no generation and starts no procedure, and is recorded only. No eNB path
generates one; the sole producer is the isolated SGW simulator
(`handover_core_path.cpp`) to the old source endpoint. Its S flag must be
clear (TS 29.281 V14.0.0 §5.1); S set is refused at decode.
- TEID rules: G-PDU non-zero TEID, non-empty payload, no IE; End Marker
non-zero TEID and only well-formed Private Extensions; Echo zero TEID. A
Private Extension is Type `0xFF`, **16-bit** Length, **16-bit** Extension
Identifier and value (TS 29.281 figure 8.6-1); `Length >= 2`, element size
`3 + Length`; the identifier is an IANA PEN, never interpreted; `FF 02 AA BB`
is truncated.
- Active (`UeRegistry::m_byLocalTeid`), retired (`RetiredTeidLedger`) or
unknown. Releases use `UeRegistry::retireLocalTeid`; only rollback of an
establishment that bound nothing uses `unbindLocalTeid`. `allocateLocalTeid`
reserves and `bindLocalTeid` accepts only reserved values; monotonic, never
reissues, fails closed with `TeidExhausted`, refuses zero/live/still-retired;
no revival withdraws a record; aged-out IDs stay unusable.
- An unresolved TEID drops the G-PDU. `retiredTeidDrops`
is a **process-lifetime endpoint-level** shared-S1-U counter; it appears as
`retired-total=N` and `drops(retired-teid)=N` on the shared shutdown line.
Unknown/malformed/evicted-tombstone/unexpected-peer stay distinguishable;
append to the fixed prefixes, never rewrite them; a cumulative value is **not**
proof of real delivery. Peer identity is validated per bearer against
`sgwAddress:2152` first. Detail:
`docs/user-plane/gtpu-end-marker-retired-tunnel-lifecycle.md`; cases
`test/lte/gtpu_end_marker.cpp`
(`--test-case="lte/gtpu/*,lte/enb/retired-teid*"`).

## Dedicated bearer restoration

Identities come from signalling (no assumed EBI 5/6; no roles from QCI/E-RAB
order). The bearer keeps EBI, linked default EBI, QoS, EPS session identity and
a **non-empty TFT**; uplink selection matches the TFT. Default readiness comes
first; `BearerRuntime::restoreAccess` stays TUN-gated. The radio answer form
comes from `MobilityContext::accessBootstrap` (**confirmed** ownership), never
`accessGeneration`; a bearerless TAU leaves the declaration outstanding. Local
S1-U TEIDs are a fresh pair; old G-PDUs and End Markers reach/change nothing.
Multi-round restorations must not re-Attach; the first at an unconfirmed cell
declares the retained inventory, later ones use the compact Service Request.

NAS EPS QoS (TS 24.301 §9.9.4.3) carries QCI/bitrates and **no ARP**; ARP stays
in S1AP E-RAB Level QoS (TS 36.413 §9.2.1.15). GBR/MBR belong to GBR QoS
Information (TS 36.413 §9.2.1.18) and only to GBR bearers; never fabricate GBR
for non-GBR QCI. For one EBI, NAS and S1AP name the **same QCI**.

## Handover

Handler `src/lte/enb/handover_admission.{hpp,cpp}` over
`src/lte/enb/codec.{hpp,cpp}`; `handover_preparation`,
`handover_orchestration`, `handover_core_path`, `handover_source_release`,
`handover_live_ingress` (`.{hpp,cpp}`). Record:
`docs/protocols/lte-s1-connected-handover.md`.

- S1-based only: Required, Request, Request Acknowledge, Command, Notify,
Preparation Failure, Failure; a Path Switch Request is X2-based and never
stands in for Notify or the MME path update. Moving Notification to *reject*
or Preparation to *ignore* is a wire change.
- Opaque containers are byte-preserved, never parsed, and authorize no field;
empty/past `MaxTransparentContainerSize` is refused whole. NH/`nextHop*` come
from signalling, never fabricated/logged; a missing `UESecurityCapabilities`
is refused. `HandoverType` is `intralte` only; inter-RAT and a secondary
container are refused. Only Required names a target; `CheckNamedTarget` checks
it; PLMNs must agree.
- Admission allocates nothing; only `BuildHandoverRequestAcknowledge` with
`CommittedTransport` acknowledges, all-or-nothing. `CommitHandoverResources`
uses `allocateLocalTeid`/`bindLocalTeid`; a partial commit is never success.
`allocateProvisional` contexts have `radioUeId == 0` and are unindexed;
prepared bearers are inactive (`bearerInactiveDrops`). Rollback retires bound
TEIDs via `unbindLocalTeid`; reserved-only TEIDs lose the reservation;
incomplete rollback is `CLEANUP_FAILED` with `outstandingTeids`. Preparation
touches the target only; `TARGET_PREPARED` is not a handover.
- Promotion requires `acceptArrival` driven by a handover frame through
`EnbMultiplexer::handleRadioFrame`; no decoded message, acknowledgement, UDP
datagram or caller identity substitutes. It moves one entry (same TEIDs and
S1AP IDs) and re-binds prepared bearers; `ownershipTransferred` set,
`entry`/`ownedTeids` cleared; destructor/`releaseOwned`/`expireDue` are
no-ops. `notify()` refuses stale/unreached/incomplete/ambiguous/mismatched
transactions and unready bearers; `notifySent` stays false on failure.
`SourceContext` is caller-supplied and harness-verified. `SIMULATED_HANDOVER_
COMMAND`/`ACCESS` are correlation frames, not credentials/RRC. Cases
`lte/handover/*`; skipped `test/lte/handover_acceptance.cpp` sentinels
`RANWEAVE-PHASE18D-PRIVILEGED-EXECUTED`/`-COMPLETE`.
- The isolated MME relay transports S1AP only; it is not an MME. The state
machine ends at `AWAITING_CORE_PATH_UPDATE`. `BeginIsolatedCorePathUpdate`
validates isolated mode, arrival token, coordination record, a target with an
active bearer set matching admitted E-RABs, and an SGW holding the source
path. `IsolatedSgw` keys by verified EPS session identity and EBI;
`sendDownlink` names a bearer. `CORE_UPDATE_REQUESTED` →
`CORE_UPDATE_COMMITTING` → only a read-back yields `CORE_PATH_UPDATED`; the
SGW refuses a stale expected generation. Publish one complete assignment; a
partial replacement is never a commit. eNB-local TEIDs are not globally
unique, so a destination is the endpoint tuple. Indeterminate stays
`CORE_UPDATE_INDETERMINATE`; reconciliation never re-applies. Release needs a
real UE Context Release Command, the source's record and a confirmed SGW map;
the Cause is corroborating. `releaseS1` is ECM-IDLE; `removeHandoverSource`
retires every bound TEID. `SOURCE_RELEASE_COMMAND_SENT` ≠
`SOURCE_RELEASE_CONFIRMED`; Complete/reconciliation yields
`ISOLATED_HANDOVER_COMPLETE`.
- Live ingress classifies by PDU category and procedure code (Request
initiating 1, Command successful 0, Preparation Failure unsuccessful 0, Cancel
initiating 4) and refuses without mutation, emitting a Handover Failure naming
the MME-UE-S1AP-ID and
`radioNetwork/ho-failure-in-target-EPC-eNB-or-target-system`.
`SOURCE_PROVENANCE_READY`, `RRC_CONTAINER_READY`, `HANDOVER_SECURITY_READY` and
`MME_PATH_UPDATE_OBSERVABLE` are false; `SIM-HOv1` never reaches a real node;
NH is carried, never applied. No live handover is authorized.
- Codec: `src/lte/common/rrc/` UPER, `src/asn/lte-rrc/` generated (never
hand-edited or patched); never cross-encode. Pin TS 36.331 V15.6.0 as
`tools/lte-rrc-15.6.0.asn1`; containers are `HandoverPreparationInformation`/
`HandoverCommand`. `RRC_CODEC_VALID` is not runtime/security/execution
readiness; `WIRE_UNVERIFIED` rises only from `EnbConfig`/`TargetInventory`.
See `docs/protocols/lte-rrc-handover-codec.md`.

## LTE AS security

`src/lte/common/security/` owns TS 33.401 Annex A;
`docs/protocols/lte-as-security-context.md`. `AsSecurityContext` is move-only,
bound to one UE/NAS generation (`CROSS_UE_CONTEXT`, `STALE_NAS_GENERATION`).
`KeNB = KDF(KASME, 0x11, count)` reads the SMC COUNT before `SendProtected`
advances it. NCC labels chain position, not an NH input; behind it is
`STALE_NH`. Handover keys are staged (`Prepare`/`Commit`/`Discard`); failure
never replaces the active KeNB. Nothing is guessed: `negotiated == false` at
start; `DeriveAccessKeys` refuses instead of copying NAS; K_UPint needs UP
integrity (absent); `DeriveTargetKenbStar` needs `TargetRadioConfig` or
`MISSING_TARGET_RADIO_CONFIG`. Refusals are typed; no partial state; secrets
stay in memory (volatile wipe; `Describe()` has no key bytes). Derivation is
not activation.

Initial AS mode (TS 33.401 7.2.4 / TS 36.331 5.3.4;
`docs/protocols/lte-as-security-activation.md`): `SelectAsAlgorithms` takes the
first allowed entry the UE advertises; fail closed, never downgrade (empty
list/bitmap, no intersection, unsupported ID, stale config,
EIA0-without-null-NAS); EEA0/EIA0 protect nothing. SRB: one-octet header, 5-bit
SN, no D/C, 32-bit MAC-I, **ciphered with the data** (TS 36.323 6.2.2). DRB12:
two-octet header, D/C=1, no MAC-I (TS 36.323 6.2.3). MAC-I covers
COUNT||BEARER||DIRECTION||0^26||header||data before ciphering; BEARER = RB − 1
(`RadioBearerIdentity`/`BearerField`). UP integrity is not claimed
(`PDCP_UP_INTEGRITY_READY` false). SMC/Complete are integrity protected and
unciphered; ciphering starts only after Complete verifies; failure changes
nothing. No carrier means `AS_SMC_RUNTIME_READY` and
`AS_INITIAL_SECURITY_ACTIVATION_READY` stay false.

## LTE Uu, TUN and shared boundaries

- Simulated Uu: RRC through RLC (never RRC→UDP→RRC); no hidden
ACK/retransmission/SN/reorder/dedup; RLC TM adds nothing (SDU >1024 refused);
SRB0 has no PDCP; no RRC_CONNECTED without validated SetupComplete; the
association is not a C-RNTI; never duplicate NAS via legacy NAS_UPLINK.
- TUN: RAT-neutral `tun-platform`; both `ue` and `lte-ue-lib` link it;
`lte-ue-lib` never links NR `ue`; namespace ownership is fail-closed (never
claim an existing namespace; delete only one created here and still identical
by device/inode; repeat is a no-op); only `env.cpp` opens `/dev/net/tun` or
issues `TUNSETIFF`.
- Identity: one PLMN/TBCD codec in `lte-identity`; LTE UE includes no eNB
header; `lte-ue-lib` and `lte-enb-lib` never link each other or `ue`; TBCD
rules stay exact. `src/lib/CMakeLists.txt` owns non-overlapping `common-*`/
`nr-*` targets; never `common-lib`/mixed-RAT `GLOB_RECURSE`; the architecture
gate runs every configure and new targets go into `RANWEAVE_COVERAGE`.

## LTE RLC, SRB1, NAS and eNB integration

`lte_am`/`rlc_am`: no NR reuse; modulus 1024 with one `Distance()`; window 512;
duplicates rejected, out-of-order buffered, segmented SDUs reassembled; timers
tick-driven (`maxRetx` fails); SRB1 is a bearer, not a connection.
`lte_am_bearer`: one bearer/socket/association; D/C routes receive; reassembly
merges unseen ranges; reordering expiry never acknowledges past a hole;
impairment is test-owned; evidence from frames.

`rrc_srb1_runtime`: pre-security SetupComplete has no MAC-I/ciphering;
`MapSrb1Configuration` resolves every field; `AmConfig.maxRetx` counts
transmissions; one direction per bearer; `RRC_CONNECTED` only on RLC ACK; one
SetupComplete per context; `dedicatedInfoNAS` stops at the callback.
`enb_rrc_bridge`: NAS opaque; eNB allocates eNB-UE-S1AP-ID and learns
MME-UE-S1AP-ID; KASME stays with UE/MME; capability MSB first; one PDCP entity
per direction; failed completion activates nothing.

Uu endpoint: optional `uu` block; refuse endpoint reuse. `EnbMultiplexer` owns
Uu/`EnbRrcBridge`; transport per UE; one identity authority
(`allocateEnbUeS1apId`); register `CONTEXT_PENDING` before the Initial UE
Message; ICS commits only after AS security is ACTIVE; a duplicate Request is
refused. Initial Context Setup carries message-level and per-E-RAB NAS-PDUs
(IE 26); the message-level one goes over SRB1 only after AS security.

## LTE production UE

- Attach (`docs/user-plane/lte-production-ue-srb1-attach.md`): one NAS
downlink entry (`NAS_DOWNLINK`/`UuNasTransport` feed `handleNasDownlink` via
`deliverNas`); `Run` owns `UuNasTransport` by RAII; Attach Request built once
and sent only when the connection can carry it; every Attach NAS uses `sendNas`
and refusal fails; `PrepareAsSecurity` uses the same KASME/COUNT as SMC. Uu
scope `ATTACH_ONLY`, `ATTACH_DETACH`, `SERVICE_REQUEST`, `PAGING`;
`RANWEAVE_RUN_TWO_PROCESS_ATTACH=1` runs `tools/lte-uu-attach-peer.cpp` and
real `lte-ue`.
- Detach (`...-srb1-detach.md`): `sendNas` (protected ULInformationTransfer on
SRB1; no `enbLink` retry); `attach-detach` is an alias of `detach`; no
security reset (COUNT 2 after SMC 0 and Attach Complete/Accept 1);
`EMM_DEREGISTERED` only after the protected Detach Accept verifies; release
only NAS context/bearers/TUN/pending wire; the deterministic MME assigns GUTI
and verifies with the production decoder and EIA2; unexercised failure stays
PARTIAL.
- ECM-IDLE (`...-ecm-idle.md`): releases access only (never Detach or clears
security/GUTI/bearers); the MME Context Release Command and a real
RRCConnectionRelease own release; teardown deferred to `Tick()`; Service
Request is the first NAS in RRCConnectionSetupComplete via
`nas::EncodeServiceRequest`/`nas::VerifyServiceRequest` (never bypass short
MAC or reuse a COUNT); paging is `LogicalChannel::PCCH` with a real RRC
Paging and bounded idle endpoints; S-TMSI is reused in the next
request/Initial UE Message/page; `PrepareAsSecurity`/`DeriveKenb` use the
recovered COUNT; bad page/MAC/peer exits non-zero;
`--test-case="lte/uu/idle"` runs under `RANWEAVE_RUN_TWO_PROCESS_ATTACH=1`.
- DRB (`...-drb.md`): IP over PDCP → RLC AM → DTCH, never DCCH/NAS; added by
`RRCConnectionReconfiguration` with `drb-ToAddModList` and acknowledged; EBI
= E-RAB = DRB identity; PDCP direction is traffic direction with
COUNT/BEARER/DIRECTION agreeing; no UP integrity/MAC-I; `kind=1` RLC PDU,
`kind=2` READY (contradiction refused); S1-U reused
(`S1uEndpoint::forwardUplink`); an un-carriable downlink is an inactive-bearer
drop; ECM-IDLE destroys access, not the bearer (fresh TEID pair). Cases
`--test-case="lte/drb/*"`.
- TUN user plane (`...-tun-user-plane.md`): three real processes (production
`lte-ue`, `EnbMultiplexer` + deterministic MME, deterministic SGW-U/PGW-U) in
two namespaces with real TUNs and GTP-U `:2152`; no substituted hops or TUN
injection; the deterministic EPC is not S11/GTP-C/Open5GS; `user-plane`
attaches, keeps TUN/DRB, restores with a compact Service Request and continues;
bounded Uu drains and per-turn AM ticks; restoration uses a fresh TEID pair and
drops late old-TEID PDUs; evidence checks payloads/hashes, SGW counters and
retired TEIDs. Build targets `nr-tests lte-ue lte-uu-user-plane-peer
lte-uu-sgw-peer lte-uu-traffic-probe`; run skipped under
`unshare --net --mount --pid --fork --mount-proc` with
`RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`; blocking job `Production UE DRB TUN
End-to-End User Plane (multi-process, blocking)` needs both sentinels.
- Stability (`...-stability.md`): AM timers use elapsed ms with bounded
catch-up; completion is VT(A) passing the SetupComplete SN; DRB RLC uses
`t-PollRetransmit ms40`, `pollPDU p32`, `pollByte kBinfinity`,
`maxRetxThreshold t32`, `t-Reordering ms5`, `t-StatusProhibit ms5`, window 512;
drains bounded (64/64/32); TUN backpressure 64/16; privileged acceptance
requires restored DRB `rlc_state == 0`.

## Real EPC, multi-UE and performance

- Live Open5GS acceptance is production code (SCTP S1-MME, S1AP, NAS, EPS AKA,
security, default bearer, ICS, E-RAB, DRB12, RLC AM, S1-U); no fixture. PDN
comes from Attach Accept (never 10.45.0.2); the SGW-U F-TEID is the
MME-delivered value. Designated identities and private mode-600
`config/*.local.yaml` only; no credentials in Git/reports/logs/PCAP. Never
mutate the live EPC or subscribers; run in an isolated namespace over a
verified veth. Uu is simulated loopback-only; never call it RF. A clean
Detach releases the eNB SRB. ECM-IDLE/Service Request on a live MME is
PARTIAL; isolated evidence is authoritative. Live EPC is not in hosted CI;
`LTE_OPEN5GS_ATTACH_ACCEPTED` is true, live-handover prerequisites are false.
- 512 isolated UEs accepted (per-UE bearer/DRB/PDN, 1024/1024 zero-loss probes
at 512 and after 10 min, Detach to 0); the real shared-EPC portion is 256
owner-designated UEs. One context per UE/owner per layer; EBI 5/DRB 5 are
per-context. Shared sockets route per UE; per-UE TUN traffic uses
`ip rule from <UE IP>` plus a per-table route. The 512 shared one namespace;
the scale EPC is private (own Open5GS/MongoDB/TUN, 10.80.0.0/16 pool,
generated subscribers); never mutate it.
- Budget: 3.0 MB/UE host-increment model, 512 MB `MemAvailable` floor,
SwapUsed/paging/PSI stops; never approach the floor; start processes with
`setsid`; no manual core cleanup. Failure isolation is per UE; stale access is
released (session retained, old TEIDs retired). GUTI Reallocation is still a
gap (EMM type 97 ignored).
- Concurrency: `UNPACED_STRESS` is a study, `PACED_LOSSLESS` the gate
(50 × 1372 B/s pilot rate, monotonic deadlines, bounded catch-up, warmup,
60 s window, 8/16/32/64 active while 512 online); `PACED_CAPACITY_SWEEP` is
exploratory. Payload `seq || hash || tag || pattern`; backpressure stays 64
PDUs (64/16); echo counters are not UL goodput; TCP is full-duplex with
partial I/O and SHA-256; empty PCAP is refused.
- Liveness: `KEEPALIVE` each second; after 10 s silence a real S1AP UE Context
Release Request (`radioNetwork/radio-connection-with-UE-lost`, 21) goes
through MME Command/Complete; only keepalive-sent peers; the MME keeps the
session in ECM-IDLE. A restart is a new access baseline. More than four
simultaneous silent peers is host pressure.
- Scheduling: idle RLC entities are not ticked (`NextTickIn` → timer or
`NeverTick`); activity re-arms deadlines; timers stay `pollTicks`,
`reorderingTicks`, `prohibitTicks`; the deadline queue skips stale ids;
`AdvanceTo` ≤20 ticks/call; no protocol relaxation. `EnbMultiplexer::poll`
counts `pollUu` frames; idle UE 10 ms vs busy 1 ms; `Pump` drains empties only
after a frame; STATUS pacing is `MaxRetxPerStatus` (2); forensics are opt-in
(`RANWEAVE_RLC_TRACE_DIR`), bounded and secret-free.
- Loss: first loss is a boundary; per-sequence traces and
`tools/lte-r1c-first-loss.py` classify UL/DL; kernel counters are
cross-checks. Echo drains 64/poll and writes once per second. The eNB
services S1-U before Uu with a 64-packet budget. Do not lower 50 pps/UE, UE
count, payload, warmup, duration or drain to pass. Final gate: 512 fleet with
three consecutive 8/16/32/64 lossless sequences; single-UE 1 Gbps unachieved.
- Performance: PERF-P1 929–941 Mbps TCP UL / 663 Mbps DL, so 1 Gbps is
unachieved; `ISOLATED_CONTEXT_CAPACITY`/`ISOLATED_SIMULATOR_THROUGHPUT` are
not Attach/real-EPC claims; `maxUes` 1..512 is a validation bound; LTE is
process-per-UE; unmeasured work is `NOT_MEASURED`/`BLOCKED_AUTHORIZATION`.
iperf3 5 s warm-up/60 s; OCS quota is hard and never modified.
- Buffers/fleet: state every hop budget; never `SO_RCVBUFFORCE` or a sysctl;
opt-in requests are getsockopt-verified; uplink TUN loss is
`UE_TUN_PACKET_LOSS`; a larger TUN read budget re-checks
`outstanding + 1 <= 64`. `process_fleet` is opt-in/local-only
(`RANWEAVE_RUN_PROCESS_FLEET=1`); live campaigns use designated identities,
stage 1→…→512 and Detach cleanly.

## Process, records and identity

- Never commit `config/*.local.yaml` (mode 600), `reports/`, `artifacts/`,
credentials, captures or generated acceptance evidence; `docs/history/` is
text-only; never commit the local `CLAUDE.md` adapter. `main` is the stable
baseline; `develop` is the normal development branch, branched from `main`
without the former history. Keep a forward-only workflow: no branches/PRs/
rebase/reset/amend/force-push/history rewrite after push. The single-root
authorization applied only to repository initialization. Subject: one
imperative lowercase sentence, `type: summary`, no phase/stage markers,
external names or attribution.
- Live EPC lab: never run Open5GS with `--version`; never start/stop/restart/
reconfigure the shared EPC, change the MME TAI list or HSS auth. Preserve
pre-existing resources; removal needs ownership and separate authorization.
PCC/policy changes are authorization-gated per change/subscriber; a used
authorization is spent; without a fresh one naming subscriber, APN/session,
rule scope, backup, rollback and verification, do not alter PCC/PCRF/HSS,
provision a subscriber or touch another's rules; root is not authorization.
A temporary non-GBR PCC rule carries **neither `mbr` nor `gbr`** (naming one
makes Open5GS raise the other to `OGS_MAX_BITRATE_S1AP` (10 Gbps), producing
GBR > MBR refused as `invalid-qos-combination`); never relax QoS validation.
- `docs/` holds one record per slice; new records go in the matching topic
subdirectory, never `docs/` root; historical evidence lives in
`docs/history/evidence/<topic>/` with `manifest.md`. Committed names/contents
carry no development-stage identifiers, except operational sentinels such as
`RANWEAVE-PHASE18D-*` and local evidence paths. An archived report is a
snapshot refreshed once when a phase closes.
- Capabilities are earned, never switched. True: `LTE_EPS_ATTACH_OVER_SRB1_
READY`, `LTE_EPS_DETACH_OVER_SRB1_READY`,
`LTE_EPS_SERVICE_REQUEST_OVER_SRB1_READY`,
`LTE_PRODUCTION_UE_PAGING_PCCH_READY`,
`LTE_ECM_IDLE_ACCESS_RESTORATION_READY`, `LTE_PRODUCTION_UE_DRB_READY`,
`LTE_PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_READY`,
`LTE_OPEN5GS_ATTACH_ACCEPTED`, `LTE_512_UE_ATTACH_ACCEPTED`,
`LTE_512_UE_BEARER_ACCEPTED`, `LTE_512_UE_DRB_ACCEPTED`,
`LTE_512_UE_BIDIRECTIONAL_SMOKE_ACCEPTED`,
`LTE_512_UE_FAILURE_ISOLATION_ACCEPTED`,
`LTE_512_UE_SAME_ENB_REATTACH_ACCEPTED`,
`LTE_512_UE_PACED_LOSSLESS_ACCEPTED`,
`LTE_512_UE_CONCURRENT_TRAFFIC_ACCEPTED`, `LTE_512_UE_SCALE_ACCEPTED`,
`AS_KEY_DERIVATION_READY`, `RRC_CODEC_VALID`. False:
`LTE_DEFAULT_BEARER_OVER_SRB1_READY`, `LTE_SINGLE_UE_1GBPS_ACCEPTED`,
`HANDOVER_SECURITY_READY`, `UE_RADIO_EXECUTION_READY`,
`LIVE_HANDOVER_EXECUTION_READY`, `SOURCE_PROVENANCE_READY`,
`RRC_CONTAINER_READY`, `RRC_CONFIGURATION_VALID`,
`RRC_RUNTIME_INPUT_AVAILABLE`, `RRC_SECURITY_READY`,
`RRC_UE_EXECUTION_READY`, `MME_PATH_UPDATE_OBSERVABLE`,
`AS_SMC_RUNTIME_READY`, `AS_INITIAL_SECURITY_ACTIVATION_READY`,
`PDCP_UP_INTEGRITY_READY`. `LTE_512_UE_SCALE_ACCEPTED` follows its final
report and needs revalidation for a changed tree.
- `tools/test_af/` is test-only, never linked into production binaries;
`tools/tests/test_test_af.py` rejects any `src/`/CMake reference. Live needs
`--enable-live`, `mode: live`, `lab: true` and an allowlisted peer. AF work
stays behind the policy-authorization record; the PCF parses `qos_profiles`
only under `pcf:`. Shared NF image changes need owner authorization, backup,
atomic replacement, original process manager/config and rollback.
- Stage reports live under `reports/documents/` and are never committed.
Branding in `docs/assets/branding/` is documentation-only, byte-identical,
script-free and repository-relative; it is the only `reports/` exception.
- `tools/qos_acceptance/` is offline tooling (envelope reconciliation,
`qos::Bucket`/`QOSDEC`/LTE summaries, plans, AF sessions, CAS policy with `wx`
backup/restore); never starts a core, carries no subscriber identity, never
linked into a simulator. Production runs stay free of `QOSDEC`; a negotiated
MBR is installed at establishment; cleanup failures are reported.
- QoS evidence: `envelope`/`reconcile()` are mathematical only
(`ENVELOPE_COMPLIANCE_ONLY`); `acceptance` needs envelope/decision replay/
accounting/independent delivery/classification (missing = INSUFFICIENT,
contradictory = FAILED; byte conversion needs explicit overhead). Historical
reanalysis is `NEW_EVIDENCE_REANALYSIS`; an LTE run without `QOSDEC` fails
replay. A subset is PARTIAL_ACCEPTANCE; FAILED outranks INSUFFICIENT.
Lifecycle/soak use both integration harnesses with `--repeat` and
`--soak-seconds/--soak-interval`.
- Identity: `RANWeave` (display/repository/CMake), prefix `RANWEAVE_`, id
`ranweave`, tagline `Two RATs. One Platform.`, subtitle `Unified Radio Access
Network Simulation Platform`. Only official repo
`https://github.com/YGone-001/RANWeave.git`; never push the migration/root
commit to the former repository. The repository is Public; publication remains
subject to licence/rights clearance; do not change visibility without owner
approval. Root `LICENSE` was removed; third-party licences and srsRAN 4G attribution remain.
`main` is the stable baseline; `develop` is the development branch branched
from `main` without the former history. Never rewrite/squash/force-push/delete
history or reintroduce former product names.
