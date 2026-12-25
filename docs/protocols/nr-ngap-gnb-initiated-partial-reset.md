# NR gNB — gNB-initiated Partial NG Reset (partOfNG-Interface) with single-UE ownership and dual-UE isolation

Status: `ACCEPTED_IN_ISOLATED_MULTIPROCESS` for one explicitly triggered **gNB-initiated Partial** NG Reset on the
current READY N2 association, selecting one known UE (A) by its exact dual UE NGAP IDs while a second UE (B) keeps
its original bearer and protected bidirectional traffic. This is the initiator-side companion of
[nr-ngap-amf-initiated-partial-reset](nr-ngap-amf-initiated-partial-reset.md) and
[nr-ngap-gnb-initiated-full-reset](nr-ngap-gnb-initiated-full-reset.md). Full and Partial initiator operations share
one per-attempt quota, encoding/ACK validation path and reset-owned cleanup primitive, while keeping distinct target
selection and admission effects.

## Standard semantics (TS 38.413 V18.4.0 §8.7.4.2.2/§8.7.4.4.1/§8.7.4.4.3/§9.2.6.11/§9.2.6.12)

NG Reset is initiated by the NG-RAN (gNB) and answered by the AMF on non-UE signalling stream 0. `Cause` is mandatory
(`radioNetwork / release-due-to-ngran-generated-reason`). `ResetType = partOfNG-Interface` carries an ordered
`UE-associatedLogicalNG-connectionList` (`SIZE(1..65536)`); for a gNB-initiated Partial reset the responder's
`NGResetAcknowledge` (successfulOutcome procedure 20) must echo the **same list, in the same order, including unknown
connections**. Each request item carrying an AMF UE NGAP ID must be echoed with the same AMF ID present and equal;
likewise each RAN ID; missing/extra items, reordering, presence drift, value drift or a wrong response shape reject
the whole ACK. An inbound request item with neither UE NGAP ID names no UE and is ignored (no cleanup, no echo). A
Full (`nG-Interface / reset-all`) ACK must carry the connection-list IE **strictly absent** — any present shape,
including present-empty, is rejected. There is no wire request/transaction id: ownership is local to the gNB attempt.

`SIZE(1..65536)` keeps the ITU-T X.691 §11.9.3 general length determinant because its upper bound is not `< 64K`.
asn1c's generated `range=65536` type needs `ngap_partial_reset_aper_length_fix()` at process start (before inbound
decode) so both encode and decode restore the standard branch; the inbound handler also enforces `1..65536` fail-closed.
Independent Pycrate verification consumes the actual on-wire request and ACK bytes:

```
PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py \
  --verify-gnb-partial --request-hex <real NGReset hex> --ack-hex <real NGResetAcknowledge hex>
PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py \
  --verify-gnb-full --ack-hex <real Full NGResetAcknowledge hex>
```

## Local management entry and access boundary

A gNB-initiated Partial Reset is opt-in and never automatic or remotely reachable from NAS/NGAP/radio input:

- `nr-cli gnb-partial-reset <amf-id> <ran-ue-ngap-id> <amf-ue-ngap-id>` selects one UE on a READY AMF.
- `nr-cli gnb-reset-status <amf-id>` is the shared read-only status query for Full/Partial.

Parsing requires `amf-id > 0`, `ran-ue-ngap-id ∈ 0..4294967295`, `amf-ue-ngap-id ∈ 0..1099511627775` with decimal
digits only (no sign/prefix/extra token). The CLI handler does not run under the pause-everything path and never waits
on NGAP/RRC/GTP: it enqueues an `NmGnbNgapMgmt` event onto the NGAP task's own FIFO, and the NGAP task answers from its
single-threaded loop. **Access boundary:** the existing `nr-cli` IPC has no independent per-operator authentication or
authorization; this command inherits the deployment's local-process/operator boundary and exposes no new network
management surface. Operators obtain the exact IDs from local read-only views (`amf-list`, `ue-list`). This is an
audited local-management interface, not an authenticated remote O&M service.

The NGAP task validates against live state before encoding: unknown AMF, AMF `ngapReady == false` or state not
`CONNECTED`, any already recorded gNB-initiated operation on the current attempt (Full or Partial, pending or
terminal), an inbound Reset still in progress on that AMF, out-of-range IDs, zero or ambiguous dual-ID matches,
a selected UE with `radioEpoch == 0`, or a selected UE already owned by an in-progress reset cleanup/waiter are all
rejected with no wire send, no cleanup and **no quota consumption**. Selection requires exact matching
`associatedAmfId` + `ranUeNgapId` + `amfUeNgapId`; missing/half/other-owner selection never falls back to Full.
A pending ordinary UE release is not a conflicting reset operation; if selected, the reset cleanup adopts it
without emitting `UEContextReleaseComplete`.

Accepted/queued, actually sent, peer ACK received, local NGAP/GTP/RRC retired and recovery-ready are distinct
states. The CLI "accepted" reply means the NGAP task encoded and sent the request on the current attempt generation;
completion is reported only by `gnb-reset-status` after **both** the valid wire ACK and local retirement of the frozen
target.

## Shared initiator state, quota, ACK and bounded terminal

`GnbResetOp` in `src/nr/gnb/ngap/gnb_reset.cpp` (routed from `handleGnbMgmt` → `handleGnbFullResetRequest` /
`handleGnbPartialResetRequest` → `launchGnbReset`) holds: kind (`Full`/`Partial`), phase
(`WaitingAck`/`Completed`/`Unconfirmed`), immutable AMF owner + attempt `generation`, local `token`, frozen ordered
`request` and `targetEpochs`, `wireAcked`, `localSettled`, `timerId`.

- **One shared operation per transport attempt.** Full and Partial use the same `m_gnbReset[amfId]` terminal guard.
  A second Full or Partial on the same attempt is rejected even after completion or timeout; a new association
  attempt needs a new NG Setup. Encoding happens before creating the record/consuming quota, so provable encode
  failure sends nothing and consumes nothing. The local token is never encoded as a wire IE.
- **Real send and deadline.** On acceptance the task snapshots the selected owner/context/epoch (one UE for Partial;
  all of this AMF's current UEs for Full), encodes a legal `NG RESET`, freezes/retires selected targets under this
  operation's identity, sends on non-UE stream 0 through `sendNgapNonUeAttempt(generation)` (original-attempt SCTP
  guard), then arms a 5 s `GnbResetDeadline` timer bound to `(amfId, generation)`.
- **Strict ACK settlement.** `receiveNgResetAcknowledge` accepts only the current attempt's `WaitingAck` operation;
  late/duplicate/old-generation ACKs are ignored. Full requires the list IE strictly absent. Partial requires the
  list IE present with at least one item, the exact request count, and per-index matching presence+value.
- **Bounded terminal without retry.** Timer expiry moves a still-`WaitingAck` operation to `Unconfirmed`, cancels no
  peer action, auto-resends nothing and never claims recovery; old resources may still retire on their own real
  acks but cannot settle a completed result. A valid ACK after timeout is ignored. Full `Unconfirmed` keeps
  admission frozen; Partial `Unconfirmed` does not declare A recovered but never freezes unrelated admission.
- **Crossing conservative cancel.** A valid inbound NG Reset received on the current attempt while an outbound
  operation is `WaitingAck` marks the outbound operation terminal `Unconfirmed` and cancels its timer; the inbound
  request keeps its own waiter/cleanup ownership and still emits its normal ACK. Full bidirectional crossing is not
  claimed; only this conservative termination plus the normal responder path is verified.
- **Attempt retirement.** `handleAssociationShutdown` → `clearGnbResetForAmf` cancels the arm and drops the guard so
  an old attempt's state cannot settle or freeze a newer attempt.

## Selected owner/context/epoch/kind and waiter ownership

`ResetCleanup` records the frozen target's `ctxId`, `epoch`, owning `amfId`, attempt `generation`, `outboundToken`,
`rrcDone` and `gtpDone`. `PendingRelease` records `resetSuppressed`, `outboundResetToken`, `outboundGeneration`,
`amfId` and `epoch`. Settlement uses all of `ueId + ownerAmf + generation + token + epoch + kind`; matching on
`ueId` alone is never sufficient.

- **Outbound (gNB-initiated):** `beginOutboundResetCleanup` freezes the selected target's pending Data/Context/Rate
  and drops stale results under the frozen epoch; an ordinary pending Release is adopted with no Release Complete.
  RRC and GTP cleanups run under a distinct reset transaction. Once both real completions return, the NGAP context
  and its UE NGAP IDs are deleted; `onGnbResetCleanupSettled(ueId, amfId, generation, token, epoch)` validates against
  the operation's target epoch and wakes completion. It never inserts into `m_resetWaiters` and never emits an
  inbound `NGResetAcknowledge` or ordinary `UEContextReleaseComplete`. Delete/cancel is idempotent.
- **Inbound (AMF-initiated):** `beginResetCleanup` still registers its token in `m_resetWaiters[ueId]`; its ACK is
  gated on NG retirement via `resetTargetNgDone`. If an outbound cleanup also owns the same target, `resetTargetNgDone`
  still runs at the end, but inbound ACK ownership remains independent of outbound settlement and vice versa.
- **Local vs peer retirement.** The gNB removes its own NGAP context/IDs, GTP tunnel/session bindings and RRC
  context after real task acks. A peer's UE NGAP IDs/resources are the synthetic AMF's own table, retired by the peer
  upon decoding the real request **before** it sends the ACK. The ACK is not treated as proof of local retirement.
- **Admission effect.** Only a Full operation freezes the whole AMF association (`isAmfAdmissionFrozen` checks
  kind == Full) while `WaitingAck`/`Unconfirmed`. Partial never freezes unrelated UEs/new admission; A may re-access
  normally after its own retirement and recovery-ready condition. Unknown permanent identities never block other UEs.

## Synthetic AMF resource accounting and dual-UE isolation

The deterministic synthetic AMF peer (`tools/nr-integration-peer.cpp`, `tools/nr-fixture-ngap.hpp`) maintains an
actual per-UE resource table keyed by `(amf, AMF UE NGAP ID)` with RAN ID, stream, active flag and session mappings
`psi/qfi/ul-teid/dl-teid`; TEID traffic probes call `requireActiveSessionByTeid` before sending. On receiving the
gNB's Partial request the peer decodes the list, requires exactly the selected A item, records the pre-action
resource mapping, retires only A's entry (`retireRequestedResources`), verifies A is absent and B's mapping is
byte-for-byte unchanged, sends the ACK built from the request's ordered IDs, and only then allows the evidence flow
to continue. On the gNB Full representative path, `retireAllResources` empties both entries before the Full ACK.

In the isolated positive scenario, UE A and UE B initially have distinct RAN/AMF UE NGAP IDs, stream, DRB/PSI/QFI
and UL/DL TEIDs. A is reset and re-registers on a fresh context (new RAN UE NGAP ID, new TEIDs, fresh AS key and a
second relay capture generation); B is not restarted, not re-released and keeps its original NG Setup, bearer,
PDU session, DRB/QFI/TEID map, AS key and single capture generation. Protection verification decrypts each
lifecycle's captured DRB frames independently with the matching pre/post AS key, checks the SDAP QFI, DRB identity
and exact inner IPv4/UDP payload against the N3 G-PDU observed for that payload and direction, and verifies the
N3/DRB mapping and single-bearer preservation. B probes run between the peer's A-retirement receipt and ACK-SENT;
their actual observed success/failure directions are recorded (`B_DURING_WINDOW`), and a non-observed window is
reported as `NOT_ESTABLISHED`, never extrapolated from pre/post continuity. A fresh RRC context may reuse a numeric
RLS radio epoch; lifecycle separation is proven by fresh identity/TEIDs/AS key plus capture-generation-bound
protection, not by numeric epoch inequality alone.

## Evidence

- Components (`test/nr/gnb/ngap.cpp`, real NGAP task/codec/dispatch and timer path):
  - `GNB-PARTIAL-01` legal single-target selection, ordered request shape, non-UE stream 0, pre-send rejection matrix
    (unknown/non-READY/invalid/ambiguous/other-owner/zero-epoch/already-owned), no quota consumption, shared
    Full/Partial quota and inbound-in-progress rejection.
  - `GNB-PARTIAL-02` strict ordered Partial ACK contract: multi-item order, single/dual ID presence semantics,
    absent/present-empty/missing/extra/reordered/value/presence drift and wrong response kind; Full ACK requires
    strictly absent; both settlement orders wait for wire ACK **and** local retirement.
  - `GNB-PARTIAL-03` shared Full→Partial/Partial→Full/Partial→Partial one-shot quota, pending/terminal/timeout
    repeats, duplicate/old/zero-generation results, real timer registration/dispatch deadline and terminal
    `UNCONFIRMED`, ownership/waiters, release adoption and unrelated admission.
  - `GNB-PARTIAL-04` crossed inbound NG Reset conservatively cancels the outbound operation, inbound responder still
    completes its own cleanup/ACK, no duplicate/hanging waiter; explicit affected-target ownership.
  - `GNB-PARTIAL-05` reuse of existing common-path regressions: `FULL-06` Full missing Cause, `GNB-RESET-06`
    Full list absent-only rule, `GNB-RESET-01..05` Full local path, AMF-initiated partial/full, normal release and
    adoption tests, plus `GNB-PARTIAL-04` crossing safety.
  - `GNB-PARTIAL-CLI-01` command parse/ranges, local-only routing and status formatting.
- Independent APER: actual gNB request/ACK bytes verified by Pycrate (`--verify-gnb-partial`, `--verify-gnb-full`,
  `--decode-request`, `--decode-ack-presence`, `--selftest`); see the evidence directory for raw outputs.
- Isolated multiprocess (`gnb-partial-reset` positive, `gnb-partial-reset-control` no-Reset control,
  `gnb-full-reset` representative regression) uses the production `nr-gnb`/`nr-ue`, one NG Setup, real TUN, real
  `nr-cli` management path, synthetic AMF/UPF peer and per-UE relay/oracle in a private net namespace. Final
  candidate: Release / ASan+UBSan / Coverage full CTest each **1228/1228** passed; isolated positive/control/Full
  representative each **1/1** passed on the recorded candidate, with raw logs, CLI trigger/status, request/ACK hex,
  protection-binding JSON and evidence SHA-256 recorded in the local ignored evidence directory.

## Limits

Not implemented or not claimed: complete bidirectional crossing state/ACK matrix, more than one gNB-initiated
Reset per association attempt (Full and Partial share the single quota), multi-item local CLI selection (CLI selects
exactly one known dual-ID UE; multi-item/unknown-echo and AMF-only/RAN-only semantics are verified at component
level), true multi-AMF/failover, seamless old-session migration, all APER upper-bound/fragmentation combinations,
real radio or real 5GC/AMF interoperability (`REAL_CORE = NOT_RUN`), hosted CI on this exact commit before push
(`EXACT_SHA_CI = NOT_RUN`), and production silent-peer timeout by system sleep (`PRODUCTION_TIMEOUT = NOT_RUN`; the
bounded deadline is verified by component timer paths). B_DURING_WINDOW reports only probes actually observed;
no claim of continuous zero-interruption beyond observed records is made.