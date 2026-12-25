# NR gNB — gNB-initiated Full NG Reset (nG-Interface / reset-all) with dual-UE recovery

Status: `ACCEPTED_IN_ISOLATED_MULTIPROCESS` for a single, explicitly-authorized **gNB-initiated Full** NG Reset
on the current READY N2 association, with two normal simulated UEs reset and re-accessed. The gNB-initiated
Partial companion is recorded in [nr-ngap-gnb-initiated-partial-reset](nr-ngap-gnb-initiated-partial-reset.md);
both kinds share the initiator state machine and the single per-attempt quota. Real core, multi-AMF/failover,
repeated gNB-initiated operations on one association and complete bidirectional crossing matrices remain out of
scope. This is the initiator-side companion of [nr-ngap-amf-initiated-full-reset](nr-ngap-amf-initiated-full-reset.md)
and [nr-ngap-amf-initiated-partial-reset](nr-ngap-amf-initiated-partial-reset.md); the two directions share the
reset-owned `beginResetCleanup` resource primitive but have different ACK obligations.

## Standard semantics (TS 38.413 V18.4.0 §8.7.4.1/§8.7.4.2.2/§9.2.6.11/§9.2.6.12)

NG Reset is initiated by the NG-RAN (gNB) and received by the AMF on non-UE signalling stream 0. `ResetType` is
a CHOICE: `nG-Interface` (`ResetAll = reset-all`) is **Full** — implicitly all UE-associated logical NG
connections of that NG interface; `partOfNG-Interface` is Partial. `Cause` is mandatory. The **gNB** sends the
`NGReset` (initiatingMessage procedure 20); the **AMF** retires the relevant NG resources and UE NGAP IDs and
answers an `NGResetAcknowledge` (successfulOutcome procedure 20). For a Full reset the ACK carries **no** Partial
target list. There is no wire transaction/request id, and the existing NG Setup configuration is preserved.

## Local management entry (explicit, restricted)

A gNB-initiated Full Reset is never automatic and is never reachable from the network. It is only triggered by an
opt-in local management command on the gNB CLI:

- `gnb-full-reset <amf-id>` — ask the NGAP task to start a gNB-initiated Full NG Reset on the named AMF.
- `gnb-reset-status <amf-id>` — read-only query of the operation phase.

The CLI handler does **not** run this under the pause-everything path and never blocks the app thread waiting for
NGAP/RRC/GTP outcomes: it pushes an `NmGnbNgapMgmt` event onto the NGAP task's own FIFO, and the NGAP task validates
it against live state and replies to the CLI from its single-threaded loop (thread-safe; no cross-task reads of NGAP
state). The reply distinguishes "accepted/queued and NG RESET sent" from "completed": completion is only reported by
`gnb-reset-status` after both the peer ACK and the local retirement are done.

Rejections (no wire send, no cleanup): unknown AMF, a non-READY/`NOT_CONNECTED` AMF, a second request on the same
transport attempt, and an inbound NG Reset already in progress on that association.

## Operation state machine (`GnbResetOp`, `src/nr/gnb/ngap/gnb_reset.cpp`)

- **Single operation per transport attempt (shared with Partial).** At most one gNB-initiated operation — Full or
  Partial — may be created for a transport attempt. Full and Partial share `m_gnbReset[amfId]` and the same quota;
  the record persists as a terminal guard until the attempt retires, so a late/duplicate/reused ACK or a second
  request (either kind) on the same association can never re-settle or start a new operation.
  The local `token` is purely internal — it is never encoded as a private wire IE and the AMF is not asked to echo it.
- **Standard request / original attempt.** On acceptance the task snapshots the immutable owner (AMF ctx), the
  non-zero current attempt `generation`, the Full type and the old UEs, then encodes a legal `NG RESET` (`Cause =
  radioNetwork / release-due-to-ngran-generated-reason`, `ResetType = nG-Interface / reset-all`) and sends it on
  non-UE stream 0 via `sendNgapNonUeAttempt(..., generation)` so the SCTP send guard keeps the original attempt
  identity. Management "accepted/sent" is distinct from "the peer received it".
- **Local freeze/retire (independent of the ACK).** Every old target is frozen and retired through
  `beginResetCleanup(..., outboundToken)`: pendingData/Context/UeRate are dropped, an in-progress normal release is
  adopted (no `UEContextReleaseComplete`), and RRC+GTP run under a distinct reset transaction. For a gNB-initiated
  operation `ResetCleanup` tracks both RRC and GTP completion; the old NGAP context and its UE NGAP IDs are removed on
  the GTP ack, and the operation only becomes *recovery ready* once RRC retirement is also confirmed (so a UE is never
  restarted before its real radio cleanup result is in hand). No gNB-side `NGResetAcknowledge` is produced — the ACK
  obligation for a gNB-initiated request belongs to the AMF.
- **Wire outcome.** `receiveNgResetAcknowledge` accepts a `NGResetAcknowledge` only on the current attempt
  (`generation` match) while the operation is `WAITING`, with no current WAITING operation → late/duplicate/old-attempt
  ACK ignored. A Full ACK must carry the `UE-associatedLogicalNG-connectionList` IE **strictly absent** per TS 38.413
  §8.7.4.2.2: any present shape — present-empty or present non-empty — is rejected (a Partial ACK cannot settle a Full
  operation). Receiving the ACK only settles the wire outcome — if local retirement is unfinished the operation is
  not reported complete.
- **Bounded deadline / terminal.** A 5 s per-attempt deadline (`GnbFullResetDeadline` timer arm, generation-bound) that
  elapses with no legal ACK drives a terminal `UNCONFIRMED`: no automatic resend, no reconnect, no fake recovery. The
  old resources keep retiring on their own real acks, but admission on that attempt stays frozen and the guard persists
  until a new attempt replaces it.
- **Admission freeze / recovery.** While an operation is `WAITING`/`UNCONFIRMED` its AMF is omitted from `selectAmf`,
  so a new UE cannot be admitted onto the association that is still retiring old contexts; `COMPLETED` reopens normal
  admission on the same association. Failure never auto-reopens it — recovery requires a new (or otherwise-authorized)
  attempt. A crossed inbound NG Reset seen while the operation is `WAITING` terminates the outbound operation as
  `UNCONFIRMED` (never a false success) and the responder cleanup is not duplicated.
- **Attempt retirement.** `handleAssociationShutdown` calls `clearGnbResetForAmf`, cancelling the deadline arm and
  dropping the guard, so an old attempt's operation cannot freeze or ACK on a newer one.

## Evidence

- Components (`test/nr/gnb/ngap.cpp`, real dispatch + real APER codec):
  - `GNB-RESET-01` management entry emits a legal `Cause + nG-Interface/reset-all` on stream 0 and rejects
    unknown/non-READY/second-op with no send and no cleanup.
  - `GNB-RESET-02` the Full ACK settles the wire outcome only; completion needs wire ACK **AND** local NGAP/GTP/RRC
    retirement (both orders); zero-target still sends and settles exactly once.
  - `GNB-RESET-03` single request per attempt (shared Full/Partial quota); a second request, an old-attempt ACK, a
    post-timeout request and a late ACK cannot re-settle; a present (empty or non-empty) ACK list IE is rejected.
  - `GNB-RESET-04` the deadline is a bounded `UNCONFIRMED` terminal; old resources keep retiring; a new attempt admits
    (positive control that normal admission is not permanently disabled).
  - `GNB-RESET-05` two old UEs with in-flight Context/Data/Rate/Release are frozen/adopted once; another owner is
    untouched; frozen admission blocks new UEs and reopens on completion.
  - `GNB-RESET-06` Full ACK requires the list IE strictly absent: present-empty and present-item shapes are rejected;
    an inbound Partial Reset still echoes its exact list (shared-path regression). `FULL-06` is the single-variable
    Full-missing-Cause case.
- Independent APER (`tools/nr_partial_reset_aper_pycrate.py`): `--decode-request <real hex>` independently decodes the
  gNB's actual on-wire request (Cause present, `nG-Interface/reset-all`); `--decode-ack-presence <real hex>` reports
  `list_ie_present=false` for the real Full ACK (not a bare `[]`). `--encode-full-request` /
  `--decode-ack` / `--selftest` retained.
- Multiprocess (isolated, full-bearer, one NG Setup, production `nr-gnb` + two `nr-ue` + synthetic AMF/UPF peer +
  per-UE relay): historical `gnb-full-reset` positive **3/3** — the gNB's own `gnb-full-reset <amf-id>` management
  entry sends the NG RESET, the peer receives and independently decodes it, retires its own NG resources/UE NGAP IDs,
  and answers a Full ACK, after which the gNB confirms recovery and both UEs restart and re-access with fresh
  security/context/TEIDs + bidirectional UL/DL, verified by per-lifecycle independent protection decrypt (a-pre/
  a-post/b-pre/b-post ul & dl). `d10-full-reset-control` **1/1** (no Reset; both UEs remain on original bearers) and
  `d10-full-reset` (AMF-initiated Full) **1/1** representative regression also pass. On the current shared-path
  candidate, a bounded `gnb-full-reset` representative **1/1** passed with strict absent-only Full ACK verification
  and real synthetic-AMF resource-table retirement (`before=2;after=0`), alongside the Partial positive/control pair.
- Three builds on the current candidate: Release / ASan+UBSan / Coverage full CTest each **1228/1228** passed.

## Limits

Not implemented / not claimed by this Full record: multiple gNB-initiated Full operations on one association (Full
and Partial share one per-attempt quota), complete crossed-reset behaviour, real multi-AMF/failover, seamless
old-session migration, protocol-level TEID-number reuse claims, and any real-core / production-network behaviour
(`REAL_CORE = NOT_RUN`). No wire request id exists; the conservative one-per-attempt boundary is the current
limitation. The gNB-initiated Partial path and its dual-UE isolation evidence are in
[nr-ngap-gnb-initiated-partial-reset](nr-ngap-gnb-initiated-partial-reset.md).
