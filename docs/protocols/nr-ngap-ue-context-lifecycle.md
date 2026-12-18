# NR NGAP UE Context Identity & Release Lifecycle

Status: partial closure. The AMF-association-scoped UE identity, AMF UE NGAP ID zero support, idempotent UE/AMF
context deletion and the **UE Context Release completion barrier** are `DETERMINISTICALLY_VERIFIED` (the barrier is
additionally exercised by the existing multiprocess release paths). `MULTIPROCESS_VERIFIED` (isolated 3/3 each): the
minimal **two-AMF association-isolation** scenario, the **duplicate release idempotency** scenario, the **legacy
(non-bearer-aware) release** scenario and the reinforced **release-during-pending-activity** scenario (genuine pending
window + strict full-window audit; see below). **Internal UE-id actual reuse** remains `BLOCKED_BY_DESIGN` (the gNB
internal UE ID is a monotonic, never-reset counter). Real-core NGAP lifecycle remains `BLOCKED_AUTHORIZATION`.

## UE Context ownership

`NgapUeContext` (`src/nr/gnb/types.hpp`) keeps the four distinct identities separate: the internal `ctxId`, the
`ranUeNgapId` (RAN UE NGAP ID, allocated from `m_ueNgapIdCounter`, always non-zero), the `amfUeNgapId` (AMF UE NGAP
ID, `-1` = unassigned sentinel, zero is valid) and `associatedAmfId` (the owning AMF association). A `NgapAmfContext`
carries its `ctxId` and SCTP association. No UE context is reachable except through the owning association.

## AMF association binding and isolation

Every UE-associated NGAP message is resolved by `NgapTask::findUeByNgapIdPair(amfCtxId, idPair)`, which delegates to
the pure, side-effect-free `resolveUe(amfCtxId, idPair, contexts)` (`src/nr/gnb/ngap/management.cpp`). Resolution
enforces ownership in all three cases:

- **Case A — RAN UE NGAP ID only:** resolve the RAN id, then require `ue.associatedAmfId == amfCtxId`; otherwise
  `WrongAssociation`.
- **Case B — AMF UE NGAP ID only:** resolve strictly inside the incoming association
  (`associatedAmfId == amfCtxId && amfUeNgapId == id`); never a global AMF-id search. A wrong association yields
  `UnknownAmfId`, so the same numeric AMF UE NGAP ID can exist independently under two AMFs.
- **Case C — both identifiers:** RAN id and association must match, then the AMF id must agree with (or first-bind) the
  UE. A mismatched pair yields `AmfIdMismatch` and does not mutate the context. First assignment (`amfUeNgapId == -1`)
  binds only after the RAN id and incoming association both match (`FoundUnboundAmfId`).

`handleSctpStreamId` validates the SCTP stream against the same association: the `UE_NGAP_IDs` path uses
`findUeByNgapIdPair`; the RAN-only fallback now also requires `ue->associatedAmfId == amfCtxId`. `ignoreStreamIds`
never disables the UE identity ownership checks (it only skips stream-number validation).

Errors are reported with `ErrorIndication`: unknown RAN id → `radioNetwork/unknown-local-UE-NGAP-ID`; unknown AMF id,
wrong association or mismatched pair → `radioNetwork/inconsistent-remote-UE-NGAP-ID`; empty pair → protocol false
construction. A rejected message never mutates, releases or re-associates any UE context.

## AMF UE NGAP ID zero

The ASN.1 constraint is `0 <= AMF-UE-NGAP-ID <= 1099511627775`. Zero is a valid identifier. The unassigned sentinel is
`-1`. `findUeByAmfId(amfCtxId, amfUeNgapId)` rejects only `< 0` (not `<= 0`), so zero is stored, found and matched.
`sendNgapUeAssociated` includes the AMF UE NGAP ID when `amfUeNgapId >= 0` (zero included; `-1` omitted). First
assignment and duplicate/reassignment handling use `-1` as "unassigned" exclusively.

## SCTP stream ownership

`downlinkStream` is bound on first UE-associated message and must stay consistent; a mismatch is refused with
`ErrorIndication`. Non-UE-associated signalling must arrive on stream zero and UE-associated signalling must not.

## Duplicate / idempotent deletion

`deleteUeContext` / `deleteAmfContext` use `find`/`erase`, never `operator[]`. Deleting an unknown or already-deleted
id does not insert a null entry and does not mutate the container; repeated deletion is safe; the same internal UE id
can be recreated after deletion. Pending security/data/rate maps are erased with the context, so a stale callback for a
deleted (or recreated) context cannot find a live entry.

## AMF association shutdown

`handleAssociationShutdown` releases every UE whose `associatedAmfId` matches the terminating association for **all**
profiles (removing the previous `rlsBearerAware`-only guard), so a legacy association loss cannot leave orphaned NGAP
UE contexts that reference a deleted AMF. Radio/user-plane teardown messages remain profile-specific. This increment
does **not** implement SCTP reconnection, AMF failover, NG Reset or NG Setup recovery; those are recorded as separate
follow-up work.

## UE Context Release completion barrier

`receiveContextRelease` resolves the UE under the incoming association and starts a bounded per-UE release transaction
(`NgapTask::m_pendingRelease`) carrying the transaction token and radio epoch. It requests RRC cleanup
(`NmGnbNgapToRrc::AN_RELEASE` with the token) and GTP cleanup (`NmGnbNgapToGtp::UE_CONTEXT_RELEASE` with the token and
epoch) and withholds UE Context Release Complete. RRC acknowledges with `NmGnbRrcToNgap::AN_RELEASE_COMPLETE` only after
its real cleanup finishes (`releaseConnection`/`closeBearer`; a context with no active radio resources acknowledges
immediately, and the 1500 ms bounded release deadline guarantees an acknowledgement). GTP acknowledges with
`NmGnbGtpToNgap.ueReleased` only after `handleUeContextDelete` has removed every session, downlink TEID mapping, AMBR and
rate-limiter state and deleted the UE context.

`finishReleaseIfComplete` sends UE Context Release Complete only when both acknowledgements match the pending token and
epoch; it preserves the original AMF/RAN UE NGAP IDs and uplink stream (the context still exists at that point) and then
deletes the NGAP context and retires the transaction. A stale, mis-tokened or duplicated acknowledgement is ignored and
never completes another or a newer release. A duplicate UE Context Release Command while a transaction is pending is
ignored (no second cleanup, no second Complete). A failed/vanished context retires the transaction without fabricating a
success response.

## Deterministic evidence

`test/nr/gnb/ngap.cpp` exercises `resolveUe` and the context registry directly (via a narrow test-only probe) for:
correct AMF + RAN id; correct AMF + AMF id; matching pair; wrong AMF + RAN id; wrong AMF + AMF id; wrong AMF + matching
pair; mismatched pair; unknown RAN id; unknown AMF id; empty pair; the same numeric AMF id isolated per association;
AMF id zero vs the `-1` sentinel; first-assignment binding; scoped AMF lookup; and idempotent UE/AMF deletion with
same-id recreation. All assertions check concrete state, never logs.

## Multi-AMF association isolation (minimal fixture)

`tools/nr-deterministic-integration.py` scenario `multi-amf-isolation` uses a two-AMF gNB configuration (two NG
associations on 127.0.0.3:38412 and :38413) and the peer's `runMultiAmfIsolation` mode: it completes NG Setup on both
associations, registers one UE, discovers which association carries it by probing both for the Initial UE Message, then
sends a UE Context Release Command for that UE's RAN/AMF identifiers on the **other** association. The gNB resolves the
identity strictly inside the incoming association and refuses with an Error Indication; the original UE on its own
association is still intact (it then releases normally and the barrier completes). Verified 3/3 on fresh processes. This
proves AMF-association-scoped identity isolation on the real gNB.

## Explicit unsupported cases (this increment)

- **Duplicate UE Context Release is verified** multiprocess (scenario `release-duplicate`, isolated 3/3): a repeated
  Release Command while pending is ignored (single cleanup, exactly one Release Complete) and a command after completion
  yields an Error Indication (no resurrection). Deterministic unit tests cover stale/duplicate acknowledgements.
- **Legacy (non-bearer-aware) UE Context Release is verified** multiprocess (scenario `release-legacy`, isolated 3/3):
  the same completion barrier applies on the real legacy profile (empty fixture profile, no RLS bearer), the Release
  Complete is correctly addressed and sent only after both actual cleanup acknowledgements, and no context is leaked.
- **Release during pending activity: acceptance-point witness + same-oracle positive/negative — isolated; user-plane
  live-resource control PARTIAL** (scenarios `release-during-pending-activity` 3/3 and `release-after-setup-failure` 1/1,
  plus ASan/UBSan and Coverage; witness build `RANWEAVE_NGAP_RELEASE_WITNESS=ON`, default off). The gNB appends a
  read-only witness line at the real release-acceptance point (`beginContextRelease`, before the pending data
  transaction is cancelled) and at the RRC-ack, GTP-ack and Release-Complete points. A shared validator
  (`tools/nr_pending_release_witness.py`) joins the witness to the peer-decoded N2 evidence of the SAME `run_id` and
  applies ONE pending predicate: the positive scenario requires it true (the gNB still held a matching pending data
  transaction when it accepted the Release Command) while the negative control requires it false with an explicit reason
  (`no_pending_data_transaction`), and separately that the release itself reached a normal terminal outcome (`case_ok`).
  Corpus correction kept: the previous `drb-timeout` reuse *dropped* the completion and released only *after* failure;
  the corrected positive path *holds* it so the transaction is genuinely pending, and positive and negative now go
  through the same acceptance-point predicate. Deterministic unit tests prove the acceptance-point cancellation and that
  a late RRC DRB result for the cancelled transaction is a no-op (no Setup Response, no resurrection) and does not block
  the barrier. **HONESTY / LIMITS:** the earlier blanket "no stale delivery / TEID reinstallation" claim is
  **downgraded to PARTIAL** — this round proves the NGAP data transaction is cancelled and a late RRC result is inert,
  but it does **not** run an independent protected user-plane (D10) positive control, nor snapshot live
  GTP/RRC/AS/limiter indices before/after the release, so user-plane stale-delivery immunity is NOT_OBSERVED. The bounded
  observation is the peer's 600 ms post-Complete quiet window under a 15 s hard deadline; "a required late event was
  actually processed before the quiet window" is not yet event-sourced. `release-after-setup-failure` must no longer be
  cited as proof of the data plane.
  - **Target-transaction attribution + provenance/scenario CI witness (schema `ngap-release-witness/4`)**: a read-only
    `setup_anchored` event is emitted at the real setup-registration point (`session.cpp`, before `m_pendingData.emplace`)
    with the local data token/epoch, owner (assoc/RAN/AMF/ctx) and target PSI; the acceptance snapshot is joined to THAT
    anchor, so the acceptance snapshot never proves "this is the original setup" by itself. The shared validator
    (`tools/nr_pending_release_witness.py`, schema v4) is fail-closed: it rejects bad JSON / unknown schema / missing or
    duplicate/conflicting authoritative records; binds every ACK and the Complete to the same run_id AND owner ctx_id
    AND token/epoch; requires the strict single-process order anchor < acceptance < each ACK < Complete; requires the
    setup anchor to carry the SAME owner as the acceptance; and for the negative control requires the peer's actually
    decoded failed-to-setup PSI (not a constant) to equal the target and to precede the Release send record. It records a
    provable finite window with single-peer-monotonic-ns endpoints (`window_start_ns`/`window_target_ns`/`window_hard_ns`/
    `window_end_ns`); only `end=quiet_full`, quiet target reached within the 10 ms slack, and `end_ns <= hard_ns` (within
    the 15 s hard budget) with zero unexpected passes; a truncated/hard-deadline/over-budget window is INVALID. It also
    binds the peer SENT record (after a real send) before RECV, requires recv UE-id+sinfo_stream == accept owner and
    sent stream, rejects a positive carrying a target failed record, and enforces canonical case/slot in the batch. It outputs `evidence_valid / target_pending / case_ok / verdict / reason`; invalid evidence is
    INVALID/INSUFFICIENT, never a business "false". A v2 package is unknown-schema INSUFFICIENT and never a new-gate PASS.
    `tools/nr_witness_batch.py` independently enforces exactly 3 positive + 1 negative, four unique run_ids,
    manifest/dir mode agreement and full re-validation; `witness-pos/run-*` glob counts are never trusted. Default-OFF
    builds carry no witness code and keep the marker checks; the witness build (`RANWEAVE_NGAP_RELEASE_WITNESS=ON`) is an
    additional CI step. Offline self-test `tools/nr_witness_selftest.py` rejects the four previously-accepted invalid
    synthetic inputs (cross-run/ctx ACK, substituted setup owner, ACK-before-acceptance, conflicting duplicate peer
    records) plus missing-send / wrong-failed-PSI / truncated-window / old-schema. **CI root-cause correction:** the first
    hosted red (run `50235796147`) was a **Permission denied** reading `ngap-witness.jsonl` / writing `validator.json`
    (sudo-owned evidence dirs), not a 30-minute timeout; the fix hands those dirs back to the runner and whitelists the
    upload. Old v3 packages are INSUFFICIENT and never a new-gate PASS; the earlier 599 ms samples stay under the old
    590 ms floor and are not re-judged.
- **Internal UE context ID actual reuse:** `BLOCKED_BY_DESIGN`. The gNB internal UE id is allocated by
  `src/nr/gnb/rls/udp_task.cpp` (`int ueId = ++m_newIdCounter;`, initialised once and never reset), so it is never reused
  within a live process; the RAN UE NGAP id (`++m_ueNgapIdCounter`) is likewise monotonic. Deterministic same-id
  recreation and stale-ack isolation are covered in `test/nr/gnb/ngap.cpp`; a literal same-internal-id second context
  cannot be reached without restarting the gNB or weakening production allocation.
- **Sequential-context isolation is multiprocess verified** (scenario `release-sequential-context-isolation`, isolated
  3/3): two sequential real UE lifecycles (register→release A, then a second real UE register→release B) run in the
  **same gNB process**; B is independent (distinct internal id, epoch, RAN id and release transaction) and A's completed
  release does not affect B. This provides the sequential-isolation evidence required for the `BLOCKED_BY_DESIGN`
  substitute contract; it is not a literal same-internal-id reuse proof.
- **Real-core NGAP lifecycle (WP G real core / reset):** `BLOCKED_AUTHORIZATION`.
