# NR NGAP UE Context Identity & Release Lifecycle

Status: partial closure. The AMF-association-scoped UE identity, AMF UE NGAP ID zero support, idempotent UE/AMF
context deletion and the **UE Context Release completion barrier** are `DETERMINISTICALLY_VERIFIED` (the barrier is
additionally exercised by the existing multiprocess release paths). A minimal **two-AMF association-isolation** fixture is
`MULTIPROCESS_VERIFIED` (isolated 3/3): a UE Context Release driven on the non-owning association is refused with an
Error Indication and the original UE on its own association is unaffected. The remaining dedicated multiprocess release
campaigns (WP E: duplicate / pending-activity / UE-id-reuse / legacy) are **`NOT_IMPLEMENTED`**. Real-core NGAP lifecycle
remains `BLOCKED_AUTHORIZATION`.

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
- **Remaining dedicated multiprocess release campaigns (WP E): release-during-pending-activity, internal UE-id reuse and
  the legacy (non-bearer-aware) release profile are `NOT_IMPLEMENTED` as dedicated multiprocess scenarios.** They need,
  respectively, a fixture that can deterministically hold a UE in a mid-procedure pending state, a second real UE attach
  to exercise internal-id reuse after deletion, and a legacy-profile release orchestration; none is exercised here.
  Pending-map cancellation on context deletion and same-id recreation are covered deterministically (unit).
- **Real-core NGAP lifecycle (WP G real core / reset):** `BLOCKED_AUTHORIZATION`.
