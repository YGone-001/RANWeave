# NR gNB — AMF-initiated Partial NG Reset (UE context isolation)

Status: control-plane implementation with a deterministic component matrix; the
real dual-UE multiprocess positive/control gate is `NOT_RUN` this round (see
Limitations). Real core is out of scope. This record covers the gNB receive path
for an AMF-initiated `NGReset` with `ResetType = partOfNG-Interface` in
`src/nr/gnb/ngap/`.

## Scope

Only an AMF-initiated **partial** NG Reset on a current, ready NG association is
handled. A full (`nG-Interface`) reset, gNB-initiated reset, inter-RAT / cross
direction reset, multi-AMF/failover, SCTP reconnect and TEID reuse are out of
scope and are not silently downgraded to a partial reset.

## Dispatch and ownership

- `transport.cpp` dispatches `ASN_NGAP_InitiatingMessage__value_PR_NGReset` to
  `NgapTask::receiveNgReset`. Because `NGReset` carries no `UE-NGAP-IDs` IE, the
  existing `handleSctpStreamId` requires it on SCTP stream 0 (non-UE signalling);
  a wrong stream is refused. `NgapTask::onLoop` has already rejected any SCTP
  event whose attempt generation is not the current one.
- `receiveNgReset` only acts while the AMF context is `CONNECTED` and
  `ngapReady`; it never tears down the SCTP association, never redoes NG Setup,
  and never opens a second attempt.
- Each list item's on-wire identity (AMF-ID presence/value, RAN-ID
  presence/value) is captured read-only and kept **separate** from the actual
  cleanup targets. Resolution uses `resolveUe` and accepts only
  `UeLookupStatus::Found` — it never binds an unassigned AMF UE NGAP ID and never
  emits a per-UE Error Indication. AMF-only, RAN-only, both-consistent and a
  valid `AMF-UE-NGAP-ID = 0` all resolve; unknown, cross-association, mismatch,
  unbound (-1) and both-absent items modify no UE. A both-absent item names
  nothing and is ignored (not echoed).

## Cleanup and Reset Acknowledge

- Once a live UE is selected, a reset-owned cleanup transaction is started:
  any in-flight PDU-session data transaction is cancelled, then the real RRC
  (`AN_RELEASE`) and GTP (`UE_CONTEXT_RELEASE`) tasks retire radio and
  NG/user-plane resources under a reset transaction identity that is distinct
  from normal UE Context Release tokens.
- A `CONNECTION_CLOSE`/`UEContextReleaseComplete` is **not** emitted for a reset
  target. When a normal UE Context Release is already in progress for the same
  UE, the reset **adopts** it (`PendingRelease::resetSuppressed`) and suppresses
  that release's `UEContextReleaseComplete`; the context is retired once, without
  a second cleanup.
- The NG Reset Acknowledge is sent to the original association once every matched
  target's NG resources and UE NGAP IDs have actually been removed (GTP
  acknowledgement received and the NGAP UE context deleted). Per the standard,
  radio-resource cleanup is **not** an ACK gate: the RRC release runs
  independently and its completion is not awaited. The UE-associated logical NG
  connection list IE is optional and carries the ordered on-wire echo (presence
  and value) of every request item that carried at least one ID, unknown items
  included. A duplicate internal receipt / late acknowledgement cannot emit a
  second ACK or a stray Release Complete.

## asn1c PER note

`UE-associatedLogicalNG-connectionList` is `SET SIZE(1..maxUEassociatedLogicalNG-
connections=65536) OF ...`. This asn1c emits `{ APC_CONSTRAINED, 16, -1, 1, 65536 }`
for that size constraint; the upper bound `65536` overflows the 16-bit PER count
and the encoder silently degrades to a length-prefixed form the `aper_decode`
rejects. The generated constraint was corrected to `{ APC_CONSTRAINED, 16, 16, 1,
65535 }` (only this type is affected; the practical UE count per gNB is far below
65535 and the 16-bit encoded bytes are unchanged for counts <= 65535). This is a
localised correction of an asn1c constraint-overflow defect, not a protocol change.

## Tests

Component (`test/nr/gnb/ngap.cpp`, real `NgapTask` + `handleSctpMessage`
APER-decode dispatch, ordered synthetic receipts):
`--test-case="nr/gnb/ngap:*reset*"` — dispatch on the ready association and peer
untouched; AMF-only/RAN-only/dual/zero resolution; unknown/mismatch/cross-assoc/
unbound/both-absent never touch a UE; ACK ordered echo (unknown included) with one
cleanup per UE; ACK withheld until NG retire and not gated on radio cleanup;
adopt-in-progress-release without a Release Complete; full (nG-Interface) reset not
executed as partial.

## Limitations

- Real dual-UE multiprocess positive + no-reset control (B original bearer before/
  after, A fresh re-access and real UL/DL, single NG Setup / no SCTP
  re-establish) is `NOT_RUN` this round.
- Full (whole-interface) NG Reset, gNB-initiated reset, inter-RAT, multi-AMF,
  continuous in-window continuity, TEID value reuse and real core remain out of
  scope.
