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

## APER length branch and the asn1c defect (root cause)

`UE-associatedLogicalNG-connectionList` is `SET SIZE(1..maxUEassociatedLogicalNG-
connections=65536) OF ...` (TS 38.413 V18.4.0 §9.3.3.25). The protocol upper bound
**65536 is preserved** — it is *not* shrunk. asn1c 0.9.29 generates
`{ APC_CONSTRAINED, 16, -1, 1, 65536 }` for that size; the `effective_bits = -1`
makes the two directions disagree:

- `constr_SEQUENCE_OF.c:266` encoder: `if (ct && ct->effective_bits >= 0)` is false,
  so it falls through to `aper_put_length(po, -1, count)` — the general
  length-determinant branch (short form: 1 octet for small counts).
- `constr_SET_OF.c` `SET_OF_decode_aper`: `if (ct && ct->effective_bits >= 0)` is
  false, so it calls `aper_get_length(pd, range=65536, ebits=-1, ...)`; because
  `range <= 65536`, that is `aper_get_nsnnwn(range=65536)` — a 2-octet
  constrained count.

Fix: declare `effective_bits = 16` while keeping `{ APC_CONSTRAINED, 16, 16, 1,
65536 }`. The encoder then takes `aper_put_length(po, range=65536, count - lb)` →
`aper_put_nsnnwn(range=65536)` (aligned 2-octet, `count-lb`), matching the decoder
and asn1c-based NGAP peers. Only this one generated constraint changed; the protocol
range stays 1..65536. (Removing the earlier wrong claim: the 65535 vs 65536 bounds
are *not* asserted to encode identically — the encoder/decoder branch is what the
fix restores, and the standard 65536 is kept.)

## Independent APER interoperability

`tools/nr_partial_reset_aper.py` is a from-scratch (pure-Python, independent of the
C asn1c runtime) APER codec for exactly this subset (NGReset initiating /
NGResetAcknowledge successfulOutcome, ProtocolIE-Container, ResetType CHOICE,
the SIZE(1..65536) list, and the item's optional 40-bit AMF / 32-bit RAN IDs).
It was validated both directions against the candidate: its encoded 1-item and
ordered multi-item NG Reset are byte-identical to the candidate's wire bytes, and
it decodes the candidate's actual `NGResetAcknowledge` bytes to the expected ordered
item list (unknown IDs and presence preserved). `test/nr/gnb/ngap.cpp` APER-1 feeds
the reference-generated golden bytes through the gNB's real `handleSctpMessage`
decode + dispatch. APER-2 dumps the candidate ACK (`RANWEAVE_RESET_APER_ACK_DUMP`)
and `--decode-ack` reads it. Wire rules (X.691): nsnnwn(range 65536) 2-octet count;
range_bits>16 integers use the bit-length prefix + aligned big-endian octets.

## Owner/attempt provenance and lifecycle freezing

A received request records its immutable attempt generation and token. The
`NGResetAcknowledge` is sent only while that exact generation is still the current
ready association (checked immediately before the send, and the outbound
`SEND_MESSAGE` carries the original generation through the SCTP send guard); a
stale attempt's ACK is dropped. `handleAssociationShutdown` calls
`clearResetStateForAmf`, unhooking the retired attempt's pending requests/waiters so
no old ACK aggregates into a newer attempt. Entering reset freezes the old UE's
`m_pendingData`, `m_pendingContext` and `m_pendingUeRate` (plus `m_pendingRelease`
adoption), and a UE Context Release Command for a UE already owned by an
in-progress reset is ignored, so no second cleanup or `UEContextReleaseComplete`
is produced. The ACK is emitted only after the matching GTP ack and the NGAP UE
context (UE NGAP IDs) are removed; radio cleanup runs independently.

## Tests

Component (`test/nr/gnb/ngap.cpp`, real `NgapTask` + `handleSctpMessage`
APER-decode dispatch, ordered synthetic receipts):
`--test-case="nr/gnb/ngap:*reset*,nr/gnb/ngap:*Reset*,nr/gnb/ngap:*APER-1*,nr/gnb/ngap:*OWNER-1*,nr/gnb/ngap:*LIFECYCLE-1*"`
— dispatch on the ready association and peer untouched; AMF-only/RAN-only/dual/zero
resolution; unknown/mismatch/cross-assoc/unbound/both-absent never touch a UE; ACK
ordered echo (unknown included) with one cleanup per UE; ACK withheld until NG
retire and not gated on radio cleanup; adopt-in-progress-release without a Release
Complete; full (nG-Interface) reset not executed as partial; independent APER request
decoded by the real dispatcher; old attempt's reset does not ACK on a newer attempt;
entering reset freezes pending data/context/rate. Independent tool:
`tools/nr_partial_reset_aper.py --selftest | --encode-request | --decode-ack <hex>`.

## Limitations

- Real dual-UE multiprocess positive + no-reset control (B original bearer before/
  after, A fresh re-access and real UL/DL, single NG Setup / no SCTP
  re-establish) is `NOT_RUN` this round.
- Full (whole-interface) NG Reset, gNB-initiated reset, inter-RAT, multi-AMF,
  continuous in-window continuity, TEID value reuse and real core remain out of
  scope.
