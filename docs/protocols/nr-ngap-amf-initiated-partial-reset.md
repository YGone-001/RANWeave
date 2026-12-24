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

## APER length encoding per ITU-T X.691 §11.9.3 and the asn1c defect (root cause)

`UE-associatedLogicalNG-connectionList` is `SEQUENCE SIZE(1..maxUEassociatedLogicalNG-
connections=65536) OF ...` (TS 38.413 V18.4.0). Because the size upper bound `65536`
is **not < 64K**, X.691 §11.9.3 prescribes the **general length determinant** for its
length (for small counts a single octet), *not* a fixed 16-bit constrained count. The
protocol bound `1..65536` is preserved (never shrunk). asn1c 0.9.29 generates
`{ APC_CONSTRAINED, 16, -1, 1, 65536 }`, which makes the two directions disagree:

- encoder (`constr_SEQUENCE_OF.c` `SEQUENCE_OF_encode_aper`): with `effective_bits<0`
  it falls through to `aper_put_length(po, -1, count)` — the general length
  determinant, i.e. the **standard** form;
- decoder (`SET_OF_decode_aper` / `SEQUENCE_OF_decode_aper`): `aper_get_length(pd,
  range=65536, ...)` maps `range<=65536` to `aper_get_nsnnwn(range=65536)` — a
  2-octet constrained count, i.e. the **wrong** form.

Confirmed with the independent Pycrate NGAP APER implementation: a 1-item partOf list
is `40 01 20 0a` (length determinant `01`), and a complete Cause+ResetType NG Reset is
`00140011000002000f40020000005800044001200a`. (This retracts the previous round's
`effective_bits=16` / 65535 attempt, which produced the non-standard 2-octet NSNNWN.)

**Fix** (`src/nr/gnb/ngap/reset.cpp`, `ngap_partial_reset_aper_length_fix()`): clear
this single type's PER size-constraint mapping (`encoding_constraints.per_constraints
= nullptr`) at process start (called from the `NgapTask` constructor so it precedes any
inbound decode), so both encode and decode use the general length determinant — the
standard §11.9.3 branch. The declared ASN bound stays `1..65536`; the semantic 1..max
bound is enforced by the partial-reset handler (non-empty request list / item checks).
Only this one type is affected; no protocol range change.

## Independent APER interoperability (Pycrate)

`tools/nr_partial_reset_aper_pycrate.py` uses the **external Pycrate NGAP ASN.1
implementation** (not the repository's C asn1c, and not any re-implementation of the
project's own branch) to (a) encode a complete, legal NG Reset carrying the mandatory
**Cause + ResetType (partOfNG-Interface)** and (b) decode the candidate's actual
`NGResetAcknowledge`. `test/nr/gnb/ngap.cpp` APER-1 feeds the Pycrate-generated
golden bytes through the gNB's real `handleSctpMessage` decode + dispatch; APER-2
captures the candidate ACK (`RANWEAVE_RESET_APER_ACK_DUMP`) and Pycrate decodes it to
the expected ordered item list. The previous from-scratch Python codec that mimicked
the project's wrong NSNNWN branch is removed and is not used for acceptance.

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
`tools/nr_partial_reset_aper_pycrate.py --selftest | --encode-request | --decode-ack <hex>` (needs Pycrate on PYTHONPATH).

## Multiprocess verification (isolated)

D10 dual-UE full-bearer fixture (`runDualUe` mode `partial-reset` + `partial-reset-control`;
scenarios `d10-partial-reset` / `d10-partial-reset-control` in `tools/nr-deterministic-integration.py`):
- **Positive 3/3**: peer sends a standard Partial NG Reset selecting A on stream 0; the gNB
  retires A's NGAP/GTP and RRC resources ("Releasing RRC connection for UE[1]" + "signalling
  bearer resources cleared UE[1]") and answers `NGResetAcknowledge` owner-correct; A's UE process
  is restarted (fresh RAND -> fresh K_AMF/K_gNB so the AS layer does not refuse key reuse) and
  re-accesses as a new UE with bidirectional real UL/DL; B keeps its original DRB/PSI/QFI/UL-DL
  TEID before and after with independent protection decrypt and no rebuild (ue2 "NR UE DRB
  active" == 1, gnb "UE[2] new signal detected" == 1); a single NG Setup / SCTP association is kept.
- **No-Reset control 3/3**: A and B both keep their original bearers with bidirectional UL/DL
  before/after; no Reset is sent; B criteria identical (no rebuild).
- Evidence: `reports/evidence/nr-d10-partial-reset/{positive,control}/` (peer/gnb/ue logs,
  `d10-protection-bind.json`, `binaries.sha256`); independent APER in
  `reports/evidence/nr-ngap-partial-reset-interop/`.

## Limitations

- Full (whole-interface) NG Reset, gNB-initiated reset, inter-RAT, multi-AMF, continuous
  in-window overlap, TEID value reuse and real core remain out of scope.

## Related: Full (nG-Interface / reset-all) NG Reset

The whole-interface companion (implicit all-UE target on the receiving AMF/attempt, Full ACK with no
Partial list, dual-UE recovery, per-UE capture-generation protection) is documented in
[nr-ngap-amf-initiated-full-reset](nr-ngap-amf-initiated-full-reset.md). Both share the mandatory
`Cause`/`ResetType` handling, the reset-owned cleanup/freeze/adoption and the standard `SIZE(1..65536)`
APER length.
