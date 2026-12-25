# NR gNB — AMF Configuration Update, correct ACK/Failure, and UE continuity

Status: `ACCEPTED_IN_ISOLATED_MULTIPROCESS` for one current READY AMF and one NG-C/SCTP association, covering
supported application metadata (AMF Name, Relative AMF Capacity, Served GUAMI List and PLMN Support List including
S-NSSAI support), ordinary metadata-only ACK without TNL result lists, an explicit unsupported-TNL Failure, and
continuity of an existing UE plus ordinary subsequent access by a second UE. One READY AMF only; no real core, TNL
management, general multi-AMF selection or slice-routing claim.

## Standard semantics (TS 38.413 V18.4.0 §§8.7.3.1–.4, §§9.2.6.7–.9)

`AMFConfigurationUpdate` (procedure 0, initiating message, criticality reject) is an AMF-to-NG-RAN non-UE-associated
procedure carried on the current association's stream 0. It belongs to the current READY attempt. An accepted
request receives `AMFConfigurationUpdateAcknowledge` (`successfulOutcome`, procedure 0); a rejected request receives
`AMFConfigurationUpdateFailure` (`unsuccessfulOutcome`, procedure 0) with its mandatory `Cause` and no fabricated TNL
result. Existing UE-related contexts are unaffected by metadata publication.

Omitted metadata fields keep their previous values. A supplied Served GUAMI List or PLMN Support List replaces the
whole list, including all nested slices/S-NSSAI entries; removed elements do not survive. When both AMF Name and
Extended AMF Name are present, TS 38.413 requires the AMF Name IE to be ignored. The vendored `Extended_AMFName`
has two optional string forms without a defined precedence; this implementation deterministically prefers the visible
form when both are present and discloses that local choice. `RelativeAMFCapacity` is stored for readback only; it is
not a weighted selector.

A plain metadata-only ACK has **neither** `AMF_TNLAssociationSetupList` nor
`AMF_TNLAssociationFailedToSetupList`: the optional Setup List IE has `SIZE(1..32)` and a present-empty list is
invalid. `CriticalityDiagnostics` is added only when an ignore-and-notify IE or extension was encountered. The
legitimate identical retry is an idempotent whole assignment of the same value (fresh ACK, no list growth or
resource duplication); there is no invented wire transaction identifier and no gNB-initiated retransmission.

## Supported fields, validation and explicit rejection

`NgapTask::stageAmfConfigurationUpdate` (`src/nr/gnb/ngap/interface.cpp`) builds a temporary owned
`NgapAmfConfigSnapshot` from the current `NgapAmfContext` and never mutates the live context while parsing. The
snapshot owns value vectors of `ServedGuami`/`PlmnSupport`; `backupAmfName` is an optional value, so omitted and
present backup names, SST and SD presence are preserved without borrowed pointers or leaks.

| Input IE | Handling and constraints |
|---|---|
| `AMFName` | Supported; ASN.1 PrintableString/`SIZE(1..150)` checked via generated constraints. Ignored when Extended AMF Name is present. |
| `Extended_AMFName` | Supported; visible-form preference when both optional forms exist; ASN.1 constraints checked. |
| `RelativeAMFCapacity` | Supported including valid `0`; ASN.1 `0..255`. Omitted keeps prior value. |
| `ServedGUAMIList` | Whole-list replacement; non-empty, `1..256`; semantic BCD PLMN check (three octets, digits, 2/3-digit MNC filler rules), GUAMI region/set/pointer and optional backup AMF Name. |
| `PLMNSupportList` | Whole-list replacement; non-empty PLMN list `1..12`, each Slice Support List `1..1024`; semantic PLMN, SST one octet, optional 3-octet SD presence/value preserved. |
| `AMF_TNLAssociationToAddList` / `RemoveList` / `UpdateList` | Structurally ASN.1-constrained, but TNL modification is unsupported: after validating other structure, any TNL IE yields Failure with `Cause = transport/unspecified`, mandatory Cause only, no TimeToWait and no metadata commit. No actual TNL operation is performed. |
| Known nested extensions | `NPN_Support` / `ExtendedSliceSupportList` reject-criticality nested content is rejected with `protocol/abstract-syntax-error-reject` and diagnostics; `OnboardingSupport` and known `GUAMIType` ignore extensions are ignored without changing the represented metadata. |
| Unknown protocol IEs | TS 38.413 §10.3.5 criticality: `reject` -> Failure with `protocol/abstract-syntax-error-reject` plus CriticalityDiagnostics; `ignore-and-notify` -> ignore, add diagnostics to ACK; `ignore` -> ignore silently. |

Known metadata IEs must be encoded in the ASN.1 order and at most once; duplicate/out-of-order IEs, wrong
criticality or malformed value tags fail with a falsely-constructed/syntax Cause. Invalid PLMN semantics use
`protocol/semantic-error`. Unknown TNL shapes never leak a partial metadata update.

## Ownership, staging, ACK preparation and publication order

`NgapTask::receiveAmfConfigurationUpdate` is reached from the production NGAP dispatch in
`src/nr/gnb/ngap/transport.cpp`, which passes the AMF context's immutable current `generation` and SCTP stream. A
non-zero stream, zero/stale generation, non-`CONNECTED` state or non-`ngapReady` context is ignored without mutating
state or sending a response. Other AMFs and UE records are untouched.

On an accepted supported request, the sequence is:

1. Parse and validate the whole supported request into a staged snapshot (live context untouched).
2. Construct and validate/encode the ACK, including ASN.1 constraints and APER, into `NgapPreparedNonUe`. If
   preparation fails, the live metadata stays unchanged and a lawful Failure is attempted if the response can still
   be prepared/enqueued.
3. `publishAmfConfigUpdate` revalidates the same current owner/generation/READY state, saves the previous snapshot,
   commits the staged value objects and pushes an SCTP `SEND_MESSAGE` bound to that generation via the prepared
   non-UE path. If the SCTP task queue rejects the response, the previous snapshot is restored and no success ACK is
   delivered.
4. The SCTP task applies its existing attempt/send guard; the synthetic peer's actual receipt is evidence of socket
   delivery. Local commit, ACK preparation, queue acceptance, SCTP send and peer receipt are distinct layers; no
   distributed transaction is claimed.

`sendNgapNonUeAttempt` is preserved as the prepare+enqueue wrapper for other callers. `NgapPreparedNonUe` is a narrow
prepared encoding boundary only: it owns the encoded bytes, XER preview, stream 0 and generation binding.

## Metadata readback and actual selection consumers

`nr-cli -e amf-info <id>` serializes the real `NgapAmfContext` through the existing typed JSON/YAML path
(`src/nr/gnb/types.cpp`): exact name, capacity, Served GUAMI entries (PLMN, region-id, set-id, pointer, optional
backup marker) and PLMN Support entries (PLMN and S-NSSAI SST/SD, with `null` for absent optional values). Value
ownership changes keep this readback exact rather than echoing a fixture value.

Actual consumers in `src/nr/gnb/ngap/nnsf.cpp` are deliberately narrow:
- `NgapTask::servesTmsi` matches only GUAMI AMF Set ID and AMF Pointer (the S-TMSI fields); it does not use PLMN,
  capacity or backup AMF Name.
- `NgapTask::supportsSlice` matches only SST across all PLMN Support entries; it does not use PLMN or SD.
- `selectAmf` prefers an S-TMSI match, then an SST match, then falls back to any connected AMF. A one-AMF B success
  therefore demonstrates ordinary subsequent access and exact readback/predicates, not multi-AMF routing, PLMN/SD
  selection or capacity weighting.

## UE and shared-policy continuity

Configuration publication changes only application metadata owned by the AMF context. Existing UE contexts, AS keys,
radio epochs, DRBs, PSI/QFI, TUN and GTP TEIDs, Overload policy/freeze state and Full/Partial Reset admission guards
are not modified. The isolated positive proves sampled protected UL/DL on A's original bearer before, between and
after the update/failure phases and a fresh ordinary registration/PDU/DRB/protected traffic by B on the same single
NG Setup. It does not claim continuous zero-interruption across the entire procedure or a reachable exact
commit-to-ACK window; the bounded sampled windows are recorded as such.

## Tests, independent wire verification and limits

- Component cases in `test/nr/gnb/ngap.cpp`:
  `nr/gnb/ngap: AMF configuration update ACK is legal, applies exact metadata, and is readable`,
  `... preserves omitted fields and replaces complete lists`,
  `... TNL/invalid requests fail atomically and later lawful updates work`,
  `... belongs to the current READY stream-0 attempt only`, and
  `... consumers see exact guards, slices, and readback without relying on fallback`.
  They exercise production dispatch/codec, legal ACK shape, exact nested presence/bounds/idempotence, TNL Failure
  atomicity, narrow prepare/queue failure seams, stale/wrong-stream/other-owner lifecycle, and actual predicates.
- Independent Pycrate verification (`tools/nr_partial_reset_aper_pycrate.py --selftest` and
  `--verify-amf-config --config-kind full|capacity|tnl --request-hex ... --response-hex ... --expected-outcome ...`)
  independently encodes normal requests and decodes the actual peer-received production ACK/Failure: procedure 0,
  outcome, absent TNL result IEs, exact fields/presence/list replacement, mandatory Failure Cause
  `transport/unspecified` and no TimeToWait. Synthetic fixture requests are sent as real SCTP stream-0 bytes through
  the production decode/dispatch path; responses are production wire bytes consumed by the peer, not fixture-made ACK.
- Isolated multiprocess: `tools/nr-deterministic-integration.py --full-bearer --scenario amf-config-update` runs
  production `nr-gnb` + two independent real `nr-ue` processes, real TUN, synthetic AMF/UPF peer, both relays/oracles,
  same one READY association/NG Setup; `amf-config-update-control` runs the same ordinary dual-UE access with no
  configuration update and unchanged `amf-info`; `overload-start-stop` is the prior-stage representative regression.
  Raw local evidence lives under `reports/evidence/nr-ngap-amf-configuration-update/` and is ignored, not committed.

Real core qualification is `REAL_CORE=NOT_RUN / OUT_OF_SCOPE`. Actual TNL Add/Remove/Update, AMF Status Indication,
backup/failover, multi-AMF weighted selection, general slice policy, RAN configuration update and real network or
subscriber access are not implemented or claimed.