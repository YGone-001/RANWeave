# NR gNB — AMF-initiated Full NG Reset (nG-Interface / reset-all) with dual-UE recovery

Status: `ACCEPTED_IN_ISOLATED_MULTIPROCESS` for the single-AMF, AMF-initiated **Full** NG Reset on
the current READY N2 association, with two normal simulated UEs reset and re-accessed. Real core and
multi-AMF/failover remain out of scope. This record covers `src/nr/gnb/ngap/reset.cpp` (the Full
branch added on top of the Partial path) and is the whole-interface companion of
[nr-ngap-amf-initiated-partial-reset](nr-ngap-amf-initiated-partial-reset.md).

## Standard semantics (TS 38.413 V18.4.0 §8.7.4.1/§9.2.6.11/§9.3.3.25)

NG Reset is AMF-initiated on non-UE signalling stream 0. `ResetType` is a CHOICE:
`nG-Interface` (= `ResetAll`, value `reset-all`) means **Full** — reset all UE-associated logical NG
connections of the NG interface; `partOfNG-Interface` means Partial with an explicit list. `Cause` is
mandatory. The Full ACK (`NGResetAcknowledge`, successfulOutcome procedure 20) carries **no** Partial
target list: the connection-list IE must be strictly absent; a present-empty IE is rejected too.

## gNB behaviour

- Shared **mandatory Cause** check for both Full and Partial; Full requires `nG-Interface` =
  `reset-all`; a non-ready AMF, a missing Cause/ResetType or an unsupported combination is ignored /
  error-indicated and touches no UE (never executed as Partial).
- **Implicit Full target set**: a snapshot of every current UE-associated logical NG connection whose
  `associatedAmfId` is the receiving AMF/attempt. Never the whole gNB, another AMF/association, or a
  UE admitted after the request; no fabricated targets.
- Reuses the existing reset-owned cleanup: `beginResetCleanup` freezes the old UE's
  pendingData/pendingContext/pendingUeRate, adopts an in-progress normal release (suppressing its
  `UEContextReleaseComplete`), and retires RRC+GTP under a distinct reset transaction. Existing
  Partial and normal release behaviour are unchanged.
- **Full ACK** is sent on the original non-UE association/attempt once **every** selected UE's NG
  resources and UE NGAP IDs are actually removed (GTP ack + NGAP context delete). It carries no list
  IE at all (strictly absent, present-empty rejected), no `UEContextReleaseComplete`, no NG Setup /
  reconnect. Radio (RRC) cleanup may complete after the ACK and is proven separately. `no targets` →
  one Full ACK.
- Attempt ownership: the request binds the receiving attempt `generation`; if the association retires
  first the ACK is dropped and `clearResetStateForAmf` unhooks pending/waiters. Overlapping legal Full
  requests each get their own ACK without double-cleaning the same UE. Inbound ACK waiters remain in
  `m_resetWaiters` and are settled independently from any gNB-initiated outbound operation; the shared
  ownership fix is recorded in [nr-ngap-gnb-initiated-partial-reset](nr-ngap-gnb-initiated-partial-reset.md).
- Shared APER: the `SIZE(1..65536)` list length stays the standard general length determinant
  (see the Partial record); no range change.

## Protection attribution (independent)

For the dual-UE multiprocess acceptance, each relay stamps a deterministic **per-UE capture
generation** that increments only on a genuine re-access (new RLS source address). DRB frames are
sealed per `(capture_generation, direction, drb, epoch, sn)`, so pre-Reset frames (gen 0) decrypt with
the snapshotted old key and post-Reset frames (gen 1) with the fresh key — independent of the
(epoch-reset-prone) radio epoch or the (possibly reused) STI. This is additive to the shared
`DataOracle` (`decode_packets_gen`); the default `decode_packets` path is unchanged.

## Tests

- Components (`test/nr/gnb/ngap.cpp`): FULL-01 (both UEs retired, ACK only after all NG retire, no
  list), FULL-02 (no-target one ACK + other-owner untouched), FULL-03 (adopt in-progress release +
  freeze), FULL-04 (overlapping Full, one ACK each, no double cleanup), FULL-05 (retired attempt
  drops ACK, old resources retired), FULL-06 (missing Cause ignored). + existing reset/APER/OWNER/
  LIFECYCLE cases.
- Independent APER: `tools/nr_partial_reset_aper_pycrate.py --encode-full-request` → complete legal
  Full NGReset `0014000e000002000f400200000058000100`; `--decode-ack` returns `[]` for a Full ACK.
- Multiprocess (isolated, full-bearer, one NG Setup): `d10-full-reset` positive **3/3** and
  `d10-full-reset-control` **1/1**; each positive binds a-pre/{ul,dl}, a-post/{ul,dl},
  b-pre/{ul,dl}, b-post/{ul,dl} via per-lifecycle protection decrypt; both UEs re-access as fresh
  contexts (same gNB/AMF/SCTP), no rebuild; `d10-partial-reset` representative regression 1/1.
  Evidence: `reports/evidence/nr-ngap-full-reset-dual-ue-recovery/{positive,control,partial-regression}`.

## Limitations

- Full (whole-interface) reset is verified only in the single-AMF isolated simulated environment; no
  multi-AMF/failover, no real 5GC/AMF, no gNB-initiated/cross-direction reset. Real core `NOT_RUN`.
- TEID/ID value reuse is not fabricated; new lifecycles may use any actually-assigned values.
