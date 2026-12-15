# NR RRC Reject Recovery (production multi-process)

Status: `MULTIPROCESS_VERIFIED` (isolated Profile 2, 3/3 fresh process runs). This
record covers the UE behaviour when a real `nmr-ue` sends an RRCSetupRequest for a
CM-IDLE Service Request and the network answers with a valid RRCReject.

## Objective

A registered UE in CM-IDLE that triggers a Service Request must survive an RRC
Reject without corrupting its 5GMM/CM state, NAS security context, ngKSI/TSC, NAS
COUNT or existing PDU sessions, and must later restore the original PDU session
through the real access and user-plane path when the reject is removed.

## Fault injection architecture

The isolated private-namespace RLS relay (`tools/nr_fixture_bearer.py`) sits
between the production `nr-ue` and `nr-gnb` (production SBI/RLS/UDP framing). The
existing gNB barred-cell fixture (`verify_barred()`, byte-level probe) is preserved
unchanged and must keep passing; it is not the UE multi-process verification.

For `service-request-rrc-reject` the relay injects a valid RRCReject as follows:

- It observes the real UE's uplink SRB0 `RRCSetupRequest` (RLS `PDU_TRANSMISSION`,
  `pduType=BEARER`, `BearerFrame` direction=uplink, bearer=SRB0). The first such
  request is the initial registration and is forwarded unchanged; every
  post-registration request is rejected while the injection is active.
- It constructs the reject with the fixture binary's `--encode-rrc-reject`, which
  builds the exact `ASN_RRC_DL_CCCH_Message`/`RRCReject` the production gNB emits
  on a barred cell (`asn1c` `EncodeS`), so the injected message is a valid ASN.1
  PDU, not a byte fixture.
- It frames the reject as a downlink `PDU_TRANSMISSION`: `pduType=BEARER`,
  `pduId=payload=0`, a `BearerFrame` with version 1, direction=downlink,
  bearer=SRB0, and the epoch of the new radio association taken from the uplink
  request. The RLS association STI is the one the UE learned from heartbeat-ack
  (gNB-originated frames) because the uplink SRB0 request may carry a different
  local identity.
- It drops the original `RRCSetupRequest` (never forwarded to the gNB) and injects
  exactly the configured sequence; the orchestration disarms the injection before
  the recovery access. The exact transmitted bytes are recorded in
  `bearer-wire.json` (`rrc-reject-injected`) as evidence.

The production `nr-ue` RRC receives the reject through its normal `receiveRrcReject`
and `handleEstablishmentFailure` path; the production NAS `handleRrcEstablishmentFailure`
aborts the Service Request. No private handler is called directly.

## Procedure (3/3 fresh processes)

1. Initial Registration (production NAS/SRB1, Profile 2 security).
2. Establish PDU Session PSI=1 and a real DRB; verify the UE address 10.70.1.2.
3. Normal RRC Release → CM-IDLE, registered; gNB signalling bearers cleared.
4. A UE Service Request (release-triggered or explicit uplink) sends an
   RRCSetupRequest, which the relay replaces with a valid RRCReject.
5. The real UE RRC reports RRC Reject; NAS aborts the Service Request and returns
   to 5GMM-REGISTERED / NORMAL-SERVICE; T3517 stops.
6. The PDU session, UE address, DNN, ngKSI/TSC and NAS security context are kept.
7. The injection is disarmed and a specification-correct mobile-terminated Service
   Request (Paging) restores the same PSI with a fresh downlink TEID.
8. Bidirectional user-plane traffic on the restored bearer is verified.

## Verified assertions

- UE log: `RRC Reject received`, `RRC Establishment failure`, `Service Request
  aborted by lower-layer failure, returning to MM-REGISTERED`.
- Relay evidence: exactly the configured RRCReject injection(s), zero heartbeat
  suppression, no malformed frames.
- Peer evidence: exactly one `NR-PDU-SESSION psi=1` (no duplicate session),
  `NR-PDU-SESSION-RESTORED psi=1`, and `NR-N3-UPLINK`/`NR-N3-DOWNLINK` for the
  post-recovery payload (real TUN/N3 user plane).
- UE: exactly one `Initial Registration is successful` (no re-registration),
  `Service Accept received` on recovery, NAS security context retained.
- Clean process shutdown and no leaked TUN interface.

The NAS COUNT rollback (single-shot, exactly one increment when the protected
initial message was never transmitted) and COUNT continuity on retry are asserted
by the deterministic suite (`ue/nas/mm/access-failure:*`).

## Evidence

- Production multi-process: `tools/nr-deterministic-integration.py --full-bearer
  --scenario service-request-rrc-reject --repeat 3` (real `nr-gnb`, `nr-ue`,
  `nr-integration-peer`, production RLS/SRB0/RRC/NAS, Profile 2, private netns, real
  TUN). Emits `RANWEAVE-NR-RRC-REJECT-RECOVERY-COMPLETE service-request-rrc-reject`
  once per run.
- Deterministic: `test/ue/nas/mm/access_failure_recovery.cpp`
  (`--test-case="ue/nas/mm/access-failure:*"`).

## Boundaries

Isolated synthetic AMF/UPF only; real-core RRC-Reject campaigns are
`BLOCKED_AUTHORIZATION`. N2/Xn handover, RRC_INACTIVE, Resume and Reestablishment
are out of scope. The gNB barred-cell fixture is unchanged.
