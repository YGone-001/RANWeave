# NR CM-IDLE and Service Restoration

Status: isolated production processes accepted; bounded real-5GC access-release
and Paging triggers remain `BLOCKED_AUTHORIZATION` (see the final report).
This record covers `nr-gnb`, `nr-ue` and the synthetic AMF/UPF fixture.

## Access release is not PDU session release

An NGAP UE Context Release Command releases the access context. The gNB sends
an RRC Release, returns UE Context Release Complete, deletes its NGAP UE
context and releases every GTP-U session/TEID owned by that context. The UE
enters 5GMM REGISTERED, CM-IDLE, RRC-IDLE while keeping:

- the 5G-GUTI, NAS security context, ngKSI and uplink/downlink NAS COUNT;
- each PDU session's PSI, DNN, negotiated addresses and QoS policy;
- the PDU session's Linux TUN and application binding;
- the session's logical identity across the access epoch.

The UE clears only access-owned state: DRB bindings, PDCP/RLC entities, AS
keys, SRB0/SRB1, radio epoch and pending access transactions. Stale access
generations and TEIDs cannot reach the retained session.

## UE-originated Service Request

Uplink data on a retained TUN marks the PSI pending and enters 5GMM
SERVICE-REQUEST-INITIATED. The Service Request carries ngKSI, 5G-S-TMSI,
Service type `data`, Uplink Data Status (the pending PSI) and PDU Session
Status. In CM-IDLE it is integrity protected and not ciphered; non-cleartext
IEs travel in the NAS message container. T3517 starts.

RRC connection establishment carries the Service Request as the initial NAS
message. After RRCSetup/SecurityModeCommand, the UE and gNB use a fresh K_gNB
derived from K_AMF and the Service Request's uplink NAS COUNT. The AMF sends
Service Accept and Initial Context Setup; a PDU Session Resource Setup without
a new NAS Accept reactivates the existing PSI. The UE accepts that DRB only
when the PSI is still ACTIVE and the default (and, if present, additional) QFI
matches its retained policy. A new epoch and K_gNB allow a fresh PDCP COUNT;
reusing a K_gNB or resetting COUNT under the same key is refused.

## Network-triggered Paging

The AMF sends NGAP Paging on non-UE-associated stream zero with the UE's
5G-S-TMSI. The gNB forwards it as an RRC Paging on PCCH. Only the UE whose
AMF Set ID, AMF Pointer and TMSI match responds; another UE's identity,
malformed Paging and a duplicate Paging during a running procedure move
nothing. A matching idle UE starts a mobile-terminated Service Request; the
restoration path and protected DRB checks are the same as above. A paging
response does not create a second PDU session or a new registration.

## Failure paths

- T3517 expiry returns the UE to MM-REGISTERED/NORMAL-SERVICE and starts the
  normal counter/T3525 policy; it does not fabricate CONNECTED or RESTORED.
- A protected Service Reject returns the UE to MM-REGISTERED/NORMAL-SERVICE.
  Without a network PDU Session Status the retained session/TUN stay; cause and
  status follow TS 24.501.
- An unresolved, retired or stale TEID is dropped; a stale DRB generation or
  radio epoch is refused before a retained session can consume it.
- A failed Service Request must not delete the logical PDU session or create a
  duplicate PSI resource.

## Boundaries

RRC_INACTIVE, Resume, Reestablishment, SRB2, N2/Xn handover, NG Reset and SCTP
reconnect are not part of this path. The synthetic AMF/UPF fixture is not a
real core; its Paging and access release are explicitly synthetic. The fixture
publishes each restored K_gNB so the independent OpenSSL oracle verifies the
new PDCP epoch rather than accepting production logs as proof.

## Evidence

- `tools/nr-deterministic-integration.py --full-bearer --scenario
  service-request-ul|service-request-paging|service-request-wrong-identity|
  service-request-repeat|service-request-timeout|service-request-reject`.
- `test/ue/nas/sm/transport.cpp` CM-IDLE retention/DRB-restoration case.
- `test/nr/gnb/rrc.cpp` Paging identity/PCCH case.
- Exact TUN/N3 payload identity, restored DL TEID, stale-TEID refusal, 3/3
  UL and Paging runs and 10 same-session cycles are recorded locally under
  `reports/evidence/nr-idle-service-restoration/`.

## Protocol anchors

TS 24.501 (5GMM states, Service Request/Accept/Reject, T3517),
TS 23.502 (§4.2.3 service request, paging), TS 38.413 (UE Context Release,
Paging, Initial Context Setup, PDU Session Resource Setup), TS 38.331 (RRC
Release/Paging/Setup), TS 38.323 (PDCP COUNT), TS 38.322 (RLC AM12),
TS 33.501 (K_gNB derivation and key separation).
