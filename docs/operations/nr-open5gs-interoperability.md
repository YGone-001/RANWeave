# NR Open5GS interoperability qualification

The source audit covers [Open5GS v2.8.0](https://github.com/open5gs/open5gs/tree/157f611a530e292e40ec50f9d23f0ef5d4fcd6a6).
Qualification records the exact source revision, SHA-256 of the isolated
executables and libraries, and running process identities separately.
Build or stage under a test-owned prefix. Use passive ELF and package
metadata for version inspection.

## Real-core result

Production RANWeave at `337246f1515ea7c13110033267b30c45b357039f`
was first exercised against an already-running, owner-authorized xcloud
deployment from the Open5GS 2.8.0 family. The running AMF, SMF and UPF
images were hashed in the local acceptance record; the stock upstream
build is separate from those images. The live run used a single
designated existing subscriber and a private UE TUN namespace. The
N6 application socket was bound to the UPF TUN. The core listeners,
binaries and configuration were used as provisioned.

| Profile | Real result |
|---|---|
| Legacy | NG Setup, native 5G-AKA and NAS Security Mode, standalone IPv4 session, exact UDP through TUN/N3/N6, PFCP creation/update/deletion and deregistration. |
| SRB-aware | The same registration and bidirectional UDP path, with authenticated RRC Security Mode, protected SRB1 and session/context release. |
| Full bearer-aware with the original policy | Registration and authenticated RRC Security Mode completed. The NGAP setup transfer omitted Security Indication, so the gNB refused setup before data TUN creation. |
| Full bearer-aware with required UP security | Three fresh single-UE IPv4 executions at `f29ff202d201176ffccb849708a755d9403cb306`. Actual N2 setup carried required integrity and confidentiality, and the response reported both as performed. Each run verified protected TUN/N3/N6 delivery, nonzero PTI release and deregistration. One run recreated the session on a fresh DRB in the same AS context. |
| Two concurrent sessions on one authorized DNN | A separate execution at the same revision verified two independent IPv4 PSIs and DRBs on `cmnet`, separate TUNs and tunnel ownership, and sibling forwarding and PDCP sequence continuity through release and recreation. |

The current protected IPv4 regression at
`12a431d5d58107eb78b5fd6551149e1af06509ce` uses the deployed AMF, SMF and
UPF. The deployed AMF sends UE-AMBR in standalone PDU Session Resource Setup
when Initial Context Setup omits it. The gNB commits that value in the GTP
rate owner before forwarding the resulting user plane. The
[dual-RAT acceptance record](dual-rat-real-core-acceptance.md) tracks this
result, the other applicable live gates and the standing scope for future
production regressions.

The observed NAS algorithms were NIA2 and NEA0. RRC AS protection used
NEA2/NIA2. The negotiated default QFI was 1 in each tested session. The
NAS and NGAP flow, RRC binding, clear SDAP octet and N3 container agreed.
Correlated PFCP and N3 fields verified tunnel ownership and accepted
session creation, modification and deletion. Exact UDP hashes matched at
TUN, N3 and N6. Profile 2 metadata recorded DRB AM segmentation and
progressing PDCP12 sequence numbers. The synthetic peer provides the
independent cryptographic oracle and deliberate stale-packet and AMBR
checks. Live tests used bounded application probes and retained no keys.

The shared SMF activation used its existing process manager and a
validated, restorable configuration backup. Readiness was verified
through SBI, NRF registration and both PFCP peers before UE traffic.
Use the same authorization boundary for future changes. The tested
single-DNN topology supports two independent PDU sessions. A second
DNN needs its own verified SMF/UPF pool and N6 return path.

Within the standing scope for a verified designated subscriber, use the `nr-gnb` and
`nr-ue` with private configuration, a test UE TUN namespace and a
source address that can reach the AMF over SCTP. Use the current
supported `nr-cli` to establish a session with `ps-establish`, request
release with `ps-release`, and then issue `deregister disable-5g` for the
designated test UE. The de-registration option suppresses automatic
registration after the accept. For controlled recreation, use an empty
UE `sessions` list to observe cleanup before explicitly requesting the
next session. Confirm NGAP Complete, no owned TUN or simulator process remains and the
core-side session has been released. Capture scoped metadata rather
than raw key-bearing N2 packets on a shared service.

A temporary owner-approved IPv4 policy set UE-AMBR to 256 kbit/s and
Session-AMBR to 128 kbit/s. Three live runs correlated the NGAP and NAS
rates with an N4 QER and gNB-owned rejection of the above-limit workload
in both directions. The measured rejection establishes gNB Session-AMBR
behavior. The temporary settings were restored and a fresh session
verified the original rates.

## Isolated deployment

Put the core and gNB, the UE, and the N6 peer in three separate private
network namespaces. Connect them with one RLS veth pair and one N6
veth pair. Placing the UE IP and UPF in separate network stacks prevents
local route delivery from bypassing the N3 path. Use test-owned TUNs.
Use a separate MongoDB instance, dbPath and database with a single
synthetic subscriber. The candidate profile uses NRF/SCP for discovery
and routing, NSSF for the slice, PCF/BSF for policy, AUSF/UDM/UDR for
authentication and subscription, and AMF/SMF/UPF for N2, N4 and N3/N6.

Obtain explicit authorization for the binaries, namespaces, endpoints,
database, synthetic subscriber, IP pools, protection policy, traffic
budget and cleanup before any network or database change. Establish a
resource reserve from planned incremental memory, swap and PSI. The
MemAvailable hard floor is 512 MiB. Use ordinary scheduler priority and
at most two local build workers.

## Qualification sequence

1. Check ownership and isolation. Verify real SBI registration and
   discovery, PFCP association, the synthetic subscription and N2/N3
   binds before starting the UE.
2. Run a bounded legacy reference, then SRB-aware using fresh AS
   state. For full bearer-aware mode enable `rlsFullBearer: true` at
   both nodes. Verify actual registration, NAS security, legitimate
   K_gNB handoff, RRC Security Mode, standalone NGAP session setup and
   protected DRB configuration with matching completion.
3. Use IPv4 and one non-GBR default flow per session. Configure both
   Open5GS SMF `security_indication` values as `required`, leave
   optional integrity-rate limits unset for the candidate, and check
   that both Security Result values are `performed`.
4. Bind application sockets to the actual TUN and N6 interfaces.
   Correlate exact payloads, IPv4, N3 TEIDs, QFI, DRB, PDCP COUNT and
   RLC delivery in both directions. Keep raw captures restricted and
   record their scope, packet counts, drops and hashes.
5. Release the session, verify its PFCP deletion and TUN teardown, and
   recreate it on a fresh DRB in at least one of three fresh single-session
   full-profile runs. In a separate dual-session run, require the sibling
   to continue forwarding with its original security state through release
   and recreation of the other session. Require context and resource
   cleanup. Terminate only owned processes whose PID, start time and
   namespace match the manifest.

## Source compatibility findings

Open5GS `src/amf/nas-path.c` checks the Initial Context Setup sent state
to select standalone PDU Session Resource Setup. This matches RANWeave's
candidate fresh-registration sequence. The embedded-session variant
requires a separate implementation. Open5GS `src/amf/gmm-sm.c` and
`src/amf/ngap-build.c` derive the initial K_gNB after NAS Security Mode
Complete and carry it through NGAP. The SMF's `gsm-build.c` builds a
default match-all QoS rule and a flow description. Its `ngap-build.c`
encodes the setup transfer. For downlink G-PDUs `lib/pfcp/handler.c`
uses DL PDU Session Information and the QER provides QFI. Verify the
real QFI and tunnel tuples from wire evidence.

Open5GS `src/smf/gsm-build.c` copies the session PTI into the NAS Release
Command. The combined RRC/NAS release gate accepts PTI 0 for network
initiation and requires a matching pending Release Request for an assigned
PTI. Protected NAS regression covers both cases, mismatches, duplicates
and session recreation. The live protected N2 transcript records one
matching nonzero PTI and PSI across Release Request, Command and Complete.
The CLI queues establishment to the NAS owner so RRC can answer the
unmodified UAC check.
The protected IPv4 candidate uses one default QFI per session. Live multi-QFI,
mobility and reestablishment have separate prerequisites. For the tested
IPv6 and IPv4v6 DNN, the received N4 Create PDR for CP-function to Access
shared the normal downlink FAR but omitted the default QER ID. The
matching ordinary downlink PDR carried that QER, which held the negotiated
QFI. The SMF RA entered the UPF on the CP forwarding TEID and left on the
matching N3 downlink TEID without a PDU Session Container. Profile 2
rejected it, leaving the IPv6 prefix unconfigured. The IPv4 leg of the
same IPv4v6 session still passed.

The deployed SMF source disabled the CP2UP association in
`smf_sess_create_cp_up_data_forwarding`. Open5GS
[restores the RA QER association](https://github.com/open5gs/open5gs/commit/c1b87399df11016b2dc23f8a397bf3d74149b008)
by using the default flow's QER for downlink marking and retaining the
existing RS matching. That minimal correction was deployed to the shared SMF
with explicit owner authorization through the original screen process manager
and configuration; the SMF image changed from `fad69d…` to `04241e…` with 0.4 s
of downtime. After the change, real NR IPv6 and IPv4v6 both passed 3/3 with the
SMF RA carrying the current-session QFI on N3, SLAAC over the autonomous /64
and exact bidirectional UDP/TCP. The isolated profiles still exercise unicast
RA with an autonomous /64 and explicit QFI, then verify absent or wrong QFI,
wrong TEID or peer, wrong family, retired state, and UE validation of
Hop Limit and the learned prefix.

The procedure anchors are [TS 23.502 V18.11.0](https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/18.11.00_60/ts_123502v181100p.pdf)
§§4.2.2.2.2, 4.3.2.2.1 and 4.3.4.2, and [TS 29.244 V18.9.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/18.09.00_60/ts_129244v180900p.pdf)
§§6.2.6 and 6.3.2–6.3.4. RLS is the simulator transport. The
[deterministic acceptance](nr-deterministic-integration-testing.md)
and [protected user-plane profile](../user-plane/nr-protected-user-plane.md)
retain their distinct evidence. Real-core status is tracked per profile
in the [capability matrix](../architecture/product-capability-matrix.md).
