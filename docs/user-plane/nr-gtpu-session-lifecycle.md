# NR GTP-U session lifecycle

Legacy and SRB-aware IPv4 uplink goes from Linux TUN through the UE's `TunTask`,
`UeAppTask` and `NasSm`, then over UDP RLS to the gNB's RLS and GTP tasks and
out over N3 GTP-U. Downlink follows the reverse path. The RLS data PDU carries
the PSI and the IPv4 packet. Uplink N3 uses the signalled UPF address and TEID
and places the first configured QoS flow's QFI in the PDU Session Container.

| Owner | State and cleanup |
| --- | --- |
| NGAP UE context | Associates RAN and AMF UE NGAP IDs with a gNB UE context and records its active PSIs. A duplicate active PSI fails setup. |
| NGAP session setup | Decodes the resource and allocates a gNB downlink TEID. It transfers ownership to GTP through an NTS message after encoding the response transfer. |
| GTP task | Owns each resource by gNB UE ID and PSI. The downlink TEID index resolves to the same resource as the reverse UE/PSI index. Duplicate PSI for one UE or duplicate downlink TEID leaves the live resource in place. |
| Single-session release | Removes both indexes for that resource, the resource itself, and its UL and DL buckets. The enclosing UE's UL/DL buckets and sibling session state remain in place. |
| UE context release | Enumerates its reverse index, releases all associated sessions, removes the UE's UL and DL buckets, then removes the GTP UE context. Repeated cleanup is safe. |
| UE application | Handles the NAS session transition and starts or closes the per-session TUN. |

The NGAP UE and session AMBR IEs carry bits per second. NGAP divides by eight
before sending rates to the GTP task. The resulting values are capacities in
bytes replenished over the limiter's existing one-second refill period. A zero
value removes the corresponding bucket. The production fixture exercises a
128-byte session UL capacity and a 120-byte UE DL capacity. A packet larger
than either cap provides a deterministic rejection check independent of refill
timing.

GTP-U decoding checks the datagram and extension boundaries before forwarding.
The GTP task requires a complete IP packet in the negotiated family and drops a G-PDU whose downlink
TEID is unknown or released. A test of session recreation verifies the new
mapping and verifies that the old TEID still drops. The gNB responds to a
bounded Echo Request with the original sequence number.

Profiles 0 and 1 carry raw IPv4. Profile 2 carries IPv4, IPv6 or IPv4v6
through protected SDAP/PDCP/RLC with one default QFI. The real-core record
qualifies a specific IPv4 topology. The [dual-stack record](dual-rat-ipv6-user-plane.md)
describes isolated IPv6 qualification. General multi-QFI classification and
full 5GS QoS enforcement remain outside the profile.

## Full bearer-aware session transaction

Profile 2 stages the NGAP response and TEID until protected RRC confirms
the radio configuration. The GTP task validates the complete set before
installing its indexes and sends the correlated result back to NGAP.
The full profile validates N3 peers and requires one downlink PDU Session
Container with the authorized QFI. The uplink container takes QFI from the
bound default flow. Session release removes both indexes and rate buckets
prior to the NGAP release response. See the
[protected NR user plane](nr-protected-user-plane.md).
