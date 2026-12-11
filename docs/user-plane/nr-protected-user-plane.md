# Protected NR TUN-to-N3 user plane

Set `rlsFullBearer: true` in UE and gNB YAML. Both peers must advertise
RLS profile 2. The default profile carries raw RRC and IPv4. The
`rlsBearerAware: true` profile carries SRB0/SRB1 and protected signaling
with raw IPv4. Profile 2 refuses raw RLS DATA in both directions.

The active session authorizes the default QFI and one optional added
non-GBR QFI on the same DRB. The [QoS flow profile](../protocols/nr-qos-flow-management.md)
describes classification, protected SDAP End-Marker and security continuity.

Uplink runs from the owning Linux TUN through the active NAS binding,
SDAP, NEA2/NIA2 DRB12 PDCP, AM12 RLC, RLS and the gNB bearer owner to N3.
Downlink starts with a GTP-U TEID lookup, checks the configured UPF
endpoint and the exact downlink QFI container, and reverses the radio path.
The [dual-stack profile](dual-rat-ipv6-user-plane.md) supports IPv6 and
IPv4v6 inner packets over the existing IPv4 outer transport.
The N3 uplink container uses the authenticated selected QFI and the session's SGW/UPF
tunnel endpoint. UE and session AMBR buckets retain their one-second
capacity in bytes, derived from NGAP bits per second.

The PDCP header and configured one-byte SDAP header remain clear. NIA2
covers both headers and the unencrypted IP packet. NEA2 ciphers the IP
packet and the four-byte MAC-I. COUNT, BEARER (DRB ID minus one) and
direction feed the security algorithms. This follows
[TS 38.323 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138323/18.04.00_60/ts_138323v180400p.pdf)
§§5.8–5.9. The independent OpenSSL oracle compares the recovered IP
packet with the exact N3 datagram and the TUN-bound application delivery.
The [TS 29.281 V18.2.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.02.00_60/ts_129281v180200p.pdf)
GTP-U extension and [TS 38.415 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138415/18.02.00_60/ts_138415v180200p.pdf)
PDU Session Container use their basic UL and DL forms.

Single-session release removes that session's TUN, tunnel indexes,
per-session AMBR and radio mapping. Active siblings preserve forwarding
and COUNT. Stale TEIDs and stale epoch/generation transport are refused.
Whole-context release drains protected SRB1 to bounded completion and
clears DRBs, security contexts and TUNs. Real protected data-plane
qualification matched TUN, N3 and N6 payload hashes in three consecutive
single-session IPv4 runs. A separate same-DNN dual-session run kept the
sibling DRB, TEIDs and progressing PDCP sequence numbers while the other
session was released and recreated.

The [real Open5GS qualification](../operations/nr-open5gs-interoperability.md)
adds real N4 and N6 evidence, matched to the same session and radio
bearer identities.

## Rate control

The GTP task atomically debits the directional UE and PSI policies after it verifies the current tunnel and flow. Both QFIs and the IPv4/IPv6 addresses of a dual-stack session share the same PSI allowance.

Details are in [LTE and NR rate enforcement](../user-plane/dual-rat-qos-enforcement.md).
