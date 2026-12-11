# NR QoS flow management on one DRB

Full bearer-aware Profile 2 establishes a single default flow and validates
it against the admitted NGAP QFI, the actual RRC SDAP configuration and
the authorized NAS default rule. A network-initiated modification may
add one non-default QFI per PDU session. The added flow shares the existing
DRB12/AM12 and its LCID, tunnels, TUN and AS context. QFI ownership is scoped
to each UE, PSI and committed radio binding. Separate sessions may use the
same numeric QFI.

The UE NAS owner classifies uplink IP before submitting a QFI to its DRB.
The packet parser supplies bounded header extents and the resolved transport
offset. Ordered authorized 5GSM rules admit the first match by ascending
precedence. This profile supports the default match-all rule and up to seven
non-default rules with up to 15 filters each, all mapped to the one additional
QFI. Each filter combines its components, and any matching filter in the rule
selects the rule. The supported components are IPv4 remote or local address
and mask, IPv6 remote or local address with a prefix length, IP protocol or
next header, and single local/remote port or an inclusive range. Filters
honor direction. Port matching uses checked TCP, UDP or SCTP header extents.
Fragments remain opaque to transport matching. A filter whose family does
not belong to the negotiated session is refused. Rule and filter IDs, unique
precedence and reserved precedence 80 are checked.

Profile 2 verifies the QFI against both the active DRB and the session lookup.
Uplink N3 uses the authenticated radio QFI. Downlink uses the QFI carried in
the N3 PDU Session Container after the N3 peer, current TEID and family
are checked. Unknown and retired QFIs are dropped. The existing default
remains available throughout the operation. NR takes the new non-GBR
metadata from NGAP 5QI and ARP, and validates the optional NAS flow description
when present. The supported 5QI values for modification are 5–9.
AMBR continues to apply at its existing UE and session boundaries. Rate
policing, MAC scheduling, reflective QoS and cross-DRB remapping are outside
this profile.

On RRC addition of the previously unmapped flow, the UE issues the TS 37.324
uplink SDAP End-Marker on the default DRB. It uses the ordinary protected
PDCP data path. The header-only SDAP octet is clear and integrity-covered,
and NEA2 ciphers the MAC-I. The End-Marker consumes one COUNT, carries no
application data and cannot change a tunnel or the current NGAP transaction.
The protected radio entities keep their direction state throughout.

## References

- [TS 23.501 V18.6.0](https://www.etsi.org/deliver/etsi_ts/123500_123599/123501/18.06.00_60/ts_123501v180600p.pdf) §§5.7.1 and 5.7.4 cover flow ownership, QoS rules and the standard 5QI table.
- [TS 24.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf) §§9.11.4.12–13 specifies flow-description and QoS-rule octets.
- [TS 37.324 V18.0.0](https://www.etsi.org/deliver/etsi_ts/137300_137399/137324/18.00.00_60/ts_137324v180000p.pdf) §§5.3 and 6.2.3 covers mapping and the SDAP End-Marker.
- [TS 38.323 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138323/18.04.00_60/ts_138323v180400p.pdf) §§5.8–5.9 and [TS 38.322 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf) §§5–6 cover PDCP security and AM state.
- [TS 33.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/18.08.00_60/ts_133501v180800p.pdf) §6.6 and Annex A cover AS security and key hierarchy. [TS 29.281 V18.2.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.02.00_60/ts_129281v180200p.pdf) and [TS 38.415 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138415/18.02.00_60/ts_138415v180200p.pdf) §5.5 cover the GTP-U container and QFI.

## Rate control

Both qualified non-GBR QFIs use the same directional Session-AMBR guard and the same UE aggregate. Adding or retiring a QFI preserves credit. A retired or unauthenticated QFI cannot debit a valid bucket.

Details are in [LTE and NR rate enforcement](../user-plane/dual-rat-qos-enforcement.md).
