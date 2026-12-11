# NR SDAP session and flow mapping

The opt-in full bearer-aware profile uses one default SDAP flow per IPv4 PDU
session. RRC owns the mapping of PSI, QFI, DRB and LCID. The UE NAS task reads
the default QFI from the authenticated PDU Session Establishment Accept.
The gNB reads the QFI from the NGAP QoS Flow Setup Request List. The UE
compares NAS with the protected RRC SDAP configuration before accepting it.

[TS 37.324 V18.0.0](https://www.etsi.org/deliver/etsi_ts/137300_137399/137324/18.00.00_60/ts_137324v180000p.pdf)
§§6.2.2 and 6.3 define the one-octet SDAP data headers. The UL data indication
sets bit 7 and the transmitter clears the reserved bit 6. The receiver ignores
the UL reserved bit. The DL RDI and RQI bits are zero. The low six bits carry
QFI 1–63. An SDAP entity validates direction, configured DRB and QFI before
delivering the payload. Reflective QoS and SDAP control PDUs are outside
this profile.

The [TS 24.501](https://www.3gpp.org/dynareport/24501.htm) §9.11.4.13 parser
accepts one create-default rule at setup with explicit QFI and either zero
packet filters or one bidirectional match-all filter. The runtime can admit one
additional non-GBR flow on the same DRB. Each TUN selects its owning session.
The [QoS rule profile](nr-qos-flow-management.md) applies the authorized
packet filters and runtime mapping. Unsupported flow flags remain refused.

`test/nr/bearer/drb.cpp` exercises independent header and rule vectors.
The production relay checks the clear SDAP byte against authenticated radio
data and the fixture's N3 QFI for the exact recovered IP packet.
