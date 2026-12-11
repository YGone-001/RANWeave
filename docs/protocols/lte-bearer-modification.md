# LTE bearer modification

The eNB processes E-RAB Modify on the active S1AP identity pair. It validates
each candidate and sends its encoded S1AP outcome before publishing the
candidate. An ordinary QoS modification relays the protected NAS PDU for the
UE to accept or reject independently. The UE applies an EPS QoS and TFT
candidate together against the named active bearer. Invalid filter operations
leave the previous UE policy active. The E-RAB and NAS acknowledgements have
separate protocol meanings.

The bounded production fixture uses EPS Attach, one default and one
dedicated non-GBR bearer, protected ESM, simulated Uu EEA2/PDCP and RLC AM,
a Linux TUN and IPv4 S1-U. It verifies TFT replace, add and delete against
IPv4 address/mask, IPv6 prefix, UDP protocol and a remote port. It sends a
malformed TFT and verifies the protected reject, old classification and
continued default forwarding. The dedicated EBI keeps its linked default
PDN and the same DRB across QoS-only changes. A supported IPv4 S1-U transport
replacement changes the remote SGW address and TEID while preserving the
eNB-local TEID. Packets from the old peer are refused. Release removes the
dedicated tunnel and detach clears the owning TUN.

The fixture records the exact payloads on S1-U, the remote endpoint, EBI,
protected NAS COUNT evidence and independent Uu observations of dedicated
RLC AM and clear DRB12 PDCP sequence numbers before and after each operation.
The qualified traffic is small and uses one PDN on each UE. The scope
covers metadata and classification. GBR scheduling and live PCC
interoperability require separate evidence.

## References

- [TS 23.401 V17.8.0](https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/17.08.00_60/ts_123401v170800p.pdf) §§5.4.2–3 and [TS 24.301 V18.6.0](https://www.etsi.org/deliver/etsi_ts/124300_124399/124301/18.06.00_60/ts_124301v180600p.pdf) §6.4.3 and §§8.3.18–20 cover bearer modification.
- [TS 24.008 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124000_124099/124008/18.08.00_60/ts_124008v180800p.pdf) §10.5.6.12 specifies TFT operations and filter wire forms.
- [TS 36.413 V16.4.0](https://www.etsi.org/deliver/etsi_ts/136400_136499/136413/16.04.00_60/ts_136413v160400p.pdf) §8.2.2 covers E-RAB Modify. [TS 36.331 V15.6.0](https://www.etsi.org/deliver/etsi_ts/136300_136399/136331/15.06.00_60/ts_136331v150600p.pdf) §5.3.5 covers radio bearer configuration. The fixture uses the existing Uu DRB configuration for dedicated bearer establishment.

## Rate control

An ordinary E-RAB Modify updates the applicable eNB UE-AMBR/MBR at its acknowledged commit. Protected ESM can separately update APN-AMBR on the owning default bearer.

Details are in [LTE and NR rate enforcement](../user-plane/dual-rat-qos-enforcement.md).
