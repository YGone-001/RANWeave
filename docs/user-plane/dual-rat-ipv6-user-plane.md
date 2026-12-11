# IPv6 and IPv4v6 user plane

LTE simulated Uu and NR full bearer-aware RLS support IPv4, IPv6 and IPv4v6
inner IP. The IPv4v6 profile owns both addresses on one UE TUN and one
negotiated session. S1-MME, N2, S1-U, N3, Uu and RLS use their existing IPv4
outer topology in the deterministic profiles.

| RAT | Session request | Radio user plane | Routing ownership |
| --- | --- | --- | --- |
| LTE | UE YAML `pdnType: IPv6` or `pdnType: IPv4v6` with both nodes on simulated Uu | DRB12 PDCP and RLC AM | Default EPS bearer owns the PDN address. Dedicated EPS bearers use the linked default's address and the retained directional TFT. The eNB checks the active EBI, access and S1-U peer/TEID. |
| NR | UE YAML session `type: IPv6` or `type: IPv4v6`, or the same type in `nr-cli ps-establish`. Set `rlsFullBearer: true` on both nodes. | SDAP, NEA2/NIA2 DRB12 PDCP and RLC AM12 | Each PSI owns its TUN, one DRB, a default plus at most one added non-GBR QFI, generation and N3 tunnel pair. The gNB checks the network-selected type, TEID, peer and QFI. The UE checks the negotiated addresses on the matching session. |

LTE legacy raw radio and NR RLS profiles 0 and 1 keep their IPv4 data path.
Neither protected bearer adds an address-family bit to PDCP or changes its
protection inputs. NR keeps the SDAP octet clear and integrity-covered. LTE
retains the existing EEA user-plane ciphering and the LTE DRB integrity
boundary. IPv6 outer transport, Ethernet PDU sessions and general multi-DRB QoS classification are outside this profile.

## Session address and readiness

The request records the requested type. The network-selected type determines
the legal address extent and forwarding families. IPv4 carries four octets,
IPv6 carries an eight-octet interface identifier, and IPv4v6 carries the
identifier followed by four IPv4 octets. A dual-stack request may negotiate
either single family. The TUN receives only the addresses belonging to the
selected type.

The shared TUN platform applies the NAS identifier to the link-local address
and configures IPv6 on the owned point-to-point interface. The kernel sends
Router Solicitation through the configured bearer. A Router Advertisement
from the tunnel traverses the same bearer in the reverse direction. The UE
learns one autonomous /64 and Linux uses SLAAC with the configured token to
install the global address and applicable owned-interface route. Both NAS
standards require the allocated IID for link-local use. This bounded runtime
chooses that same IID as the SLAAC token for the global address. Global IP
delivery uses the prefix together with the session identifier. A same-prefix
advertisement can refresh lifetimes. A different prefix in an active session
is refused by the bounded profile. The kernel manages SLAAC lifetimes.

The TUN keeps its configured MTU. Linux processes ND on the IP TUN with the
interface multicast and ND flags enabled. There is no Ethernet framing. The
NR adapter permits an RA default route with routing enabled in its owned
namespace. Connected prefix routes are associated with their interface.
Per-interface settings are applied only under the existing namespace identity
checks. TUN teardown removes its addresses and associated routes through
existing ownership and file-descriptor cleanup.

## Packet and TFT bounds

`ip-platform` has no RAT dependency. It checks the IPv4 header and exact
total length and the IPv6 fixed header and exact payload extent. It walks up
to eight supported extension headers with checked lengths. Hop-by-Hop
Options, Routing, Destination Options, Fragment and AH have bounded handling.
ESP and fragmented data are opaque for transport matching. The supported
profile excludes IPv6 jumbograms and Mobility, HIP and Shim6 headers.
Multicast and fragmented traffic receive no general classification or
reassembly service.

The LTE IPv6 TFT subset decodes remote address/mask, remote prefix and local
prefix components. Existing next-header/protocol and port filters work when a
complete transport header is available. The linked default bearer owns router
discovery. Dedicated-bearer address matching uses the same active PDN prefix
while keeping its own EBI, peer and TEID. EPS address ownership, E-RAB QoS
and packet classification stay in the LTE runtime.

## References

- [3GPP TS 23.401 V17.8.0](https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/17.08.00_60/ts_123401v170800p.pdf) and [TS 24.301 V18.6.0](https://www.etsi.org/deliver/etsi_ts/124300_124399/124301/18.06.00_60/ts_124301v180600p.pdf) specify EPS IP allocation (§5.3.1.2.2), PDN negotiation and the PDN Address IE (§§9.9.4.9–10). [TS 24.008 V18.8.0 §10.5.6.12](https://www.etsi.org/deliver/etsi_ts/124000_124099/124008/18.08.00_60/ts_124008v180800p.pdf) specifies the TFT wire components.
- [3GPP TS 23.501 V18.6.0 §5.8.2.2.3](https://www.etsi.org/deliver/etsi_ts/123500_123599/123501/18.06.00_60/ts_123501v180600p.pdf), [TS 24.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf) and [TS 38.413 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.04.00_60/ts_138413v180400p.pdf) define 5GS IPv6 allocation, the PDU Address and Type (§§9.11.4.10–11), and NGAP session setup and release (§8.2).
- [3GPP TS 36.413 V16.4.0](https://www.etsi.org/deliver/etsi_ts/136400_136499/136413/16.04.00_60/ts_136413v160400p.pdf) §§8.2–8.3 covers LTE bearer and context procedures. [TS 23.502 V18.11.0](https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/18.11.00_60/ts_123502v181100p.pdf) §§4.3.2 and 4.3.4 covers 5GS establishment and release.
- LTE radio data follows the bounded PDCP and AM profiles documented against [TS 36.323 V18.0.0](https://www.etsi.org/deliver/etsi_ts/136300_136399/136323/18.00.00_60/ts_136323v180000p.pdf) §5.1 and [TS 36.322 V18.0.0](https://www.etsi.org/deliver/etsi_ts/136300_136399/136322/18.00.00_60/ts_136322v180000p.pdf) §§5–6. NR uses [TS 37.324 V18.0.0](https://www.etsi.org/deliver/etsi_ts/137300_137399/137324/18.00.00_60/ts_137324v180000p.pdf), [TS 38.323 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138323/18.04.00_60/ts_138323v180400p.pdf) §§5.8–5.9, and [TS 38.322 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf) §§5–6.
- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861) and [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862) define the IPv6 packet, neighbor discovery and SLAAC. [3GPP TS 29.281 V18.2.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.02.00_60/ts_129281v180200p.pdf) covers GTP-U encapsulation. The [NR bearer record](nr-protected-user-plane.md) pins the existing protection and container specifications.

See the [deterministic acceptance record](../operations/dual-stack-integration-testing.md)
for commands, wire evidence and real-core prerequisites.
