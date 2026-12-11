# per-boundary totals

- sampler ticks: 56
- iperf sum_received: 144.12 Mbit/s
- iperf retransmits: 84

| iface | rx packets (delta) | tx packets (delta) |
|---|---:|---:|
| d10epc:d10e0 | 161475 | 88215 |
| d10epc:d10tun | 161471 | 88213 |
| d10ue:d10e1 | 88215 | 161475 |
| d10ue:d10u0010 | 88212 | 161471 |
| d10ue:lo | 282882 | 282882 |

| socket | drops (delta) |
|---|---:|
| d10epc:2152:67374745 | 0 |
| d10epc:2152:67377604 | 0 |
| d10epc:2152:67380386 | 0 |
| d10ue:2152:67374785 | 0 |
| d10ue:47100:67374786 | 0 |

| pcap | frames |
|---|---:|
| ue-tun | 249825 (evidence/stage-d/ul4/ue-tun.pcap) |
| uu | 282881 (evidence/stage-d/ul4/uu.pcap) |
| s1u-sent | 249683 (evidence/stage-d/ul4/s1u-sent.pcap) |
| s1u-recv | 249683 (evidence/stage-d/ul4/s1u-recv.pcap) |
| pdn | 249683 (evidence/stage-d/ul4/pdn.pcap) |
