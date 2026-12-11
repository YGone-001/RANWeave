# per-boundary totals

- sampler ticks: 56
- iperf sum_received: 153.72 Mbit/s
- iperf retransmits: 1611

| iface | rx packets (delta) | tx packets (delta) |
|---|---:|---:|
| d10epc:d10e0 | 90572 | 173288 |
| d10epc:d10tun | 90569 | 173285 |
| d10ue:d10e1 | 173288 | 90572 |
| d10ue:d10u0010 | 171207 | 90569 |
| d10ue:lo | 272184 | 272184 |

| socket | drops (delta) |
|---|---:|
| d10epc:2152:67374745 | 0 |
| d10epc:2152:67377604 | 0 |
| d10epc:2152:67380386 | 0 |
| d10ue:2152:67374785 | 2078 |
| d10ue:47100:67374786 | 0 |

| pcap | frames |
|---|---:|
| ue-tun | 261296 (evidence/stage-d/dl4/ue-tun.pcap) |
| uu | 271606 (evidence/stage-d/dl4/uu.pcap) |
| s1u-sent | 263680 (evidence/stage-d/dl4/s1u-sent.pcap) |
| s1u-recv | 263680 (evidence/stage-d/dl4/s1u-recv.pcap) |
| pdn | 263854 (evidence/stage-d/dl4/pdn.pcap) |
