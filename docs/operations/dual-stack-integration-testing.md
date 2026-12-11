# Deterministic LTE and NR dual-stack acceptance

The fixtures use production executables and nonpersistent Linux IPv4/IPv6 TUNs.
Each repetition starts a fresh anonymous network namespace with its own
loopback devices, SCTP endpoints and UDP sockets. The packets have synthetic
addresses and the peers use synthetic subscribers.

Build with the repository's standard Linux dependencies and a real
`/dev/net/tun`. Pass an unused evidence directory to each invocation.

```bash
cmake -S . -B cmake-build-dual-stack -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-dual-stack --parallel 2 --target \
  nr-tests nr-gnb nr-ue nr-cli nr-integration-peer lte-enb lte-ue lte-uu-user-plane-peer
ctest --test-dir cmake-build-dual-stack --output-on-failure
for family in ipv6 ipv4v6; do
  sudo python3 tools/lte-dual-stack-integration.py cmake-build-dual-stack \
    "evidence/lte-${family}" --scenario "$family" --repeat 3
  sudo python3 tools/nr-deterministic-integration.py cmake-build-dual-stack \
    "evidence/nr-${family}" --full-bearer --scenario "$family" --repeat 3
done
```

| Evidence | LTE | NR |
| --- | --- | --- |
| Control plane | Real SCTP S1AP, initial EPS Attach, authenticated NAS, allocated EBI and S1-U tuple, Detach and S1 release | Real SCTP NGAP, protected registration, CLI-originated PDU establishment, required/performed UP security, PDU and UE context release |
| Address and route | NAS IID, received TUN-originated RS, invalid-hop-limit RA refused, correct RA and Linux address/route read-back | Same checks, plus release and recreation and a release after RS while awaiting the prefix |
| Radio | Production Uu DRB12 PDCP and RLC AM with uplink and downlink payload counters | Independent OpenSSL checks for PDCP integrity and ciphering, exact N3-to-DRB comparison, RLC AM segmentation and reassembly |
| Tunnel and application | Exact owned-peer S1-U TEID, inner IP, both UDP ports and payload. TUN-bound application checks the peer and exact reply. | Equivalent N3 evidence with QFI, wrong TEID/family refusal and active IPv4 sibling forwarding |
| Cleanup | UE and eNB complete release and the private network namespace retains only loopback | Release removes the owning TUN, preserves sibling forwarding and recreates under fresh tunnel and bearer state |

Each dual-stack run moves traffic in both families on the same active session
and TUN. The IPv6-only run requires that no IPv4 address appear on its TUN.
The evidence includes `ip-tunnel-wire.json`, TUN address/route snapshots,
and production and core peer logs. The LTE subprocess captures selected
uplink and downlink PDCP/RLC counters. The NR fixture compares protected
radio traffic with the same exact wire packets and ages out all test-owned
processes. Completion requires the scenario sentinel
`RANWEAVE-LTE-DUAL-STACK-COMPLETE` or `RANWEAVE-NR-DUAL-STACK-COMPLETE`.

CI runs three fresh executions of each LTE combination in the privileged
production DRB job and of each NR combination in Coverage. ASan+UBSan also
runs each NR combination once, and executes the combined bounded malformed
input cases. The existing IPv4, sanitizer, coverage, mobility, standalone and
architecture jobs continue to cover their own entries.

The deterministic LTE data proof covers default EPS bearer traffic in the
existing simulated Uu profile. Dedicated IPv6 TFT behavior has bounded unit
coverage. LTE's admitted IP SDU fits its existing DRB grant. NR's fixture
does exercise segmentation for the bounded UDP probes. IPv6 mobility, a
real dedicated IPv6 policy run and general IPv6 conformance require separate
evidence.

## Real-core prerequisites

Real EPS or 5GS IPv6 qualification requires separate owner authorization for
the named subscriber, APN or DNN, traffic, evidence capture and any proposed
administrative change. Verify the selected session type, subscription policy,
assigned IPv6 IID and usable prefix, RA generation and permitted ICMPv6 path,
GTP-U outer reachability, and SGi/N6 routing to an isolated application peer.
For NR profile 2, verify the existing required/performed user-plane security
procedure and independently correlate N2, N3, N4 and N6 with the TUN, PSI,
QFI, DRB and TEIDs. LTE correlates NAS/S1AP, S1-U and SGi with the EBI and
owned TUN. Verify session release, route withdrawal and sibling continuity in
any qualified multi-session case. The existing [real IPv4 qualification](nr-open5gs-interoperability.md)
retains its recorded scope and revision.
