# Running isolated rate-control acceptance

Configure and build using the project's normal CMake options. The logical-clock
oracle uses reproducible randomized transactions and independent millibit
arithmetic. It exercises lifecycle transitions, numeric endpoints, duplicate
owners, debit attribution, and packet and byte totals.

```bash
./cmake-build-release/nr-tests --test-case='platform/qos*,nr/gnb/gtp:*,lte/modify:*'
sudo python3 tools/lte-dual-stack-integration.py cmake-build-release reports/lte-rate-v4 --rates --scenario ipv4
sudo python3 tools/lte-dual-stack-integration.py cmake-build-release reports/lte-rate-dual --rates --scenario ipv4v6
sudo python3 tools/nr-deterministic-integration.py cmake-build-release reports/nr-rate-v4 --full-bearer --scenario qos-rate-ipv4
sudo python3 tools/nr-deterministic-integration.py cmake-build-release reports/nr-rate-dual --full-bearer --scenario qos-rate-ipv4v6
```

Run the production cases serially in fresh namespaces with real TUN. The
runners use only test-owned loopback endpoints and synthetic subscriber data.
An execution and completion marker is required for every positive repetition.
The rate fixture uses packets with a fixed 400-byte UDP payload plus IP and UDP
headers. Distinct flow tags and sequence numbers distinguish exact deliveries.
The below-limit control requires all offered data to arrive. Bounded paced
windows offer more than the configured ceiling with enough traffic to exhaust
the default burst in under two seconds. The drain period is included in the
elapsed envelope. The result records offer and application/N3 delivery separately,
with packet identity samples, the upper bound on initial credit, measured
monotonic timestamps and the resulting envelope. Owner counters establish
actual rate rejection and distinguish later local forwarding failures.
The LTE APN downlink test uses the isolated peer's independent integer meter.

S1AP/NGAP responses and protected NAS outcomes establish the policy operations.
TUN interface indices, actual TEIDs and captured protected sequence progression
test continuity. NR retains its OpenSSL reference for authenticated SDAP and
DRB traffic. Rates use these bounded functional cases. GBR minimum service and
performance benchmarking are outside their scope.

Keep generated packet and timing evidence in local-only paths. CI assertions
use completion markers and avoid uploading this evidence.
