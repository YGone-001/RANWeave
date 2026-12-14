# NR deterministic integration testing

Build the combined configuration to obtain the production binaries and test peer.

```bash
cmake -S . -B cmake-build-nr-integration -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-nr-integration --parallel 2 \
  --target nr-tests nr-gnb nr-ue nr-integration-peer
ctest --test-dir cmake-build-nr-integration -R 'nr/gnb/' --output-on-failure
sudo python3 tools/nr-deterministic-integration.py cmake-build-nr-integration \
  reports/evidence/nr-integration-local --repeat 3
```

The output path must be new. The runner uses an anonymous network/PID namespace
for each iteration, raises only its loopback interface, checks a real
`/dev/net/tun` and SCTP, and generates temporary synthetic configurations.
The production UE runs with CLI disabled and with `-r`, so TUN configuration
needs no host route-table file edits. Each application's UDP socket binds to
the assigned IPv4 address and to the session TUN. Destinations are unused peers
on the TUN links. Neither destination is a local address.

The C++ test peer provides a bounded AMF-side SCTP endpoint and a UPF-side UDP
endpoint. It verifies the N2 procedure and UE IDs, NAS COUNT and MAC, and
session setup, release and context release. At N3 it checks the GTP-U header,
TEID, QFI, IPv4/UDP addresses, ports and exact payload bytes. Each session
carries its own traffic. After releasing the first, the second still carries
traffic and rejects a probe above UE DL AMBR. A retired TEID probe requires an
explicit unknown-TEID observation from the production gNB. The peer and
runner verify that the UE received RRC Release, removed both TUNs, and that the
owned processes exited. The anonymous namespace is released when its process
tree exits.

The per-run evidence directory retains process logs and production/fixture
binary hashes. Both `RANWEAVE-NR-INTEGRATION-EXECUTED` and
`RANWEAVE-NR-INTEGRATION-COMPLETE` must appear for each successful invocation.
The hosted coverage job runs three independent iterations before collecting
gcov data from normal production process exit. The sanitizer job runs the
same production scenario once under ASan+UBSan. Ordinary gNB doctests run
without root. All jobs are blocking, and the standalone build matrix verifies
the required binaries and absence of archives from the other RAT.

See the [verified registration profile](../protocols/nr-registration-pdu-session-runtime.md)
and the [GTP-U lifecycle](../user-plane/nr-gtpu-session-lifecycle.md). Keep the
runner inside its isolated test environment. It has no dependency on a shared
EPC or 5GC.

## Opt-in production signaling profile

The same peer and binaries exercise protected signaling with the legacy
IPv4 user plane. Both peers use `rlsBearerAware: true`. Run these profiles
in an unused output directory.

```bash
sudo python3 tools/nr-deterministic-integration.py <build-dir> <new-output-dir> --repeat 3
sudo python3 tools/nr-deterministic-integration.py <build-dir> <new-output-dir> --bearer-aware --repeat 3
```

The second command checks actual SRB0 TM, SRB1 PDCP/AM and RRC security
events in both production logs. Initial Context Setup carries the protected
NAS Registration Accept and requires a valid RRC security transaction.
The harness independently verifies MAC-I on the unciphered Command/Complete
and verifies ciphering and MAC-I on consecutive protected DL and UL PDUs.

The blocking Coverage job runs the fault scenarios serially. Pass
`--bearer-aware --scenario <name> --repeat 1` to select one in a fresh namespace.

| Scenario | Evidence |
|---|---|
| `barred` | A fixed SetupRequest through SRB0 reaches the barred gNB and receives the exact TM-carried RRCReject |
| `loss` | A real segmented SetupComplete loses its first segment; peer STATUS NACK and identical retransmitted PDCP bytes |
| `mismatch` | Both peers diagnose incompatible transport before connection |
| `command-mac`, `unsupported-command`, `wrong-key` | UE refuses activation and the core receives Initial Context Setup Failure |
| `protected-mac` | Active UE drops corrupted protected DCCH; the core sees no NAS Registration Complete |
| `missing-key`, `capability` | NGAP rejects missing Security Key or unsupported algorithms before committing |
| `transaction`, `timeout` | Invalid or absent Complete cannot activate the gNB |
| `release-pending` | UE sees protected RRCRelease; the gNB cleans up when its AM acknowledgement is withheld |

The successful relay scenarios also exercise a wrong bearer, a wrong epoch,
duplicate and delayed AMD, and a raw dedicated-frame attempt. The bad-command
scenario keeps a distinct test-owned gNB radio context through primary
security failure, then checks cleanup, stale-epoch rejection and setup on a newer epoch. The test-only relay and
core fixture run in fresh private namespaces. The ordinary executables
contain no fault switch. Logs identify the checked transitions and
`bearer-wire.json` holds bounded synthetic wire evidence without key material.

## Protected user-plane acceptance

Use the same build's production nodes and peer in three fresh namespaces.

```bash
sudo python3 tools/nr-deterministic-integration.py <build-dir> <new-output-dir> --full-bearer --repeat 3
```

The positive full-profile run requires `nr-cli` alongside the gNB, UE and
peer. It uses a private CLI process table and checks the protected NAS
request from `ps-establish` during initial sibling setup and after release.

Append `--scenario <name> --repeat 1` to select `drb-loss`, `drb-tamper`,
`drb-pressure`,
`drb-timeout`, `drb-transaction`, `drb-profile-mismatch`,
`drb-release-config`, `drb-nas-qfi`,
`drb-invalid-lcid`, `drb-unsupported-pdcp`, or `drb-unsupported-rlc`. The positive run requires
`RANWEAVE-NR-PROTECTED-USER-PLANE-COMPLETE` and the namespace cleanup
sentinel. Peer evidence records both directional N3 datagrams and checked
TUN-bound application delivery. The relay independently reassembles AM12,
verifies PDCP12 protection using OpenSSL and matches each exact IP packet
to the N3 record. Records use synthetic data and stay bounded. The synthetic
oracle key stays in the parent-owned temporary runtime directory.

The admission fault sends a fixed burst of 32 IPv4 datagrams over Alpha's
TUN and waits for the relay to observe and drop an Alpha STATUS. The core
peer then verifies Beta's actual N3 delivery. The relay resumes forwarding
Alpha STATUS after that event. The oracle requires Alpha refusal at the RRC
admission point, recovery after a real STATUS, a contiguous PDCP COUNT
sequence and exact post-recovery TUN/N3 delivery. The oversized probes fail
the fixture session's AMBR and do not reach N3. The controlled burst is
an admission case with no performance measurement.

## CM-IDLE and Service Request restoration

Profile 2 can release the access context while preserving an established PDU
session, then restore the protected user plane:

```bash
for scenario in service-request-ul service-request-paging service-request-repeat; do
  sudo python3 tools/nr-deterministic-integration.py <build-dir> "nr-idle/$scenario" \
    --full-bearer --scenario "$scenario" --repeat 1
done
for scenario in service-request-wrong-identity service-request-duplicate \
                service-request-timeout service-request-reject; do
  sudo python3 tools/nr-deterministic-integration.py <build-dir> "nr-idle/$scenario" \
    --full-bearer --scenario "$scenario" --repeat 1
done
```

The peer sends a real NGAP UE Context Release Command, verifies RRC Release and
UE Context Release Complete, retains the PDU session, and either triggers
uplink data or sends an NGAP Paging with the registered 5G-S-TMSI. The UE must
send a Service Request, stage a fresh K_gNB from its uplink NAS COUNT, complete
RRC/AS security, accept the restored DRB without a new NAS Accept, and carry
exact TUN/N3 payloads on the same PSI/address. `service-request-repeat` runs
ten CM-IDLE -> restoration cycles on one registration and one PDU session.

`service-request-wrong-identity` requires the wrong 5G-S-TMSI to be ignored
before the correct Paging restores traffic. `service-request-duplicate`
requires two uplink triggers to merge into one Service Request and one access.
`service-request-timeout` requires T3517 expiry without restoration.
`service-request-reject` requires a protected Service Reject to leave the UE
registered without destroying the session.

Each restored K_gNB is written to the fixture runtime directory so the
independent OpenSSL oracle verifies the new DRB epoch and matches every
protected packet to its exact N3/TUN counterpart. The positive runs require
`RANWEAVE-NR-IDLE-SERVICE-COMPLETE`; the negative runs require
`RANWEAVE-NR-IDLE-SERVICE-NEGATIVE-COMPLETE`. The coverage job runs all six
scenarios and the sanitizer job runs the two positive triggers. See
[the NR CM-IDLE record](../protocols/nr-cm-idle-service-restoration.md).

## Registration Update

The same production profile covers T3512 periodic and TAI-change mobility
Registration Update while preserving the established PDU session:

```bash
for scenario in registration-periodic registration-mobility; do
  sudo python3 tools/nr-deterministic-integration.py <build-dir> "nr-registration/$scenario" \
    --full-bearer --scenario "$scenario" --repeat 3
done
sudo python3 tools/nr-deterministic-integration.py <build-dir> nr-registration/registration-in-list \
  --full-bearer --scenario registration-in-list --repeat 1
```

The initial Registration Accept supplies a 10-second T3512 and a TAI list.
After the established PSI 1/TUN and an NGAP UE Context Release, the peer
either waits for the T3512 expiry or moves the serving TAI to TAC 2. Mobility
and in-list use `nr-cli simulate-cell-change 2`; the command is gated by
`RANWEAVE_NR_FIXTURE_CELL_CHANGE=1` and the RRC keeps that TAC after SIB1
selection. The peer verifies the protected request type, current ngKSI (1),
NAS COUNT, PDU Session Status, last visited TAI and MM Capability omission for
periodic updates. It then returns a protected Registration Accept with the
refreshed TAI list through Initial Context Setup. Each run requires exactly
one initial registration, one PDU session and no leaked TUN.
`registration-in-list` requires no new Initial UE Message and no registration
completion. See [the lifecycle record](../protocols/nr-registration-update-lifecycle.md).

## Real Open5GS qualification is a separate [operations procedure](nr-open5gs-interoperability.md)
with its own authorized topology and wire evidence.

## Production QoS-flow and LTE bearer modification

Use the same isolated Linux prerequisites as the dual-stack fixture. The LTE
matrix uses the production `lte-enb` and `lte-ue` plus the isolated SCTP MME
fixture. The NR matrix uses the production `nr-gnb`, `nr-ue` and `nr-cli`
with the independent OpenSSL oracle.

```bash
for family in ipv4 ipv4v6; do
  sudo python3 tools/lte-dual-stack-integration.py cmake-build-release \
    "reports/evidence/lte-modify-${family}" --scenario "$family" --modify --repeat 3
  sudo python3 tools/nr-deterministic-integration.py cmake-build-release \
    "reports/evidence/nr-qos-${family}" --scenario "qos-$family" --full-bearer --repeat 3
done
for fault in qos-wrong-transaction qos-release-pending; do
  sudo python3 tools/nr-deterministic-integration.py cmake-build-release \
    "reports/evidence/nr-$fault" --scenario "$fault" --full-bearer --repeat 1
done
```

The NR matrix includes malformed policy, unsupported operations, wrong PTI,
wrong session and duplicate/retired QFI. The two additional runs exercise a
wrong protected RRC transaction ID, operation timeout, session release during
a pending modification and a stale completion replay. The sibling session
keeps TUN forwarding and uses the same numeric QFI on its independently
owned DRB. Both RAT fixtures compare exact TUN and tunnel UDP traffic before
and after policy and transport changes. NR records the protected SDAP
End-Marker and integrity and COUNT progression.

CI runs these scenarios in the existing blocking LTE production, NR
coverage and ASan+UBSan jobs. Raw QoS/dual-stack records are outside every
upload-artifact path. The local fixture output can contain raw protected
frames and is kept with local reports.
