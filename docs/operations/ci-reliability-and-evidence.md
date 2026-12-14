# CI reliability and NR acceptance evidence

## Job matrix

The workflow has 12 job definitions; the `build` and `standalone-rat` matrices
expand to 13 blocking instances:

```text
build (GCC, Clang)                 2
sanitizers (ASan + UBSan)          1
nr-idle-restoration                1
nr-registration-update             1  (new, blocking)
coverage                           1
production-ue-lifecycle            1
production-ue-user-plane           1
production-ue-tun-user-plane       1
privileged-tun                     1
harness-resource-tests             1
standalone-rat (LTE, NR)           2
```

`Production NR Idle Restoration (multi-process, blocking)` and
`Production NR Registration Update (multi-process, blocking)` are required
status checks. Adding them to repository branch protection is an owner/admin
action; this workflow does not change GitHub repository settings.

## NR idle restoration job

Release build in `cmake-build-idle`; targets `nr-tests nr-gnb nr-ue
nr-integration-peer`; `timeout-minutes: 30`, acceptance step `timeout-minutes:
8`. It runs real production processes in fresh net/PID namespaces with Profile
2, protected DRB12/AM12, real TUN and the simulated AMF/UPF:

| Scenario | Runs | Required evidence |
|---|---|---|
| `service-request-ul` | 3 | 3 completion sentinels, exact TUN/N3 |
| `service-request-paging` | 3 | 3 completion sentinels, exact TUN/N3 |
| `service-request-wrong-identity` | 1 | wrong 5G-S-TMSI ignored, then correct restore |
| `service-request-duplicate` | 1 | two triggers, one access |
| `service-request-timeout` | 1 | T3517 expiry, no restore |
| `service-request-reject` | 1 | protected reject, session retained |
| `service-request-repeat` | 1 | 10 `NR-IDLE-SERVICE-RESTORED` markers |
| `drb-timeout` | 3 | failed access rolls back, session/TUN retained |

The job asserts sentinel counts, not only the Python exit code. It uploads
`nr-idle-release/` and the scenario logs with `if: always()`.

## NR registration update job

Release build in `cmake-build-registration`; targets `nr-tests nr-gnb nr-ue
nr-cli nr-integration-peer`; `timeout-minutes: 30`. It first runs
`--test-case="ue/nas/mm/registration:*"` for T3512, KSI/COUNT, TAI and
T3511/T3502/T3346 behavior, then the production scenarios:

| Scenario | Runs | Required evidence |
|---|---|---|
| `registration-periodic` | 3 | 3 completion sentinels, one protected request per run |
| `registration-mobility` | 3 | 3 completion sentinels, TAI change through RRC-to-NAS |
| `registration-in-list` | 1 | no Registration Update access, TUN retained |

Each run asserts one initial registration, one PDU session and a clean TUN
removal. It uploads `nr-registration/` and the scenario logs with
`if: always()`.

## Coverage job

The former monolithic integration step is split without changing its commands
or clearing gcda:

1. Legacy, SRB and Profile 2 (3 each).
2. NR idle restoration (all seven scenarios).
3. Registration Update periodic and mobility (3 each) plus in-list (1).
4. IPv6 and IPv4v6 (3 each).
5. QoS modification (3 + two negative profiles).
6. Hierarchical rate (3 each).
7. DRB faults (all existing scenarios, including `drb-timeout`).
8. SRB faults (all existing scenarios).

All steps share `cmake-build-coverage`; gcda is not cleared between them. The
existing `gcda` non-empty checks and gcovr report remain. Idle runtime objects
(`nas/sm/resource.cpp`, `nas/sm/sap.cpp`, `nas/mm/messaging.cpp`,
`rrc/connection.cpp`, `rrc/sap.cpp`, `rrc/drb.cpp`) are checked for execution.
Coverage is `timeout-minutes: 45`; scenario steps use
`if: ${{ !cancelled() }}` so later evidence is still collected after a failure.

Artifacts include `nr-integration-coverage`, `nr-srb-coverage`,
`nr-drb-coverage`, `nr-idle-coverage`, `nr-registration-coverage`,
`nr-ipv6-coverage`, `nr-ipv4v6-coverage`, `nr-qos-coverage`,
`nr-rate-coverage`, `nr-drb-faults`, `nr-srb-faults` and the QoS/rate logs.

## Sanitizer job

Existing ASan+UBSan coverage is retained. The idle set adds
`service-request-duplicate`, `service-request-reject` and
`service-request-timeout` to the UL/Paging runs. The job is
`timeout-minutes: 45`; artifacts include `nr-idle-asan/` and
`nr-registration-asan/`. No sanitizer check was
weakened.

## Timeout and synchronization policy

- Production timers (T3517, RRC transaction, RLC AM timers, `maxRetx`) are
  unchanged.
- Fixture event waits use explicit markers or counts with monotonic bounds.
- Job/step budgets are CI infrastructure limits, not protocol timers.
- `wait_for`/`wait_for_count` report the process exit code, marker, elapsed
  time and the log tail on failure; failures still propagate to the job.
- No unconditional retry and no sleep-based success path.

## DRB access-failure root cause

`drb-timeout`, `drb-transaction` and `drb-release-config` deliver the NAS PDU
Session Establishment Accept, and the UE successfully establishes the logical
PDU session and TUN. The access DRB RRCReconfiguration then fails or times out;
the gNB releases the access context and the UE enters CM-IDLE. The old fixture
expected the TUN to be deleted. That is a `FIXTURE_SEMANTIC_MISMATCH` with the
corrected CM-IDLE model: a failed **access** transaction rolls back, while the
established logical session/TUN is retained for Service Request restoration.
The fixture now asserts both facts and still checks TUN removal after the
production process stops. If a NAS release was actually applied in
`drb-release-config`, the fixture requires TUN removal instead. Release,
Debug+coverage and ASan+UBSan each pass all three scenarios 5/5 after the fix
(coverage: full 11-scenario DRB fault matrix PASS).

## Evidence and privacy

Every production job uploads its scenario directory with `peer.log`, `gnb.log`,
`ue.log`, `bearer-wire.json`, `binaries.sha256` and failure logs when present.
The workflow name/run carries the full SHA. No live-core credentials,
subscriber authentication material or protected captures are uploaded.
