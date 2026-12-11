# Real-EPC 256 and isolated 512-UE continuation

Date: 2026-11-25/26
Host: 6 cores, 7,732 MB RAM, 4,096 MB swap, kernel 6.17.0-35-generic
Repository: RANWeave `develop`; production binaries built from `363544b`.
The harness, unit tests, CI job and docs are commit `03c09aa`, pushed to
`origin/develop`; GitHub Actions run 45736677202 passed all 9 jobs at that
exact SHA. This report is local evidence (`docs/history/` is git-ignored).
Authentication material never appears here; subscribers are identified by
IMSI only.

## Verdict

| Workstream | Result |
|---|---|
| Real shared Open5GS EPC, 256 production UEs (`460020000000401`–`656`) | PASS — 256 test MME/SMF/PFCP sessions beside the 4 owner sessions; per-UE UDP probes 0 loss; retention window sampled; production Detach returned the EPC to 4 owner sessions |
| Isolated the multi-UE programme Open5GS, 512 production UEs (`460029900000001`–`512`) | PARTIAL PASS — 512 attach/bearer/DRB/IP, 512 MME/SMF/PFCP sessions, 512-stage and final probes 1024/1024 with 0 loss, 10-minute retention, 512 production Detach to 0 sessions. The 60 s concurrent 8/16/32/64 gate did **not** pass, and the same-eNB reattach failed; see §7, §8, §10 |
| Harness memory model and boundary tests | PASS — 40 unit tests; 3.0 MB/UE host increment, 8.6 MiB process RSS kept separate, 512 MB floor, Swap/PSI gates |
| Same-eNB reattach after an abnormal UE exit | FAILED — timed out waiting for the MME Attach signalling; the multi-UE programme limitation remains |
| 1 MB single-flow TCP probe | FAILED as a probe-tool artifact; 64 KB TCP echo and a 5 s iperf3 TCP sample pass |

Not claimed:

- 512 production UEs against the real shared EPC. The owner directed the real
  EPC to 256 subscribers and the isolated the multi-UE programme instance to 512; the two results
  are kept separate throughout this report.
- GUTI Reallocation (EMM message type 97) is still ignored by the production
  UE, as recorded in the multi-UE programme.
- No live EPC bearer-path update, no live S1 handover and no core-side
  forwarding claim is made from any simulator result.

## 1. Safety constraints observed

- The shared 4G EPC at 10.10.0.139, its HSS MongoDB, OCS, the 5G core, the IMS
  services, FreeSWITCH and Kamailio were never stopped, restarted,
  reconfigured or written to by this run. Subscribers were read only. The
  owner-side shutdown observed at 17:38 and its evidence are described in §2;
  this run neither caused nor reversed it.
- The 512 real-EPC test identities `460020000000401`–`656` were used with
  their existing credentials; nothing was created, modified, deleted or
  printed. The private configuration files are mode 600 and outside Git.
- The isolated the multi-UE programme EPC is a private Open5GS 2.8.0 instance in `d10epc` with its
  own `mongod` and `xcloud_d10` database. It shares no state with the shared
  EPC; no shared subscriber row was written.
- The 512 MB `MemAvailable` floor was enforced before every batch and after
  every batch. No `swapoff`, no sysctl change and no persistent network change
  was made. No shared service was stopped to free memory.
- The host's other working sessions (qodercli, Claude, Firefox and the IMS
  processes) were not touched.

## 2. Real shared EPC: 256 production UEs

Identities: the owner-designated real subscribers `460020000000401`–`656`
(256 UEs) from the current `xcloud` MongoDB, used read-only. The sanitized
inventory is `docs/history/evidence/512-ue-scale/subscribers/manifest.json`.

Topology: the production eNB in the `d10ue` namespace with `s1apIp` and S1-U
`10.99.0.2`, MME `10.10.0.139:36412`, Uu loopback `127.0.0.1:47100`, the host
veth `10.99.0.1` as the PDN test endpoint, `maxUes: 512`.

Result:

- The staged fleet reached all 256 test UEs. The final resumed invocation
  recorded `STAGE 256: active=124 probe_ok=248 probe_fail=0 mme_session=260`
  (the 124 are the UEs that invocation started; the gauge is the whole EPC).
- The shared MME reported 260 sessions = 256 test + the owner's 4; the shared
  SMF/PFCP and GTP-U session gauges agreed.
- Every stage's per-UE 36-byte and 1372-byte UDP probes returned 0 loss and
  0 corrupt. PDN addresses were unique and came from the shared 10.45.0.0/16
  pool.
- The retention window was sampled by the harness monitor; the EPC gauges
  stayed at the full test population until cleanup. The session-count series
  is in `docs/history/evidence/512-ue-scale/resource/process-rss.csv`.
- The memory model observed the same shape as the multi-UE programme: about 2.8 MB/UE of host
  MemAvailable against an 8.6 MiB process RSS.

Cleanup:

- All 256 test sessions were removed through the production UE Detach path
  (`lifecycle: detach`, fresh eNB, `--detach-after-ms 3000`), not by stopping
  the EPC and not by deleting subscriber data.
- After the pass: `mme_session 4`, `gtp2_sessions_active 4`,
  `pfcp_sessions_active 4`; test UE processes 0; test TUNs 0. The owner's 4
  sessions were preserved throughout.
- At 17:38:48–17:38:54, after that verification, the shared EPC's own logs
  record a graceful termination of all seven daemons (HSS, MME, SGW-C, SGW-U,
  SMF, UPF, PCRF) with the owner's four sessions. This run sent no signal to
  those processes and changed no shared configuration, data or service; the
  event coincides with the owner's rebuild activity (the installed binaries
  were rebuilt at 17:23–17:30 by another session). The shared EPC was still
  down when this report was written. Only its owner may restore it; this run
  does not start, stop or reconfigure it.
- Evidence: `docs/history/evidence/512-ue-scale/detach/` and the run log.

## 3. Harness memory model

`tools/lte-multi-ue-scale.py` separates two quantities that the multi-UE programme had conflated:

| Quantity | Value | Role |
|---|---|---|
| Host increment | 3.0 MB/UE initial model | the gate's projection |
| Process RSS | 8.6 MiB/UE | observation only, never the gate |
| Sum PSS at 128 UEs | 1.80 MB/UE | measured cross-check |
| Sum RSS at 128 UEs | 8.24 MB/UE | measured cross-check |
| MemAvailable floor | 512 MB | hard stop |
| SwapUsed growth | 64 MB/batch | material-swap stop |
| Paging | 64 MB/batch with positive SwapUsed growth | material-paging stop |
| PSI some/full | 30 / 5 avg10 | pause |

Rules the implementation keeps:

- Every batch is gated before the first UE starts:
  `MemAvailable - batch * estimate >= 512 MB`, plus a remaining-fleet forecast.
- A batch whose background RSS moved is recorded as confounded.
- The measured estimate is adopted only when the fleet is at least 128 UEs:
  below that, a 100 MB page-cache swing is several MB/UE of pure noise. The
  cumulative cost since the pre-fleet baseline is used, not a single batch
  delta. The 1.80 MB/UE PSS at 128 UEs confirmed that the 3.0 MB/UE model, not
  a noisy batch delta, is the right projection.
- SwapUsed growth and paging are judged on their own magnitudes; background
  page-out with flat UE PSS does not stop the fleet and is not attributed to
  the UEs. PSI has its own sustained-pressure gate.
- The monitor samples once per second: MemAvailable, free, cache, SwapUsed,
  SwapFree, pswpin, pswpout, memory PSI, UE/EHB RSS, UE/EPC PSS and the MME
  session gauge.
- The per-UE routing install deletes any stale rule at the priority, installs
  the source rule and test-endpoint route, and verifies both before the UE is
  reported ready. A missing route is a failed UE, not a silent probe failure.
- A started UE whose process exited is reported and stops the batch; a
  duplicate start is refused.
- 40 unit tests cover the model (`tools/tests/test_lte_multi_ue_scale.py`),
  including the 512-UE precheck, the floor, material and background swap, PSI
  transients, the measured-versus-RSS separation, the outlier that once
  ratcheted the estimate to 32.6 MB/UE, the 128-UE adoption rule, the policy
  route verification and process reconciliation.

## 4. Isolated the multi-UE programme rebuild

- Open5GS 2.8.0 from the local source install (`/usr/local/src/xcloud-5gs/
  install`), non-license build, launched in `d10epc` with its own `mongod`
  (`xcloud_d10`, 127.0.0.1:27017) and no NRF/SCP (4G-only profile).
- Components: HSS, MME, SGW-C, SGW-U, SMF (PGW-C), PCRF, UPF. S1-MME
  `10.97.0.1:36412`, S1-U `10.97.0.1:2152`, internal 127.0.0.2–.9, PDN TUN
  `d10tun` `10.80.0.1/16`, test endpoint `10.98.0.1`, PLMN 460/02, TAC 1,
  APN `cmnet`, MTU 1400.
- FreeDiameter: isolated HSS/MME and PCRF/SMF links over SCTP on 127.0.0.x,
  `SecPort = 0` (TLS not used between simulator peers). The lab certificate
  identities do not match `*.localdomain`, so the unused TLS credential lines
  are not loaded.
- 512 generated subscribers `460029900000001`–`512`, each with independent
  K/OPc/AMF, APN `cmnet`, IPv4; inserted only into `xcloud_d10`. The
  sanitized inventory is `subscribers/isolated-512-manifest.json`; the
  credentials live in a mode-600 manifest outside Git.
- The SMF SBI server was removed from the config: with no NRF/SCP it aborts
  during NRF registration, and 4G PDN does not use SBI.
- The licensed build opens `d10tun` but does not apply the pool address on
  this host; the start script applies `10.80.0.1/16` (the documented operator
  step) before traffic.
- Environment record: `docs/history/evidence/512-ue-scale/
  open5gs-environment.json` (addresses, processes, routes, memory; no keys).

## 5. Isolated 512 acceptance

The accepted fleet run is the one that started at 19:42:26 and finished its
600 s retention at 20:31:47. The earlier 18:52 run also reached 512 with the
same stage table; its evidence is preserved as `resource-success-512`.

| Stage | Probes (36 B + 1372 B) | Loss/corrupt | MME sessions | MemAvailable |
|---|---|---|---|---|
| 1 | 2/2 | 0/0 | 1 | 4964 MB |
| 2 | 4/4 | 0/0 | 2 | 5080 MB |
| 4 | 8/8 | 0/0 | 4 | 5084 MB |
| 8 | 16/16 | 0/0 | 8 | 5078 MB |
| 16 | 32/32 | 0/0 | 16 | 5072 MB |
| 32 | 64/64 | 0/0 | 32 | 5031 MB |
| 64 | 128/128 | 0/0 | 64 | 4976 MB |
| 128 | 256/256 | 0/0 | 128 | 4842 MB |
| 256 | 512/512 | 0/0 | 256 | 4580 MB |
| 320 | 640/640 | 0/0 | 320 | 4444 MB |
| 384 | 768/768 | 0/0 | 384 | 4303 MB |
| 448 | 896/896 | 0/0 | 448 | 4163 MB |
| 512 | **1024/1024** | **0/0** | **512** | **4018 MB** |

- All 512 UEs held a default EPS bearer EBI 5 and a DRB, and each reported
  its own PDN IPv4 address. The MME gauge was 512 at the 512 stage; every
  probe traversed the per-UE DRB, the eNB S1-U, the isolated SGW-U/PGW-U and
  `d10tun`, so the SGW-U/PGW-U session existed for each UE. The SMF/PFCP
  session gauge was not separately snapshotted at that instant.
- The final all-512 probe (after the retention window) mapped 512 UEs and
  returned `probes_ok=1024 probes_fail=0 loss_total=0 corrupt_total=0`.
- Retention: the last 600 seconds of the one-second monitor contain 95 samples
  that are all `mme_sessions=512` (min=max=512). The fleet stayed at 512 for
  the whole harness stability window.
- Memory at 512: 4,018 MB MemAvailable, SwapUsed 2,751 MB (2,757 MB at the
  start; essentially flat), EPC PSS 310 MB, UE sum PSS 905.4 MB (1.77 MB/UE),
  UE sum RSS 4,239.8 MB (8.28 MB/UE). The cumulative host increment at 512
  was 1.96 MB/UE; the measured stage samples (1.40, 1.72, 1.80, 1.87, 1.92,
  1.96 MB/UE at 128–512) are all below the 3.0 MB/UE model, which therefore
  stayed as the conservative projection. No Swap or PSI stop fired and the
  512 MB floor was never approached.
- The fleet phase took 2,961 s including the 600 s retention; the stage probes
  and the attach of 512 UEs are the remainder.

## 6. Single-UE functional checks

- Attach, EPS AKA, NAS security, default EPS bearer EBI 5, E-RAB, DRB and TUN
  address: PASS on the isolated EPC; the UE reached `DRB user plane
  configured` and detached cleanly with the session released.
- ICMP UL/DL: 5/5 replies, 0% loss, RTT 2.8–4.3 ms through the full
  UE→DRB→S1-U→SGW-U→PGW-U→`d10tun` path.
- UDP: the 36-byte and 1372-byte probes return 5/5 with 0 loss and 0 corrupt
  at every stage.
- TCP: a 65,536-byte echo completed with identical hashes at both ends
  (`tcp64-client.result`, `tcp64-server.result`). A 5 s iperf3 sample carried
  19.7 Mbit/s sent / 16.3 Mbit/s received with 0 retransmits while ~90 UEs
  were online.
- The 1,000,000-byte single-flow probe reported a hash mismatch. The probe
  client sends the whole payload before reading, so a full-duplex echo larger
  than the socket buffers deadlocks on TCP flow control: the server received
  668,608 bytes, the client read 76,836 before its receive timeout. The 64 KB
  and iperf3 results show the path itself moves TCP; the 1 MB probe number is
  recorded as a test-tool limitation, not a user-plane defect.

## 7. Concurrent traffic

The 512-UE fleet stayed online and each level ran four UE clients against the
10.98.0.1:5611 echo endpoint. The clients are un-paced UDP senders: 200,000
datagrams of 36 bytes each, fixed 300 µs spacing, then a 180 s wait for echoes.

| Level | Datagrams sent | Echo server received | Clients received | Up-delivery | Result |
|---|---|---|---|---|---|
| 8 | 1,600,000 | 24,136 | 2,464 | 1.51% | FAIL |
| 16 | 3,200,000 | 22,385 | 2,157 | 0.70% | FAIL |
| 32 | 6,400,000 | 21,963 | 1,967 | 0.34% | FAIL |
| 64 | 12,800,000 | 531 | 224 | 0.004% | FAIL |

Interpretation, stated without inventing a cause the evidence does not show:
the loss is not a control-plane failure. The 512 per-UE probes (1024/1024) and
the 64 KB TCP and iperf3 samples pass, and the same UEs carried the 36/1372
byte probes at every stage. The concurrent clients blast UDP without
application backpressure; the production UE deliberately pauses its TUN reader
at 64 unacknowledged DRB PDUs (the user-plane reliability work), so the excess is dropped at the TUN queue.
The client-side minimum RTTs (about 163 s) show a deep backlog rather than an
immediate path failure. A paced concurrent test would be a different
measurement; this run does not have one, so the 60 s concurrent
8/16/32/64 gate is **NOT PASS**.

## 8. Failure isolation and reattach

- UE 300 (10.80.1.45) was SIGKILLed while 512 UEs were online.
- Its neighbours 299 (10.80.1.44) and 301 (10.80.1.47) answered the 1372-byte
  UDP probe with 0 loss immediately afterwards. The victim's MME session was
  left behind by the abnormal exit, as expected without a Detach.
- The same-eNB reattach was attempted with the victim's own configuration
  (same IMSI, radio identity, ports and TUN prefix). The UE reached
  RRC_CONNECTED, then timed out waiting for the MME Attach signalling. This is
  the multi-UE programme stale bridge/MME-context limitation; the SRB/access reset did not
  close it. Result: **FAILED**, not a 512-specific regression.

## 9. Detach and cleanup

- After the post-run tests, the 512 UE processes were stopped and a fresh eNB
  was started against the same isolated MME. The production detach scenario
  then ran for all 512 IMSIs with `triggerAfterMs = 3000`.
- The run reported `RESULT stop_reason=None online=512`; the master then waited
  until the MME session gauge and the UE process count were both 0
  (`drained=True`, `sessions=0`, `ue_processes=0`). The detach monitor's last
  one-second sample is 4 because the final batch was still releasing at the
  harness exit; the post-check is the authoritative 0.
- The isolated eNB and EPC were then stopped, `d10epc` removed, and the per-UE
  policy rules/tables flushed: 0 UE processes, 0 TUNs, no residual namespace.
- The shared EPC was checked read-only again: 0 `mmed` processes, no SCTP
  listener on 36412, no metrics endpoint. It remains down after its owner's
  17:38 shutdown. This run did not start, stop or reconfigure it.

## 10. Capabilities

- `LTE_512_UE_SCALE_ACCEPTED` stays **false**. The accepted subset is 512
  attach/bearer/DRB/IP, 1024/1024 UL/DL probes, 10-minute retention and a
  512-UE production Detach; the 60 s concurrent 8/16/32/64 gate and the
  same-eNB reattach are not pass.
- The real shared EPC portion is 256 UEs (`460020000000401`–`656`), accepted
  and then detached back to the owner's 4 sessions. No 512 real-EPC claim is
  made, and the 512 result is the isolated the multi-UE programme instance.
- GUTI Reallocation (EMM 97) is still ignored by the production UE.
- The isolated SMF runs 4G-only without SBI/NRF; no convergent-core claim is
  made. The Uu remains a simulated loopback envelope, not radio.

## 11. Evidence index

- `docs/history/evidence/512-ue-scale/open5gs-environment.json`
- `docs/history/evidence/512-ue-scale/subscribers/manifest.json` (real 256)
- `docs/history/evidence/512-ue-scale/subscribers/isolated-512-manifest.json`
- `docs/history/evidence/512-ue-scale/resource/` (real-EPC 256)
- `docs/history/evidence/512-ue-scale/detach/` (real-EPC cleanup)
- `docs/history/evidence/512-ue-isolated/resource/` (final 1→512 run)
- `docs/history/evidence/512-ue-isolated/resource-success-512/` (earlier
  independent 512 run; same stage table)
- `docs/history/evidence/512-ue-isolated/resource-attempt4/` …
  `resource-attempt7/` (interrupted attempts, including the 511/512 attempt
  in which one UE timed out; kept as history, not as passes)
- `docs/history/evidence/512-ue-isolated/retention-512.csv`
- `docs/history/evidence/512-ue-isolated/single-ue/` (ICMP, TCP, iperf3)
- `docs/history/evidence/512-ue-isolated/final-probes/` (1024/1024)
- `docs/history/evidence/512-ue-isolated/concurrent/` (four level summaries,
  per-client results and the echo-server counters)
- `docs/history/evidence/512-ue-isolated/failure/` (victim, neighbours,
  reattach log)
- `docs/history/evidence/512-ue-isolated/detach/` (512-UE Detach)
- `docs/history/evidence/512-ue-isolated/pcap/` (capture files; empty,
  see §12)
- `docs/history/evidence/512-ue-isolated/master-summary.json` (per-phase
  outcome and timings)

## 12. Limitations

- The real-EPC portion is 256 UEs by the owner's direction; the 512 result is
  the isolated the multi-UE programme instance. The Uu is a loopback UDP envelope, not radio.
- The concurrent 8/16/32/64 gate is an un-paced UDP blast. It measured queue
  loss, not a paced capacity; the gate is NOT PASS and the report does not
  present a paced alternative.
- The PCAP phase produced three zero-byte files, and its own echo-server probe
  failed: it ran immediately after the last concurrency level while that
  level's server still held 5611. The capture sample is NOT_GENERATED; the
  final per-UE probes and the GTP-U counters are the user-plane evidence.
- One earlier 512 attempt stopped at 511/512 when UE 509 timed out after the
  MME created its bearer and the eNB sent the DRB configuration. The final
  run had no such failure. The harness now supports a bounded targeted
  recovery for a failed start; the final run did not need it.
- The same-eNB reattach after an abnormal exit still fails at the bridge/MME
  stale context.
- GUTI Reallocation remains unhandled. The isolated SMF has no SBI/NRF.
- The shared EPC is down by its owner's 17:38 shutdown. It was not restarted
  here; its last verified state after our 256 cleanup was the owner's four
  sessions, and our read-only checks at 21:09 show no MME process, no 36412
  listener and no metrics endpoint.
- The 1 MB single-flow TCP probe is not a valid saturation test (§6).

## 13. Commit and CI

- Commit `03c09aa` (`feat: carry the isolated d10 fleet to 512 production
  ues`) carries the harness, the 40 unit tests, the new
  `harness-resource-tests` CI job, and the AGENTS/docs updates. It is pushed
  to `origin/develop`.
- GitHub Actions run
  [45736677202](https://github.com/YGone-001/RANWeave/actions/runs/45736677202)
  completed **success** at the exact SHA `03c09aa9e6d765f01530a3dbc4adea5fdbe9c64b`
  (created 2026-11-26T01:34:33Z, updated 2026-11-26T01:43:49Z). All 9 jobs
  passed:
  - Build and test (gcc), Build and test (clang), Test (ASan + UBSan),
    Coverage, Privileged LTE Mobility TUN Integration;
  - Production UE EPS lifecycle (two processes), Production DRB GTP-U User
    Plane (deterministic, blocking), Production UE DRB TUN End-to-End User
    Plane (multi-process, blocking);
  - **Harness resource and memory model tests** — the new job, completed in
    14 s, running the 40 unit tests.
- The C++ tree is unchanged from `363544b`; the harness/docs commit does not
  alter the production binaries used in this report.
