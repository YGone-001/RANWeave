# the performance rebaseline — Stage C: S0 revalidation (read-only)

Captured 2026-11-30T08:12Z and refreshed 08:14Z on host `morun`, kernel
6.17.0-35-generic, 6 vCPU. Full key/value fingerprint:
`evidence/baseline_s0_post_r1c.txt`. Script: `/tmp/iapa/fingerprint.sh`
(read-only; no socket, process, database document or sysctl written).

## 1. Repository and CI

| Item | Value |
|---|---|
| RANWeave HEAD / origin/develop | `5fe0334fc1eff314fb7ee3081ab61e4842f0937b` (owner baseline) |
| origin/master | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` — unchanged, frozen |
| Worktree | clean (0 entries) |
| CI run 46369946315 | `Test` #96, exact SHA, **success**, 9/9 jobs (public API, unauthenticated re-verification) |
| `build/lte-enb` | `4fa5748141c0f2c7096b82779b7beb790331cc193795998d5c52eb1c273b9ae3` |
| `build/lte-ue` | `6ab9ec946c92bb3a9e69adfe7b37b6d6aa03deb8b0c8a37aa73cc937afae7afc` |

The Nov 27 `build/` pair was stale (`lte-enb` hashed `bb7d74aa…`); both
binaries were rebuilt from the verified source (`cmake-build-release`,
incremental target build) and reinstalled, after which the worktree is still
clean.

## 2. Shared core identities — rebuilt by the owner, not by this phase

| NF | PID | running exe SHA-256 (16) | on-disk exe SHA-256 (16) | started |
|---|---|---|---|---|
| MME | 2699681 | `b810424f2a99736c` | `892a0ca093977d94` | 11-26 10:16 |
| SGW-C | 2699732 | `69297f895aba740c` | `531d4b0944c21d52` | 11-26 10:16 |
| SGW-U | 2699753 | `c6a785e288269e7f` | `29850ecc2d5da075` | 11-26 10:16 |
| SMF | 2699774 | `9c8dbbbf267f308d` | `fad69ddceea24965` | 11-26 10:16 |
| UPF/PGW-U | 2699832 | `7166f8d9dc20142e` | `2b87e6eeb4a44271` | 11-26 10:16 |
| OCS (xcloud-gnc-ocs) | 3504806 | `32138012150a0753` | same | 11-27 16:08 |

- **Every xcloud-5gs NF runs a binary that is no longer the one on disk**
  (`/proc/<pid>/exe` is `(deleted)`): the owner rebuilt/reinstalled after the
  restart. Open5GS source HEAD is now `fb3453e8` (A-3 recorded `7df8ada9`) with
  `M src/upf/gtp-path.c` still uncommitted and the old `install.debug-backup/`
  gone. Recorded, never touched.
- Gauges now live in `install/var/log/xcloud/*.log`; `install/var/log/open5gs/`
  is a stale pre-rebuild tree ending in `terminate...done` (11-25 17:38). Using
  the stale path would read `SGWU/UPF/MME = 0` while six sessions are live.
- Live gauges at 15:58Z: SGW-U 6, UPF 6, SMF 6, SMF metrics gtp2 6 / pfcp 6 /
  bearers 6; MME eNB-UE 0 at 16:14Z.

## 3. Sockets

| Socket | Inode | Endpoint | rb | rxq | drops |
|---|---|---|---|---|---|
| SGW-U | 41473317 | 10.10.0.139:2152 (`8B000A0A:0868`) | **212,992** | 0 | 0 |
| PGW-U | 41479290 | 127.0.0.7:2152 | 212,992 | 0 | 0 |
| SMF | 41473328 | 127.0.0.4:2152 | 212,992 | 0 | 0 |

SGW-U data thread TID **2699755** (state S). Every socket is 20× smaller than
A-3's 4 MiB budget because the daemons restarted under `rmem_default=212992`;
the historical nine-drop counter belonged to inode 2075947, which no longer
exists. `rmem_max/rmem_default/wmem_max` all 212,992 — unchanged, as required.

Host-namespace `snmp.Udp` shows cumulative `RcvbufErrors = 1,057,079` (equal to
`InErrors`); per-socket drops are 0, so the cumulative errors belong to other
owner sockets since boot. Only a delta during a run would be meaningful.

## 4. OCS and sessions

| Field | Value |
|---|---:|
| total | 274,877,906,944 |
| used | 140,579,928,867 |
| reserved | 10,485,760 |
| available | 134,287,492,317 |
| invariant gap | **0** |
| headroom above 120 GB reserve | **14,287,492,317** |

- `;272` is **closed**; `;298` is **active** with `used_total 1,081,353,753`.
  A-3 charged 1,080,102,667, so the still-open session has accrued a further
  1,251,086 B since 11-19. This confirms the prompt's warning: do not assume
  either session's state.
- 8,826 Gy sessions total, **179 active**, for 6 live EPS sessions. The active
  set is owner/IMS usage and must not be cleaned up here.
- The shared MME is taking real traffic during this audit
  (`InitialUEMessage`, `Service request`, IMSIs `…005`/`…006`, 16:13–16:14Z).

## 5. Host and development state

- MemAvailable 5,064,708 kB; SwapUsed ≈ 2,325,080 kB; PSI cpu/mem 0.00, io 0.19;
  softnet dropped 0; no OOM; load1 0.58.
- No `lte-enb`, `lte-ue`, `iperf3`, `tcpdump` or compiler running. Only
  `d10ue` namespace exists; `d10epc` is absent (R1C teardown).

## 6. Verdict

**S0 revalidated read-only; shared core NOT stable for load.** It is alive,
error-free and the OCS reserve is intact, but it is under active owner
reconfiguration (running binaries ≠ installed binaries, uncommitted UPF source,
live subscriber churn) and its SGW-U receive budget is 20× smaller than at A-3.
A shared-EPC experiment is therefore both **unauthorised** and **inadvisable**;
`SHARED_EPC_LIVE_RUN_STATUS = BLOCKED_AUTHORIZATION` (no fresh approval) and the
A-3 profile is run on the isolated EPC only.
