# NR Radio Link Failure Recovery (production multi-process)

Status: `NOT_IMPLEMENTED` end-to-end. This increment delivers the RLS
heartbeat-blackout fault primitive in the isolated relay and audits the production
UE/gNB RLF paths, but does **not** claim a passing multi-process RLF recovery
scenario. Do not treat the source presence below as production verification.

## Objective

A registered UE with an active PDU session should detect a radio link failure
independently on both the UE and gNB, retire the old access-stratum context, keep
its NAS registration/security/PDU session, acquire a new radio epoch on the next
access and restore the original PDU session through the real user-plane path.

## Audited production paths

- gNB: `nr/gnb/rls/udp_task.cpp` heartbeat-cycle timeout (`HEARTBEAT_THRESHOLD`)
  → `SIGNAL_LOST` (`NmGnbRlsToRls`) → `GnbRrcTask::handleRlsSapMessage`
  (`rrc/sap.cpp`) → `GnbRrcTask::handleRadioLinkFailure` (`rrc/handler.cpp`) →
  NGAP `RADIO_LINK_FAILURE` (`ngap/radio.cpp` `handleRadioLinkFailure` →
  `sendContextRelease` radio-connection-with-UE-lost) + bearer cleanup.
- UE: `nr/ue/rls/udp_task.cpp` heartbeat-cycle timeout → `SIGNAL_CHANGED` →
  `RlsControlTask::handleSignalChange` → `UeRrcTask` cell-lost handling →
  `declareRadioLinkFailure` (`rrc/failures.cpp`) → `RADIO_LINK_FAILURE` to NAS →
  `NasMm::handleRadioLinkFailure` (keeps NAS security/session, CM-IDLE,
  MM-REGISTERED, restarts T3512 when configured).
- Access-stratum retirement: `UeRrcTask::resetBearers()` and the per-association
  radio epoch (`++m_nextRadioEpoch`) fence stale SRB/DRB frames; the RLS/PDPCP
  generation checks reject late/old frames. NAS security is independent and is not
  invalidated by RLF.

These transitions are consistent with the deterministic RLF cases in
`test/ue/nas/mm/access_failure_recovery.cpp` (RLF while registered, during a Service
Request, duplicated, and active-session preservation).

## Fault primitive implemented (not yet wired to an end-to-end scenario)

The isolated relay (`tools/nr_fixture_bearer.py`) gained a `blackout` flag: while
set it drops only RLS `HEARTBEAT` and `HEARTBEAT_ACK` messages (`msgType` 4/5) and
forwards every other RRC/SRB/DRB/NAS frame unchanged. Dropping both directions for
longer than the existing 2000 ms heartbeat threshold makes the production gNB emit
`SIGNAL_LOST` and the production UE emit `SIGNAL_CHANGED`, i.e. it drives the real
RLF handlers rather than calling private them directly, using the existing protocol
thresholds. Restoring the flag resumes heartbeats so the UE can rediscover the cell.

## Why the scenario is not closed

A full `radio-link-failure-recovery` run must additionally: consume the gNB's NGAP
UE Context Release Request on the AMF side, complete the release, re-accept a new
UE-originated access after the gNB removes the lost-UE context, and carry the
original session's bidirectional traffic. Wiring and stabilising that peer/NGAP
release handshake and the re-access race is not completed in this increment, so the
scenario is `NOT_IMPLEMENTED` and is not added to CI. It is not reported as passed.

## Ledger impact

- `NR_RLF_DETECTION`, `NR_RLF_MM_STATE_TRANSITION`, `NR_RLF_CM_STATE_TRANSITION`:
  `DETERMINISTICALLY_TESTED` (NAS level) / `SOURCE_PRESENT` (RRC/RLS detection).
- `NR_RLF_AS_KEY_RETIREMENT`, `NR_RLF_RADIO_EPOCH_FENCING`,
  `NR_STALE_AS_TRAFFIC_REJECTION`: `SOURCE_PRESENT` (not promoted to production
  verification here).
- `NR_RLF_RECOVERY_MULTIPROCESS`: `NOT_IMPLEMENTED`.

Real-core RLF campaigns remain `BLOCKED_AUTHORIZATION`.
