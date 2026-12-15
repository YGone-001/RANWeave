# NR Radio Link Failure Recovery (production multi-process)

Status: `MULTIPROCESS_VERIFIED` (isolated Profile 2, 3/3 fresh process runs). This
record covers the UE and gNB radio-link-failure paths of the real `nr-ue` / `nr-gnb`
driven by a deterministic RLS heartbeat blackout in the private-namespace relay.

## Objective

A registered UE with an active PDU session must detect a radio link failure
independently on both the UE and gNB, retire the old access-stratum context, keep
its NAS registration/security/PDU session, acquire a new radio epoch on the next
access, and restore the original PDU session through the real user-plane path.

## Audited production paths

- gNB: `nr/gnb/rls/udp_task.cpp` heartbeat-cycle timeout (`HEARTBEAT_THRESHOLD`
  2000 ms) → `SIGNAL_LOST` → `GnbRrcTask::handleRlsSapMessage` (`rrc/sap.cpp`) →
  `GnbRrcTask::handleRadioLinkFailure` (`rrc/handler.cpp`) → bearer cleanup
  (`NSR signalling bearer resources cleared`) and NGAP
  `handleRadioLinkFailure` (`ngap/radio.cpp`) → `sendContextRelease(ueId,
  radio-connection-with-ue-lost)` (UE Context Release Request).
- UE: `nr/ue/rls/udp_task.cpp` heartbeat-cycle timeout → `SIGNAL_CHANGED` →
  `UeRrcTask::handleCellSignalChange` → `notifyCellLost` (`rrc/cells.cpp`) →
  `declareRadioLinkFailure` (`rrc/failures.cpp`) → NAS
  `NasMm::handleRadioLinkFailure` (CM-IDLE, MM-REGISTERED, security/session kept,
  T3512 restarted when configured).
- Access-stratum retirement: `UeRrcTask::resetBearers()` plus the per-association
  radio epoch (`++m_nextRadioEpoch`) and the RLS/PDCP generation checks fence stale
  SRB/DRB frames; NAS security is independent and is not invalidated by RLF.

## Fault injection (RLS boundary)

The isolated relay (`tools/nr_fixture_bearer.py`) supports a `blackout` flag: while
set it drops **only** RLS `HEARTBEAT`/`HEARTBEAT_ACK` (`msgType` 4/5) and forwards
every other RRC/SRB/DRB/NAS frame unchanged. Dropping both directions for longer
than the existing 2000 ms threshold makes the real gNB emit `SIGNAL_LOST` and the
real UE emit `SIGNAL_CHANGED`, so both production RLF handlers run; the private
handlers are never called directly. Clearing the flag resumes heartbeats so the UE
rediscovers the cell. The script uses explicit control signals and bounded waits,
not real-time sleeps.

## Procedure (3/3 fresh processes)

1. Initial Registration; establish PDU Session PSI=1 with a real DRB; verify
   bidirectional before-idle traffic and UE address 10.70.1.2.
2. Peer prints `NR-RLF-ARM`; the script enables the heartbeat blackout.
3. Both real sides time out: UE logs `Signal lost for cell` and
   `Radio link failure detected`; gNB logs `NR signalling bearer resources
   cleared UE[1]` and sends a UE Context Release Request
   (`radio-connection-with-ue-lost`).
4. The script clears the blackout; the UE rediscovers the cell (`New signal
   detected for cell[2]`) and the gNB accepts a new access context (`UE[2]`).
5. Peer consumes the UE Context Release Request and completes the AMF release, then
   sends a Paging that triggers a specification-correct mobile-terminated Service
   Request; the original PSI=1 is restored on a fresh downlink TEID.
6. Bidirectional user-plane traffic (`after-rlf`) is verified on the restored bearer.

## Verified assertions

- UE: `Radio link failure detected`, `Signal lost for cell`, later
  `New signal detected for cell`, exactly one `Initial Registration is successful`
  (no re-registration), MM-REGISTERED preserved.
- gNB: bearer resources cleared for the lost UE and a fresh access context for the
  same subscriber.
- Peer: exactly one `NR-PDU-SESSION psi=1` (no duplicate), `NR-PDU-SESSION-RESTORED
  psi=1`, and `NR-N3-UPLINK`/`NR-N3-DOWNLINK` for `after-rlf`.
- Relay: `blackout_drops > 0` (only heartbeat traffic suppressed); all other frames
  forwarded unchanged.
- Clean process shutdown; no leaked TUN interface.

## Evidence

- Production multi-process: `tools/nr-deterministic-integration.py --full-bearer
  --scenario radio-link-failure-recovery --repeat 3` (real `nr-gnb`, `nr-ue`,
  `nr-integration-peer`, production RLS/SRB/RRC/NAS, Profile 2, private netns, real
  TUN). Emits `RANWEAVE-NR-RLF-RECOVERY-COMPLETE radio-link-failure-recovery` per run.
- Deterministic NAS RLF cases: `test/ue/nas/mm/access_failure_recovery.cpp`.

## Boundaries

Isolated synthetic AMF/UPF only; real-core RLF campaigns are
`BLOCKED_AUTHORIZATION`. N2/Xn handover, RRC_INACTIVE, Resume and Reestablishment
are out of scope. Only RLS heartbeat/ack traffic is suppressed; unrelated RRC, SRB,
DRB and NAS messages are never corrupted.
