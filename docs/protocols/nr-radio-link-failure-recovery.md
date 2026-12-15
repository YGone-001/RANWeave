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
7. Before RLF the relay captures one genuine old-epoch SRB1 uplink and downlink frame
   and one genuine old-epoch DRB uplink and downlink frame. After the PDU session is
   restored on the new radio epoch, the script replays all four frames through the
   **current** RLS transport association envelope (fresh STI, current prefix) while
   preserving the original inner `BearerFrame` epoch and protected PDCP bytes. The
   real gNB and UE reject each one at the bearer ingress by radio epoch; then fresh
   `after-rlf` traffic must still flow. See
   [nr-as-security-retirement-and-radio-epoch.md](nr-as-security-retirement-and-radio-epoch.md).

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
- Stale epoch fencing: `stale_injections == 4` with all four old-epoch frames replayed
  through the current association; the production UE and gNB each log one stale SRB1
  rejection and one stale DRB rejection; the fresh-epoch DRB and SRB still carry the
  exact expected traffic. The restored epoch is strictly greater than the old epoch.
- Independent cryptography: the restored DRB epoch is decoded with its own
  `as-reference-restored-*.key` and every DL/UL protected packet has an exact TUN/N3
  counterpart; every restored-epoch SRB1 PDU decrypts/authenticates with the restored
  K_RRCenc/K_RRCint at its PDCP COUNT (both directions, both integrity-only activation
  and ciphered integrity-protected messages).
- Clean process shutdown; no leaked TUN interface.

## Evidence

- Production multi-process: `tools/nr-deterministic-integration.py --full-bearer
  --scenario radio-link-failure-recovery --repeat 3` (real `nr-gnb`, `nr-ue`,
  `nr-integration-peer`, production RLS/SRB/RRC/NAS, Profile 2, private netns, real
  TUN). Emits `RANWEAVE-NR-RLF-RECOVERY-COMPLETE radio-link-failure-recovery` and
  `RANWEAVE-NR-STALE-REJECTION-COMPLETE old-epoch=1 new-epoch=2
  frames=[...]` per run.
- Stale radio-epoch replay and independent OpenSSL verification (relay capture,
  re-envelope and production rejection): `tools/nr_fixture_bearer.py`
  (`inject_stale`, `verify_srb_epoch`) and `tools/nr_fixture_drb.py`
  (`DataOracle.restored`).
- Deterministic lifecycle cases: `nr/bearer/as-key:*`, `nr/bearer/as-history:*`,
  `nr/bearer/srb-epoch:*`, `nr/bearer/up-keys:*`, `nr/bearer/drb-epoch:*`,
  `nr/pdcp/release:*`; plus the NAS RLF cases in
  `test/ue/nas/mm/access_failure_recovery.cpp`.

## Boundaries

Isolated synthetic AMF/UPF only; real-core RLF campaigns are
`BLOCKED_AUTHORIZATION`. N2/Xn handover, RRC_INACTIVE, Resume and Reestablishment
are out of scope. Only RLS heartbeat/ack traffic is suppressed; unrelated RRC, SRB,
DRB and NAS messages are never corrupted.
