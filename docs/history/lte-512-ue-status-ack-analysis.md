# 512-UE STATUS/ACK analysis

Date: 2026-11-27
Reproduction: isolated 512-UE fleet, 8 active UEs, 50 pps/UE, 60 s window.
Traces: `docs/history/evidence/512-ue-drain-backoff/rlc/`.
Analyzer: `tools/lte-rlc-forensics.py`; the failure-ring copy in the captured
traces is suppressed by event sequence, so the counts below are actual events.

## 1. Method

The UE and eNB write separate JSONL streams. Each event carries the monotonic
timestamp, UE, bearer, direction, event type, SN/ACK_SN and the current window
and counter state. The analyzer:

1. loads both sides and removes duplicate ring-flush lines by `seq`;
2. builds the UE's new-PDU SN set and the eNB's accepted SN set;
3. matches every STATUS/ACK by ACK_SN and a bounded timestamp tolerance;
4. reports the first divergent event and the direction-specific counts.

The tolerance is an analysis aid, not a protocol timer; the trace is the
evidence.

## 2. Per-UE totals

| UE | UL new | eNB accepted | missing | eNB STATUS sent / UE seen | UE STATUS sent / eNB seen | eNB last ACK seen | UE last ACK seen | eNB DL failed SN | UE UL failed SN |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 195 | 132 | 63 | 95 / 91 | 44 / 43 | 130 | 131 | 130 | 131 |
| 2 | 199 | 135 | 64 | 97 / 97 | 54 / 48 | 120 | 134 | 120 | 134 |
| 3 | 176 | 140 | 36 | 116 / 110 | 49 / 47 | 110 | 138 | 110 | 138 |
| 4 | 193 | 121 | 72 | 89 / 89 | 51 / 42 | 110 | 121 | 110 | 121 |
| 5 | 167 | 127 | 40 | 80 / 80 | 44 / 35 | 100 | 123 | 100 | 123 |
| 6 | 180 | 112 | 68 | 80 / 80 | 55 / 45 | 100 | 112 | 100 | 112 |
| 7 | 171 | 104 | 67 | 70 / 69 | 40 / 40 | 100 | 100 | 100 | 100 |
| 8 | 165 | 102 | 63 | 71 / 71 | 45 / 39 | 100 | 102 | 100 | 102 |

UE 64/128/256/384/512 had no missing SN in their five-packet stage probes; those
probes are not a sustained 50 pps comparison.

## 3. The first loss

The failure-ring copy is not the first loss. The earliest out-of-window events
in the raw trace (`monotonic ns ≈1184260…`) belong to the 512-UE attach stage
probes and show that the same Uu loss existed at low rate before the paced
window. They are not the hard failure.

The hard failure begins with the Uu socket overflow at the start of the paced
window: the eNB's port 47100 already held 193,152 bytes (~91% of its 212,992-byte
buffer) at the first paced sample, and its drop counter moved from 2,158 to
5,496 before the queue drained. The `Udp: RcvbufErrors` counter increased by
5,487. The frames lost in that interval include STATUS/ACK frames.

The trace then shows the expected consequence in both directions:

- For UE 1, the eNB's last received UE ACK was 130; the UE had delivered
  downlink SN 130 and sent ACK 131. That ACK is the one UE STATUS the eNB did
  not see. The eNB retransmitted SN 130 38 times and failed. The UE failed on
  SN 131 after 57 retransmissions.
- For UE 2, the eNB's last received UE ACK was 120 and its downlink TX failed on
  SN 120; the UE had delivered 132 downlink PDUs. The UE failed on SN 134.
- For UE 4, the last UE ACK seen by the eNB was 110 and the eNB failed on SN
  110; the UE failed on SN 121.
- For UE 6, the last UE ACK seen by the eNB was 100 and the eNB failed on SN
  100; the UE failed on SN 112.

The exact last-ACK/first-failed relation differs by one or a few SNs because the
two directions are independent, but the pattern is the same: once a STATUS/ACK
frame is dropped, the sender's poll/retransmit timer repeats the same PDU until
`maxRetx`. No ACK_SN arithmetic error is present: the accepted SNs advance in
order, the last received ACK is the failed SN, and the NACK counts (826 for UE
3, 260 for UE 5) are processed into retransmissions rather than discarded.

## 4. Window, poll and backpressure

- `tx_window_advance` events advance `VtA` exactly by the ACK_SN delta; no
  skipped or out-of-range advance was observed.
- `poll_expiry` events are followed by a retransmission of the oldest stored
  PDU with a poll; the UE and eNB poll counts are consistent with the 40 ms
  timer.
- `reorder_expiry` was 0 in the failure window; no reordering hole was
  acknowledged past.
- The UE's the 64/16 backpressure paused at 63–72 outstanding PDUs and never resumed
  because the ACK path that would reduce the window was losing frames. The
  pause itself is correct; the resume condition is not reached.

## 5. Conclusion

The RLC state machine, ACK_SN progression, NACK handling, poll/retransmit
timers and window arithmetic all behave as designed for the frames that arrive.
The failure is the loss of STATUS/ACK frames on the eNB's shared Uu socket under
the 512-process host load. The eNB's single ACTIVE/FAILED state then stops
uplink RX after its downlink TX fails, turning a transport loss into a
bidirectional RLC failure. The loss is not asserted to be one-directional: UE 7
also has a missing downlink SN 100. The minimal fix is the idle UE wait backoff
and the Uu-progress drain accounting; no RLC window, SN, poll, STATUS,
retransmission or backpressure parameter is changed.
