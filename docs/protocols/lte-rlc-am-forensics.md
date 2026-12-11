# LTE RLC AM forensics

This record describes the bounded per-UE RLC and Uu tracing added for the Uu-drain investigation. It is
opt-in, carries no subscriber secret and never changes protocol behaviour when
it is off.

## What it observes

One event is a JSON line with:

- `ts_ns` and `seq` — a monotonic timestamp and a process-local sequence;
- `role`, `ue_id`, `context_generation`, `bearer_id`, `rlc_entity_id`;
- `direction` (`ul` or `dl`), `event_type` and `reason`;
- `sn`, `ack_sn`, `so_start`, `so_end`, `nack_count`, `poll`;
- `vt_a`, `vt_s`, `vr_r`, `vr_h`, `outstanding`;
- `transmissions`, `retransmissions`, `status_sent`, `status_received`,
  `status_rejected`, `status_nacks`;
- `detail`, a bounded NACK summary or a correlation label.

The RLC entity emits `tx_new`, `tx_retx`, `status_sent`, `rx_status`,
`tx_window_advance`, `rx_amd`, `rx_oow`, `rx_bad`, `rx_status_bad`,
`poll_expiry`, `reorder_expiry` and `rlc_failed`. The DRB runtime adds
`uu_tx`, `uu_tx_fail`, `uu_rx` and `uu_rx_bad`, so a PDU can be followed from
the RLC sender to the peer's Uu dispatch. The UE and eNB processes write
separate files (`ue-ue<id>-ebi<ebi>.jsonl` and `enb-ue<id>-ebi<ebi>.jsonl`) and
are correlated by UE, bearer, SN, ACK_SN and timestamp.

## Controls

| Environment variable | Meaning |
|---|---|
| `RANWEAVE_RLC_TRACE_DIR` | Enables tracing and names the output directory. Unset means off. |
| `RANWEAVE_RLC_TRACE_UES` | `all` or a comma-separated UE id list. Unset means no UE. |
| `RANWEAVE_RLC_TRACE_EBIS` | `all` (default) or a comma-separated bearer list. |
| `RANWEAVE_RLC_TRACE_MODE` | `full` (default) or `anomaly` (status, retransmission, out-of-window, expiry and failure only). |
| `RANWEAVE_RLC_TRACE_MAX` | Per-file event cap; default 50,000. |
| `RANWEAVE_RLC_TRACE_RING` | Per-file in-memory ring size; default 2,048. |
| `RANWEAVE_RLC_TRACE_APPEND` | `1` appends instead of truncating. |

The ring is bounded and is written to a separate `<file>.failure.jsonl`
context file when the entity records `rlc_failed`; it is never a second copy of
the main stream. The writer flushes every 256 lines; a process that is killed
still leaves the lines already written. A file that reaches its cap writes one
`trace_truncated` marker and stops growing; the ring remains bounded. The Uu-drain
reproduction traces predate this separate-file correction; the analyzer
suppresses their duplicate sequences, and the current code writes the context
file only.

The trace contains no IMSI, K, OPc, OP, NAS payload, key or packet payload. It
is a local evidence aid, not an operational log and not a claim about a live
EPC.

## Correlation use

`tools/lte-rlc-forensics.py` reads both sides and reports the first divergence:

```bash
python3 tools/lte-rlc-forensics.py analyze --trace-dir <dir> --ues 1,2,64,128 --ebi 5
```

It reports, per UE, the new PDUs the UE transmitted, the SNs the eNB accepted,
the missing SNs, the retransmission reasons, the STATUS/ACK sequence in each
direction and the first out-of-window event. A missing STATUS is matched by
ACK_SN and a bounded timestamp tolerance; the tolerance is an analysis aid, not
a protocol timer.

## Evidence boundary

A trace proves what this simulator's UE and eNB observed. It does not prove a
3GPP conformance result, a live EPC path update or an RF measurement. Kernel
UDP drops are not visible in the JSONL stream; they come from `/proc/net/udp`,
`/proc/net/snmp`, `/proc/net/softnet_stat` and `ss -uanm` collected alongside
the trace.

## Uu drain and idle-runtime observations

The forensic baseline and the STATUS/ACK analysis are
`docs/history/lte-512-ue-rlc-forensic-baseline.md` and
`docs/history/lte-512-ue-status-ack-analysis.md`.

In the 512-UE reproduction, all eight active UEs failed. The eNB's shared Uu
socket dropped 5,496 datagrams in the first seconds of the paced window
(`Udp: RcvbufErrors` +5,487) while the host CPU PSI was 99%; the eNB process
received only about 0.7% CPU and spent about 43% of the window in runqueue
wait. The reproduced per-UE losses are consistent with those drops: the eNB's
downlink RLC exhausted `maxRetx` on SN 100–130 after missing a UE ACK, and its
shared ACTIVE/FAILED state then stopped uplink RX; the UE's TX window could not
advance and the 64-PDU backpressure never resumed. No ACK_SN, NACK, poll or window
arithmetic inconsistency was found.

The production changes are:

- idle UEs wait 10 ms on the Uu socket instead of 1 ms; active UEs keep 1 ms;
- `EnbMultiplexer::poll` counts Uu-only progress, so `DrainUserPlane` drains up
  to its bounded batch count instead of stopping after one 64-frame batch;
- `UuNasTransport`/`UeSrb1Runtime`/`DrbRuntime` advance their RLCs through
  `AdvanceTo(nowMs)`, so an idle entity is not ticked per millisecond;
- `UuNasTransport::Pump` drains only when the first receive delivered a frame,
  so an idle turn is one wait instead of 64 empty non-blocking receives;
- a received STATUS retransmits at most two PDUs; the peer's next STATUS
  carries the rest, pacing a large NACK report over the existing 5 ms cadence.

The trace does not contain the kernel drop counter; the drop evidence is the
`/proc/net/udp`/`/proc/net/snmp`/`ss` sample in `host/`. The final 512 gates and
the capability result are in the Uu-drain final report. The 64-PDU backpressure, RLC
windows, retransmission limits and the 512 MB memory floor are unchanged.

## Residual-loss boundary

The Uu-drain residual loss was outside the RLC state machine. Per-sequence sender
and echo traces classify a sequence missing at the echo server as uplink
before the echo point, and one the echo received but the sender never saw as
downlink after it. At 16 UEs the loss was the echo server's receive queue
(`SO_RXQ_OVFL` matched 64/122); at 64 UEs it was the eNB S1-U receive queue
(574 dropped PDUs, 727 downlink sequences), while the echo received all
208,000. The RLC windows, retransmission limits, Uu drops (3,330 at the 64-UE
start) and backpressure are unchanged and the Uu drops stayed RLC-recovered.
The fixes are a batched echo receive loop with a once-per-second result write
and an S1-U-first eNB poll with a 64-packet budget; the record is
`docs/history/lte-512-ue-first-loss-analysis.md`.
