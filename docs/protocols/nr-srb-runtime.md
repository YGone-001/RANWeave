# Production NR signaling bearer runtime

The bearer-aware profile uses the production UE and gNB RRC actors to
serialize calls to shared NR signaling entities. The UE NAS actor still
owns NAS authentication and algorithms, and the gNB NGAP actor still
owns core-facing context and session state.

## Establishment and configuration

- RLS heartbeats and the existing MIB/SIB1 receive path establish a cell
  association and selection. UE RRC packages the first NAS message in the
  Setup procedure. RRCSetupRequest, RRCSetup and a barred-cell RRCReject
  pass through SRB0 with RLC TM giving byte-identical CCCH SDUs.
- The gNB RRCSetup encodes RadioBearerConfig with one SRB-ToAddMod for SRB1
  and a CellGroupConfig MCG RLC-BearerConfig entry linking LCID 1 to SRB1.
  Omitted per-bearer values select the bounded defaults. The UE checks the
  identities and rejects unsupported explicit configurations before
  creating SRB1. The implemented subset follows [TS 38.331 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138331/18.04.00_60/ts_138331v180400p.pdf)
  §§5.3.3, 6.3.2 and 9.2.1.
- SRB1 uses PDCP12 with t-Reordering infinity and AM with 12-bit SN,
  t-PollRetransmit 45 ms, t-Reassembly 35 ms, polling thresholds infinity,
  maxRetxThreshold 8 and t-StatusProhibit 0 ms. RRCSetupComplete uses the
  matched RRC transaction ID over this real PDCP/AM path. Initial NAS
  moves to NGAP only after accepted SetupComplete. Later UL/DL Information
  Transfer uses the same signaling bearer.
- The CCCH/DCCH distinction follows [TS 38.321 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138321/18.04.00_60/ts_138321v180400p.pdf)
  §4.5.3 and the SRB1 LCID association follows TS 38.331 §9.2.1.
  The simulated grant mechanism belongs to RLS.

## Scheduling, admission and lifetime

The RRC owner drives the existing RLC engine with writable grants and
`tryReceiveSdu`. A bounded burst consumes up to eight grants per active
event. An additional wake is armed when that burst is exhausted.
RLC's monotonic timer deadlines and PDCP's reorder deadline join the
procedure deadline. Tokens fence superseded wakes. Idle SRBs schedule
no periodic bearer polling. RLC admission retries retain the protected
PDU sealed by the original PDCP COUNT. AM STATUS and timer-driven poll
actions belong to RLC, including retransmission of sealed segments.

Engine callbacks copy borrowed buffers into bounded deferred queues.
The RRC owner dispatches staged outputs after returning from the engine.
The bearer epoch, UE/cell association and receive direction are checked
before protocol dispatch. NGAP uses a separate monotonically assigned
pending initial-context token, matched with the RRC epoch on the reply.

An active-context release emits RRCRelease through protected SRB1. The
gNB keeps the bearer until accepted by AM or until a bounded failure/guard
closes it. The UE sends available AM feedback before RRCRelease dispatch
can clear the bearer. RRC setup/security failure, radio-link loss, local
release and shutdown invalidate the local bearer and keys. New connection
epochs fence stale transport. The selected profile does not implement
RRC reestablishment, resume, SRB2 or DRB establishment.

See [radio transport](nr-radio-bearer-transport.md) and
[AS security activation](nr-rrc-as-security-activation.md).
