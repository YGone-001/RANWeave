# LTE and NR rate enforcement

Rates cross the policy boundary in decimal bit/s. The shared platform stores
credit in bit-microseconds and charges eight million units per inner IP byte.
The single owner provides a steady-clock timestamp for each decision. An
admission settles every applicable bucket against that timestamp, then debits
all applicable buckets only when all pass. The first insufficient bucket owns
the rejection. Forwarding counters record the next socket or task boundary.

## Enforcement ownership

| Parameter | Scope and meaning | Uplink owner | Downlink owner | Simulator behavior |
|---|---|---|---|---|
| LTE UE-AMBR | Aggregate ceiling across the UE's non-GBR bearers | E-UTRAN | E-UTRAN | One directional pair per eNB UE entry, shared by the default and non-GBR dedicated bearers |
| LTE APN-AMBR | Aggregate ceiling across non-GBR bearers of the APN | UE and P-GW enforcement at the applicable boundaries | P-GW | UE TUN path enforces the negotiated single-PDN uplink. The isolated peer models downlink. |
| LTE MBR | Per-bearer upper rate for GBR QoS | E-UTRAN | E-UTRAN | Dedicated bearer ceiling in the eNB S1-U path |
| LTE GBR | Per-bearer guaranteed service parameters | E-UTRAN | E-UTRAN | S1AP and NAS validate GBR and MBR in their respective encodings. Admission reservation and minimum service are deferred. |
| NR UE-AMBR | Aggregate ceiling across the UE's non-GBR flows | NG-RAN | NG-RAN | One directional pair per GTP UE context, shared across PSIs |
| NR Session-AMBR | Aggregate ceiling across the PDU session's non-GBR flows | UE and UPF | UPF | NAS retains the authenticated UE policy. The gNB GTP task applies an additional simulator-local guard per PSI. |
| NR MFBR | Individual GBR flow upper rate | NG-RAN. UE for non-3GPP access. | NG-RAN and UPF | Deferred with GBR flow runtime |
| NR GFBR | Individual GBR flow minimum-service parameter | NG-RAN resources | NG-RAN resources | Deferred with admission reservation and scheduling |

The supported rate range is 0 through 4,000,000,000,000 bit/s. An explicit
finite zero has zero burst and refuses nonempty traffic. Absent policy is
permitted where the supported procedure permits the IE to be absent. The
platform represents an explicit unlimited policy separately. LTE S1AP reads
the root BitRate representation up to 10 Gbit/s. Larger unimplemented wire
extensions and out-of-range values are refused. LTE NAS interprets base and
extended APN-AMBR in decimal units and bounds the separate extended APN-AMBR
IE before multiplication. The bounded EPS GBR profile supports the EPS QoS
base and two in-value extensions through 10 Gbit/s. It preserves the S1AP ARP
fields and requires a standardized resource type and a valid GBR/MBR pair.
Operator-defined resource types need a configured mapping. Raw NR paths keep
the first configured QFI. Profile 2 uses the authenticated SDAP QFI and shares
the same session allowance for both supported non-GBR QFIs.

### Burst and updates

For a positive rate, capacity is the larger of one second rounded up to a whole
byte and the packet-size floor. Initial credit is one second rounded down, so a
low rate preserves fractional replenishment and can eventually admit a maximum
packet. The floor is 4096 bytes at LTE S1-U, the configured TUN MTU at the LTE
UE, 8999 bytes for NR Profile 2 and 65535 bytes for the raw NR profiles. At an
update the bucket earns elapsed credit under the previous rate and then clamps
to the new capacity. Repeated policies preserve credit and generation. A finite
policy re-enabled after removal starts empty if that owner has previously had
a finite policy. A new logical owner receives the initial allowance.

The LTE eNB publishes E-RAB QoS and optional UE-AMBR on the successful S1AP
response path. The LTE UE applies its independent protected ESM transaction
after parsing the candidate and sending its own acceptance. A rate-only update
keeps the bearer, TUN and AS state. A dedicated GBR bearer bypasses non-GBR
AMBR and uses its own MBR. Idle access release retains logical bearer policy.
NR UE Context Modification and a bounded, rate-only Resource Modify transfer
wait for the GTP owner's confirmation before NGAP success. Resource Modify
requires the active Profile 2 PSI and matching binding, epoch and transaction.
Any associated authenticated NAS Session-AMBR modification has its own NAS
outcome. An overlapping release for the same PSI waits for the owning GTP
decision before removing the binding. Flow add/remove preserves the shared
allowance.
Session release clears both session buckets. Context release then clears the
shared UE pair after its sessions.

### Accounting

Packet parsing, current bearer and peer checks, and protected radio validation
precede the owning meter. The meters charge the complete inner IP packet once
and exclude GTP headers, SDAP headers, PDCP retries and RLC segments or
retransmissions. The LTE eNB commits a proposed IPv6 router prefix only after
the packet passes its rate check and is accepted by the next hop. Cumulative
owner/direction summaries report packet and IP-byte pairs for offered,
admitted, attributed rate rejection, accepted forwarding and forwarding
failure. NR downlink forwarding is acceptance by the RLS task queue. LTE Uu
forwarding is admission by its DRB submit path. Application goodput is measured
separately. Protocol and association refusals use the respective protocol
diagnostics and never count as rate rejection.

## Standards

| Edition and clause | Applied subject |
|---|---|
| [TS 23.203 V17.2.0 §6.1.7.2](https://www.etsi.org/deliver/etsi_ts/123200_123299/123203/17.02.00_60/ts_123203v170200p.pdf) | EPS standardized QCI resource types |
| [TS 23.401 V17.8.0 §4.7.3 and §5.4](https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/17.08.00_60/ts_123401v170800p.pdf) | EPS UE/APN aggregate ownership and bearer modification |
| [TS 24.301 V18.6.0 §6.4.1–3, §9.9.4.2–3, §9.9.4.29–30](https://www.etsi.org/deliver/etsi_ts/124300_124399/124301/18.06.00_60/ts_124301v180600p.pdf) | Activation, ESM modification, EPS QoS and APN-AMBR encodings |
| [TS 24.008 V18.8.0 §10.5.6.5](https://www.etsi.org/deliver/etsi_ts/124000_124099/124008/18.08.00_60/ts_124008v180800p.pdf) | Legacy negotiated QoS. The selected EPS rate IEs use the TS 24.301 tables. |
| [TS 36.413 V16.4.0 §8.2.2, §8.3.1 and §9.2.1](https://www.etsi.org/deliver/etsi_ts/136400_136499/136413/16.04.00_60/ts_136413v160400p.pdf) | E-RAB Modify, Initial Context Setup, GBR QoS and BitRate |
| [TS 36.300 V18.8.0 §11.4](https://www.etsi.org/deliver/etsi_ts/136300_136399/136300/18.08.00_60/ts_136300v180800p.pdf) | E-UTRAN bearer-level rate control |
| [TS 23.501 V18.6.0 §5.7.1.8](https://www.etsi.org/deliver/etsi_ts/123500_123599/123501/18.06.00_60/ts_123501v180600p.pdf) | UE-AMBR/Session-AMBR and GBR flow policy ownership |
| [TS 23.502 V18.11.0 §4.3.3.2](https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/18.11.00_60/ts_123502v181100p.pdf) | Network-requested session modification |
| [TS 24.501 V18.8.0 §6.3.2 and §9.11.4.14](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf) | Protected 5GSM Session-AMBR |
| [TS 38.413 V18.4.0 §8.2.3 and §8.3.4](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.04.00_60/ts_138413v180400p.pdf) | NGAP Resource Modify, UE Context Modification and aggregate BitRate |
| [TS 38.300 V18.9.0 §12](https://www.etsi.org/deliver/etsi_ts/138300_138399/138300/18.09.00_60/ts_138300v180900p.pdf) | NG-RAN QoS architecture |
| [TS 37.324 V18.0.0 §5](https://www.etsi.org/deliver/etsi_ts/137300_137399/137324/18.00.00_60/ts_137324v180000p.pdf) | SDAP QoS-flow marking and mapping |
| [TS 29.281 V18.2.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/18.02.00_60/ts_129281v180200p.pdf), [TS 38.415 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138415/18.02.00_60/ts_138415v180200p.pdf) | GTP-U G-PDU and N3 PDU Session Container |

See [rate-control acceptance](../operations/qos-rate-control-testing.md).
