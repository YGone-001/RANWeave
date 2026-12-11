# Historical engineering records

This index groups the archived reports by technical subject. Every record keeps
its original measurements, commit SHAs, CI run identifiers and verdicts.
Development-stage numbering was removed from titles and narrative prose;
gate identifiers and authorization request labels inside evidence tables keep
their original values for traceability. Text evidence
lives under `docs/history/evidence/` with a `manifest.md` per topic; raw
captures, experiment binaries and subscriber material remain local.

## 1. NR Registration and NAS

No standalone record is archived under this subject; the current design records describe the state.

## 2. LTE Registration and EPS-AKA

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-enb-boundary-closure`](lte-enb-boundary-closure.md) | eNB Boundary Closure | PARTIALLY_ACCEPTED | `d68d001f` | — | Stated in the record | — |
| [`lte-enb-multiplexer-srb1-integration`](lte-enb-multiplexer-srb1-integration.md) | eNB Multiplexer SRB1 Integration | ACCEPTED | `3b171284` | — | — | — |
| [`lte-nas-over-srb1-s1ap-security`](lte-nas-over-srb1-s1ap-security.md) | NAS over SRB1, S1AP and AS Security | PARTIALLY_ACCEPTED | `57af18e4` | — | Stated in the record | — |
| [`lte-production-integration-eps-attach`](lte-production-integration-eps-attach.md) | Production Integration and EPS Attach Closure | PARTIALLY_ACCEPTED | `3aec68b9` | — | Stated in the record | — |
| [`lte-production-ue-srb1-attach-record`](lte-production-ue-srb1-attach-record.md) | Production UE SRB1 Attach | PARTIALLY_ACCEPTED | `8899496b` | — | Stated in the record | — |
| [`lte-real-epc-attach-user-plane`](lte-real-epc-attach-user-plane.md) | Real Open5GS EPC Integration: Production UE Attach & Bidirectional User Plane | PARTIALLY_ACCEPTED | `8b54dfe4` | — | Stated in the record | [evidence](evidence/real-epc-integration/manifest.md) |
| [`lte-ue-nas-transport-seam`](lte-ue-nas-transport-seam.md) | UE NAS Transport Seam | PARTIALLY_ACCEPTED | `0d5d1d0b` | — | Stated in the record | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 3. LTE RRC and Radio Access

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-simulated-uu-rlc-tm-srb0`](lte-simulated-uu-rlc-tm-srb0.md) | Simulated Uu Transport, RLC TM and SRB0 Initial Access | ACCEPTED | `c5e5cd57` | — | — | — |
| [`lte-srb1-pdcp-rrc-setup-complete`](lte-srb1-pdcp-rrc-setup-complete.md) | SRB1 PDCP Runtime and RRCConnectionSetupComplete | ACCEPTED | `4bfc025d` | — | — | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 4. LTE User Plane

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-default-bearer-drb-gtpu-user-plane`](lte-default-bearer-drb-gtpu-user-plane.md) | Production UE Default EPS Bearer, DRB & Bidirectional GTP-U User Plane | PARTIALLY_ACCEPTED | `e1708fa8` | — | Stated in the record | — |
| [`lte-default-bearer-user-plane-baseline-audit`](lte-default-bearer-user-plane-baseline-audit.md) | Baseline User-Plane Audit | AUDIT | `e1708fa8` | — | Stated in the record | — |
| [`lte-production-ue-detach-lifecycle`](lte-production-ue-detach-lifecycle.md) | Production UE Detach & EPS Lifecycle Closure | PARTIALLY_ACCEPTED | `cfa31264` | — | Stated in the record | — |
| [`lte-tun-drb-end-to-end-baseline-audit`](lte-tun-drb-end-to-end-baseline-audit.md) | Baseline Integration Audit | AUDIT | `b83b36c3` | — | Stated in the record | [evidence](evidence/tun-drb-end-to-end/manifest.md) |
| [`lte-tun-drb-end-to-end-user-plane`](lte-tun-drb-end-to-end-user-plane.md) | Production UE TUN-Backed DRB End-to-End User Plane | PARTIALLY_ACCEPTED | `b83b36c3` | — | Stated in the record | [evidence](evidence/tun-drb-end-to-end/manifest.md) |
| [`lte-user-plane-baseline-performance`](lte-user-plane-baseline-performance.md) | Baseline Performance Reproduction | PARTIAL | `81e34a3a` | — | Stated in the record | — |
| [`lte-user-plane-reliability-backpressure`](lte-user-plane-reliability-backpressure.md) | Production UE User-Plane Reliability, Backpressure and Single-UE Performance Stabilization | PARTIAL | `—` | — | Stated in the record | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 5. GTP-U and Tunnel Lifecycle

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-sgwu-first-burst-attribution`](lte-sgwu-first-burst-attribution.md) | Single Live SGW-U First-Burst Attribution | ACCEPTED | `53d23ff9` | — | — | — |
| [`lte-sgwu-first-burst-drops`](lte-sgwu-first-burst-drops.md) | SGW-U First-Burst Drop Attribution | BLOCKED_OCS_BUDGET | `49153cc2` | — | Stated in the record | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 6. RLC and PDCP

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-nr-rlc-am-compatibility-audit`](lte-nr-rlc-am-compatibility-audit.md) | LTE/NR RLC AM Compatibility Audit | AUDIT | `241947e9` | — | Stated in the record | — |
| [`lte-pdcp-srb-drb-profile-conformance`](lte-pdcp-srb-drb-profile-conformance.md) | LTE PDCP SRB/DRB Profile Conformance Correction | ACCEPTED | `a7705baf` | — | — | — |
| [`lte-rlc-am-entity-implementation`](lte-rlc-am-entity-implementation.md) | LTE RLC AM Entity | PARTIALLY_ACCEPTED | `241947e9` | — | Stated in the record | — |
| [`lte-rlc-am-li-completion`](lte-rlc-am-li-completion.md) | LI Completion | PARTIALLY_ACCEPTED | `a6146ad0` | — | Stated in the record | — |
| [`lte-rlc-am-over-simulated-uu`](lte-rlc-am-over-simulated-uu.md) | LTE RLC AM over the Simulated Uu | ACCEPTED | `fee59a3d` | — | — | — |
| [`lte-rlc-am-partial-nack-closure`](lte-rlc-am-partial-nack-closure.md) | Partial NACK Closure | PARTIALLY_ACCEPTED | `a4ae987b` | — | Stated in the record | — |
| [`lte-rlc-am-wire-codec`](lte-rlc-am-wire-codec.md) | LTE RLC AM Wire Codec | PARTIALLY_ACCEPTED | `e75d0ac1` | — | Stated in the record | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 7. Paging and Mobility

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-production-ue-ecm-idle-paging`](lte-production-ue-ecm-idle-paging.md) | Production UE ECM-IDLE Service Request & Paging | PARTIALLY_ACCEPTED | `d6b351d9` | — | Stated in the record | — |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 8. UE Scalability

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-512-ue-activity-aware-scheduler`](lte-512-ue-activity-aware-scheduler.md) | 512-UE activity-aware scheduling | PARTIAL | `75bc80a2` | — | Stated in the record | — |
| [`lte-512-ue-concurrent-traffic-audit`](lte-512-ue-concurrent-traffic-audit.md) | 512-UE concurrent traffic audit | AUDIT | `—` | — | Stated in the record | — |
| [`lte-512-ue-continuation-acceptance`](lte-512-ue-continuation-acceptance.md) | Real-EPC 256 and Isolated 512 UE Continuation | PARTIAL | `03c09aa9` | — | Stated in the record | — |
| [`lte-512-ue-first-loss-analysis`](lte-512-ue-first-loss-analysis.md) | First-Loss Analysis | ANALYSIS | `79cd715` | — | Stated in the record | — |
| [`lte-512-ue-first-loss-fixes`](lte-512-ue-first-loss-fixes.md) | 512-UE first-loss fixes | ACCEPTED | `5fe0334f` | [lte-512-ue-first-loss-analysis](lte-512-ue-first-loss-analysis.md) | — | — |
| [`lte-512-ue-paced-concurrency`](lte-512-ue-paced-concurrency.md) | 512-UE paced concurrency investigation | PARTIAL | `03c09aa9` | — | Stated in the record | — |
| [`lte-512-ue-rlc-forensic-baseline`](lte-512-ue-rlc-forensic-baseline.md) | Forensic Baseline | ANALYSIS | `bd70b785` | — | Stated in the record | — |
| [`lte-512-ue-rlc-scheduler-audit`](lte-512-ue-rlc-scheduler-audit.md) | RLC Runtime Scheduler Audit | AUDIT | `—` | — | Stated in the record | — |
| [`lte-512-ue-status-ack-analysis`](lte-512-ue-status-ack-analysis.md) | STATUS / ACK Analysis | ANALYSIS | `—` | — | Stated in the record | — |
| [`lte-512-ue-uu-drain-idle-backoff`](lte-512-ue-uu-drain-idle-backoff.md) | 512-UE drain and idle backoff | PARTIAL | `bd70b785` | — | Stated in the record | — |
| [`lte-multi-ue-512-ue-acceptance`](lte-multi-ue-512-ue-acceptance.md) | Multi-UE Architecture & 512 UE Scale Acceptance | PARTIALLY_ACCEPTED | `3ac2b88a` | — | Stated in the record | [evidence](evidence/512-ue-scale/manifest.md) |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 9. Single UE Performance

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-1gbps-sustained-acceptance`](lte-1gbps-sustained-acceptance.md) | 1 Gbps Sustained Acceptance and Controlled Startup | BLOCKED_OCS_BUDGET | `49153cc2` | — | Stated in the record | — |
| [`lte-lazy-logging-uplink-validation`](lte-lazy-logging-uplink-validation.md) | Uplink Lazy-Logging Validation and OCS Evidence Closure | PARTIALLY_ACCEPTED | `c52971f0` | — | Stated in the record | — |
| [`lte-pgwu-batch-io-lazy-logging`](lte-pgwu-batch-io-lazy-logging.md) | PGW-U UDP Batch I/O and Lazy Per-Packet Logging | ACCEPTED | `99369d8b` | — | — | — |
| [`lte-pgwu-packet-path-profiling`](lte-pgwu-packet-path-profiling.md) | PGW-U Single-Thread Packet-Path Profiling and Bottleneck Attribution | ACCEPTED | `8e119439` | — | — | — |
| [`lte-s0-discharge-live-attribution`](lte-s0-discharge-live-attribution.md) | Gate S0 Discharge, Revalidation and Live Attribution | BLOCKED_GATE_S0_OWNER_DECLARATION | `53d23ff9` | — | Stated in the record | — |
| [`lte-scheduling-page-fault-preflight`](lte-scheduling-page-fault-preflight.md) | Scheduling / Page-Fault Attribution Preflight | DEFERRED_AT_GATE_S0 | `53d23ff9` | — | Stated in the record | — |
| [`lte-udp-buffer-readiness-dl4-reacceptance`](lte-udp-buffer-readiness-dl4-reacceptance.md) | Host/EPC UDP Buffer Readiness and Controlled DL4 Re-Acceptance | ACCEPTED | `f945c715` | — | — | — |
| [`single-ue-bottleneck-isolation`](single-ue-bottleneck-isolation.md) | Bottleneck isolation | PARTIALLY_ACCEPTED | `ec4f3bb4` | [single-ue-bottleneck-isolation-plan](single-ue-bottleneck-isolation-plan.md) | Stated in the record | [evidence](evidence/bottleneck-isolation/manifest.md) |
| [`single-ue-bottleneck-isolation-plan`](single-ue-bottleneck-isolation-plan.md) | Bottleneck isolation | PLAN | `—` | [single-ue-bottleneck-isolation](single-ue-bottleneck-isolation.md) | Implementation in [single-ue-bottleneck-isolation](single-ue-bottleneck-isolation.md) | [evidence](evidence/bottleneck-isolation/manifest.md) |
| [`single-ue-performance-rebaseline`](single-ue-performance-rebaseline.md) | Performance rebaseline | ACCEPTED | `5fe0334f` | [single-ue-performance-rebaseline-plan](single-ue-performance-rebaseline-plan.md) | — | [evidence](evidence/performance-rebaseline/manifest.md) |
| [`single-ue-performance-rebaseline-plan`](single-ue-performance-rebaseline-plan.md) | Performance rebaseline | PLAN | `—` | [single-ue-performance-rebaseline](single-ue-performance-rebaseline.md) | Implementation in [single-ue-performance-rebaseline](single-ue-performance-rebaseline.md) | [evidence](evidence/performance-rebaseline/manifest.md) |
| [`tcp-rtt-attribution`](tcp-rtt-attribution.md) | TCP RTT attribution | PARTIALLY_ACCEPTED | `ec4f3bb4` | [tcp-rtt-attribution-plan](tcp-rtt-attribution-plan.md) | Stated in the record | [evidence](evidence/tcp-rtt-attribution/manifest.md) |
| [`tcp-rtt-attribution-plan`](tcp-rtt-attribution-plan.md) | TCP RTT attribution | PLAN | `—` | [tcp-rtt-attribution](tcp-rtt-attribution.md) | Implementation in [tcp-rtt-attribution](tcp-rtt-attribution.md) | [evidence](evidence/tcp-rtt-attribution/manifest.md) |
| [`tun-scheduling-candidate`](tun-scheduling-candidate.md) | Scheduling candidate investigation | PARTIALLY_ACCEPTED | `4f971247` | [tun-scheduling-candidate-plan](tun-scheduling-candidate-plan.md) | Stated in the record | [evidence](evidence/tun-scheduling-candidate/manifest.md) |
| [`tun-scheduling-candidate-plan`](tun-scheduling-candidate-plan.md) | Scheduling candidate investigation | PLAN | `4f971247` | [tun-scheduling-candidate](tun-scheduling-candidate.md) | Implementation in [tun-scheduling-candidate](tun-scheduling-candidate.md) | [evidence](evidence/tun-scheduling-candidate/manifest.md) |
| [`tun-scheduling-revalidation`](tun-scheduling-revalidation.md) | Scheduling revalidation | PARTIALLY_ACCEPTED | `a7c19308` | [tun-scheduling-revalidation-plan](tun-scheduling-revalidation-plan.md) | Stated in the record | [evidence](evidence/tun-scheduling-revalidation/manifest.md) |
| [`tun-scheduling-revalidation-plan`](tun-scheduling-revalidation-plan.md) | Scheduling revalidation | PLAN | `a7c19308` | [tun-scheduling-revalidation](tun-scheduling-revalidation.md) | Implementation in [tun-scheduling-revalidation](tun-scheduling-revalidation.md) | [evidence](evidence/tun-scheduling-revalidation/manifest.md) |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

## 10. Build and CI

No standalone record is archived under this subject. CI and build evidence is carried inside the topic records and the workflow itself.

## 11. Architecture and Operations

| Record | Subject | Status | Baseline | Related | Dependencies | Evidence |
|---|---|---|---|---|---|---|
| [`lte-as-security-context-kenb-nh-ncc`](lte-as-security-context-kenb-nh-ncc.md) | LTE AS Security Context, KeNB/NH Derivation and NCC Lifecycle | ACCEPTED | `53d23ff9` | — | — | — |
| [`lte-initial-as-security-mode-activation`](lte-initial-as-security-mode-activation.md) | Initial AS Security Mode, Algorithm Negotiation and PDCP Activation | PARTIALLY_ACCEPTED | `9cf6a61f` | — | Stated in the record | — |
| [`lte-multi-ue-architecture-baseline-audit`](lte-multi-ue-architecture-baseline-audit.md) | Multi-UE architecture baseline audit | AUDIT | `3ac2b88a` | — | Stated in the record | [evidence](evidence/512-ue-foundation/manifest.md) |
| [`lte-protocol-stack-audit`](lte-protocol-stack-audit.md) | Protocol stack audit and status report | AUDIT | `c5e5cd57` | — | Stated in the record | — |
| [`lte-real-epc-integration-baseline-audit`](lte-real-epc-integration-baseline-audit.md) | Real-EPC integration baseline audit | AUDIT | `8b54dfe4` | — | Stated in the record | [evidence](evidence/real-epc-integration/manifest.md) |

Outstanding dependencies: accepted records have none beyond their stated boundaries; partial or blocked records state them in the report itself.

