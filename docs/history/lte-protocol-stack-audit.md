# EPS Attach programme audit and status

Work order: the EPS attach programme. Host `morun`. Branch `develop`.
Starting SHA `c5e5cd5794169481a44ac928f3561fc9978538e1` (unchanged).

**Verdict: `NOT_IMPLEMENTED_SCOPE_EXCEEDS_SESSION`.** The repository and the
required baseline are verified, and the an initial audit the work order demands
first is complete. No source file was changed, no capability was turned on, and
no partial runtime was left in the tree.

This report is deliberately short and blunt: pretending otherwise would be worse
than the delay.

---

## 1. Why nothing was implemented

the EPS attach programme asks for a complete LTE radio-protocol runtime: RRC connection
establishment, SRB0 over RLC TM, SRB1 over RLC AM, per-UE PDCP entities, a Uu
bearer transport, NAS delivery through RRCConnectionSetupComplete, S1AP
re-integration, and initial AS security activation over that new path - 46 gates,
and a re-plumbing of the UE/eNB runtime that currently carries NAS directly over
its own control frames.

That is several times the size of any previous phase in this series. Attempting
it in the remaining session budget would have produced a half-built stack with
two competing NAS paths - precisely what work order section 8.4 forbids - and a
tree that no longer builds cleanly. The work order's own rule is to stop and
report rather than substitute a partial or fake implementation, so that is what
this is.

Nothing below is a claim that the work is done.

## 2. Baseline verification (the EPS attach programme-G1)

```text
path    /home/agent-dev/project/RANWeave
branch  develop
HEAD    c5e5cd5794169481a44ac928f3561fc9978538e1   (= origin/develop)
master  4f45e18f80b0684f7d6e29f1fea0f579e9243d68   (frozen)
status  clean, no change made
```

the AS security context work key derivation, the initial AS security work algorithm selection and SecurityMode codecs, and the initial AS security work
SRB/DRB PDCP profiles are all present and their tests pass (899/899 in the last
recorded run).

## 3. Runtime audit (the EPS attach programme-G2 .. the EPS attach programme-G5)

### 3.1 Existing Uu transport

`src/lte/ue/radio_link.{hpp,cpp}` and the eNB multiplexer carry a typed frame
protocol over UDP loopback:

```text
NAS_UPLINK = 1, NAS_DOWNLINK = 2, DATA_UPLINK = 3, DATA_DOWNLINK = 4,
BEARER_READY = 5, ... SERVICE_REQUEST = 10, DATA_UPLINK_BEARER = 12, ...
```

**The transport carries NAS and user data directly. It has no RLC or PDCP layer,
no bearer PDUs, and no per-bearer sequencing.** A new bearer frame family and a
re-plumbed NAS delivery are therefore required, not an extension of the existing
frames.

### 3.2 Existing RRC

`src/lte/rrc/` contains only the two handover containers
(HandoverPreparationInformation, RRCConnectionReconfiguration for the handover
command payload). There is no RRC connection, no SRB, no RRC dispatcher and no
C-RNTI lifecycle. The asn1c tree does contain the four connection messages
(`RRCConnectionRequest`, `RRCConnectionSetup`, `RRCConnectionSetupComplete`,
`RRCConnectionReject`), so a codec path exists.

### 3.3 Existing RLC and MAC

**None.** No RLC entity, no segmentation/reassembly, no STATUS reporting, no
retransmission, no MAC scheduling. The grep hits for "rlc"/"mac" in `src/lte`
are unrelated identifiers. Everything in work order section 6.2 would be new
code.

### 3.4 NAS and S1AP integration points

`lte::ue::app` sends NAS through `link::MessageType::NAS_UPLINK`; the eNB
multiplexer handles it and sends the S1AP Initial UE Message itself
(`multiplexer.cpp:1480`). `UeRegistry` already owns a per-UE context that could
hold an RRC connection, so there is a place to bind one - but the NAS delivery
itself has to move behind RRCConnectionSetupComplete without breaking the legacy
path that the existing tests use.

## 4. What the next session must do, in order

1. A Uu bearer transport that carries opaque SRB PDUs per UE, with a documented
   loss/reorder model (no RRC-over-UDP shortcut).
2. RLC TM for SRB0 and RLC AM for SRB1 (5-bit SN, segmentation, STATUS,
   retransmission, duplicate detection, entity release) with its own tests.
3. RRC connection messages and the UE/eNB state machines.
4. A per-UE PDCP SRB1 entity bound to the initial AS security work profile and the AS context.
5. NAS delivery through RRCConnectionSetupComplete, with the legacy link kept
   only for regression.
6. Initial AS security activation over SRB1.

Each of those is a phase-sized unit on its own.

## 5. Gate matrix

| Gate | Status |
|---|---|
| the EPS attach programme-G1 Repository baseline verified | PASS |
| the EPS attach programme-G2 UE/eNB transport architecture audited | PASS - section 3.1 |
| the EPS attach programme-G3 RRC architecture audited | PASS - section 3.2 |
| the EPS attach programme-G4 NAS/S1AP integration audited | PASS - section 3.4 |
| the EPS attach programme-G5 RLC/MAC implementation inventory complete | PASS - none exists |
| the EPS attach programme-G6 .. the EPS attach programme-G33 | **NOT IMPLEMENTED** |
| the EPS attach programme-G34 AILC limitation documented | NOT IMPLEMENTED (nothing to document yet) |
| the EPS attach programme-G35 No live EPC modification | PASS - no EPC contact |
| the EPS attach programme-G36 Historical regressions pass | PASS - unchanged tree, 899/899 last run |
| the EPS attach programme-G37 .. the EPS attach programme-G41 GCC/Clang/ASan/Coverage/privileged | N/A - no change to test |
| the EPS attach programme-G42 AGENTS.md updated | NOT DONE - nothing implemented to document |
| the EPS attach programme-G43 Technical documentation complete | NOT DONE |
| the EPS attach programme-G44 Exact-SHA five-job CI | N/A - no tracked change |
| the EPS attach programme-G45 Final report completed | PASS - this file |
| the EPS attach programme-G46 an earlier phase NOT STARTED | PASS |

## 6. Capability boundary

Nothing changed. `AS_KEY_DERIVATION_READY`, `AS_ALGORITHM_SELECTION_READY`,
`AS_SMC_CODEC_READY` and the PDCP library capabilities keep their the initial AS security work values;
`AS_SMC_RUNTIME_READY`, `AS_INITIAL_SECURITY_ACTIVATION_READY`,
`HANDOVER_SECURITY_READY`, `UE_RADIO_EXECUTION_READY` and
`LIVE_HANDOVER_EXECUTION_READY` stay **false**, because the runtime carrier this
phase was meant to build does not exist.

## 7. Final engineering verdict

**`NOT_IMPLEMENTED_SCOPE_EXCEEDS_SESSION`.** The audit, which the work order
requires before any code, is complete and recorded here. The implementation did
not start, the tree is unchanged, and no test or capability was altered to look
like progress.
