# NR AS Security Retirement and Radio Epoch Lifecycle

Status: `MULTIPROCESS_VERIFIED` (isolated Profile 2, 3/3 fresh process runs). This
record answers how the NR Access Stratum root key, the derived SRB/DRB keys and
the per-access radio epoch are owned and retired when a registered UE survives a
radio link failure and reconnects on a fresh AS context. It complements
[nr-as-security-foundation.md](nr-as-security-foundation.md),
[nr-rrc-as-security-activation.md](nr-rrc-as-security-activation.md) and
[nr-radio-link-failure-recovery.md](nr-radio-link-failure-recovery.md).

## Key ownership

- **K_AMF** stays with NAS (`src/nr/ue/nas/mm/security.cpp`, NAS security
  context). A recoverable RLF never destroys NAS registration or NAS security
  state; only K_gNB crosses into AS.
- **K_gNB** is a move-only `AsKey` (`src/nr/common/bearer/srb.hpp`). NAS hands it
  to UE RRC (`m_initialAsKey`, `NmUeNasToRrc::UPLINK_NAS_DELIVERY`,
  `src/nr/ue/rrc/sap.cpp`); NGAP hands it to gNB RRC (`Radio::initialKey`,
  `GnbRrcTask::startSecurity`, `src/nr/gnb/rrc/bearer.cpp`). `AsKey::clear()` and
  the destructor overwrite the root with `security::Wipe`; a move clears the
  source. `get()` is null once the root is consumed or moved from.
- **K_RRCenc / K_RRCint** are owned by the directional SRB1 PDCP contexts. The
  RRC owner derives them at activation (`MakeContext(..., Srb::Protection::...,
  Integrity/Full)`) and moves them into `pdcp::Tx`/`pdcp::Rx`. The SecurityMode
  command/complete are integrity-only; full cipher-plus-integrity protection
  starts only after the verified complete.
- **K_UPenc / K_UPint** are owned by `bearer::UpKeys`
  (`src/nr/common/bearer/drb.hpp`) and each directional DRB PDCP context.
  `UpKeys::establish` derives both keys once for one epoch; `clear()` wipes the
  optional key material and resets the epoch; `context(drb, direction, epoch)`
  returns a context only for the matching epoch.

## Retirement

- `security::Context` is move-only; `invalidate()` wipes both key arrays and
  `cipher`/`authenticate` then fail. Move invalidates the source; destruction
  invalidates. A released `pdcp::Tx` refuses `submit` with `TxResult::Released`; a
  released `pdcp::Rx` refuses `receive` with `RxResult::Released` and clears its
  reorder buffer.
- `AsKeyHistory` keeps a process-lifetime set of HMAC-SHA-256 digests of every
  consumed initial root (`HMAC(K_gNB, "RANWeave initial AS key history")`). It
  stores only the digest, never the root; a repeated root yields `std::nullopt`
  and fails closed. The history survives `resetBearers()` and `closeBearer()`.
  Its fixed capacity (65536) also fails closed.
- `UeRrcTask::resetBearers()` (`src/nr/ue/rrc/bearer.cpp`) clears DRBs, staged
  data transactions, spent DRB identities, `UpKeys`, SRB0/SRB1, pending NAS, the
  initial root and the radio deadline, and resets the AS-active flags. It does
  **not** touch NAS state, `m_nextRadioEpoch`, or `m_initialKeys`.
- `GnbRrcTask::closeBearer()` (`src/nr/gnb/rrc/bearer.cpp`) destroys the UE's
  `Radio` (SRB/DRB/UpKeys/initialKey) but copies `lastEpoch` into the fresh
  `Radio` first, so the retired epoch fence is retained.

Because `GnbRrcTask::startSecurity` and `UeRrcTask::receiveSrb1` clear the initial
root after activation, and RLF calls `resetBearers()`/`closeBearer()`, no old AS
security context survives the failure.

## Radio epoch progression

- The UE advances `m_nextRadioEpoch` once per access (`++m_nextRadioEpoch` in
  `startConnectionEstablishment`). `resetBearers()` never resets it, so the next
  access uses a strictly newer epoch.
- The gNB records the SRB0 association epoch as `Radio::lastEpoch` and rejects a
  replayed SRB0 frame whose epoch is `<= lastEpoch`; a new SRB1 is created with
  the current association's epoch.
- `RadioBearer::receive` (`src/nr/common/bearer/srb.cpp`) refuses any frame whose
  `epoch`, `bearer`, `direction`, `drb`, `lcid` or `generation` does not match the
  bearer. `Drb::receive` delegates to the same check. This happens before any PDCP
  or RLC receive processing, so a stale frame cannot advance an RX COUNT or
  mutate current reorder state.

For Profile 2, the gNB allocates DRB identities from a fresh per-AS-context
`DrbIdentitySpace` and the UE clears `m_spentDrb` in `resetBearers()`. The first
restored DRB therefore reuses the **same PSI, DRB ID, LCID and generation**; only
the radio epoch and the AS keys differ. This is the strongest epoch-fence case and
is what the integration test replays.

## Stale SRB/DRB rejection (production path)

The isolated relay captures one genuine old-epoch SRB1 uplink and downlink frame
and one genuine old-epoch DRB uplink and downlink frame before RLF. After the PDU
session is restored on the new epoch it replays each frame through the **current**
RLS transport association envelope (fresh STI and prefix) while preserving the
original inner `BearerFrame` epoch and protected PDCP bytes. The real gNB and UE
reject each frame at the bearer ingress by epoch:

- UE SRB1: `NR RLS rejected stale or misbound bearer frame`.
- UE DRB: `NR UE rejected DRB PDU`.
- gNB SRB1: `NR RLS rejected stale or misbound SRB1 frame`.
- gNB DRB: `NR gNB rejected DRB PDU`.

No stale payload reaches N3 or the UE TUN: the independent DRB oracle requires an
exact one-to-one match between protected air-interface packets and TUN/N3
deliveries, and the fresh `after-rlf` traffic still flows.

## Independent cryptographic verification

The synthetic peer writes `as-reference.key` for the initial K_gNB and
`as-reference-restored-*.key` for each fresh K_gNB, derived from the actual Service
Request uplink NAS COUNT with its own Annex A.9 serialization. The relay verifies:

- **Restored DRB**: `DataOracle` treats `radio-link-failure-recovery` as a
  restored-access scenario, discovers the restored key, and decrypts/authenticates
  every protected packet with NEA2/NIA2 (`algorithm_key(root, 5/6)`, AES-128-CTR,
  AES-128-CMAC) at its PDCP COUNT, requiring an exact TUN/N3 counterpart in both
  directions.
- **Restored SRB**: the relay caches SRB1 PDUs by `(direction, epoch, PDCP COUNT)`
  and, for the restored epoch, verifies every PDU with `algorithm_key(root, 3/4)`
  at its COUNT. Integrity-only activation messages and subsequent
  ciphered-plus-integrity messages are distinguished by trying the integrity-only
  and full-protection MAC hypotheses. Only the pre-activation uplink
  RRCSetupComplete may be unverifiable; the test requires both directional
  integrity messages (SecurityModeCommand/Complete) and both directional
  ciphered-plus-integrity messages.

The new root is distinct from the previous root, and a consumed root cannot start
a new PDCP COUNT sequence.

## Verified assertions

- `RANWEAVE-NR-STALE-REJECTION-COMPLETE old-epoch=1 new-epoch=2
  frames=[drb-dl, drb-ul, srb-dl, srb-ul]` per fresh production run (3/3).
- Old epoch 1 rejected, new epoch 2 accepted; same PSI/DRB/LCID/generation.
- Production UE and gNB each emit one stale SRB1 and one stale DRB rejection.
- NAS registration, security, PSI=1 and UE address 10.70.1.2 preserved; exactly one
  `NR-PDU-SESSION psi=1` and one `NR-PDU-SESSION-RESTORED psi=1`; fresh downlink
  TEID; no duplicate session.

## Deterministic unit evidence

- `nr/bearer/as-key:*` — move, clear and destruction retire the initial root and
  wipe its bytes (narrow test-only object-representation peek).
- `nr/bearer/as-history:*` — digest-only reuse protection, fresh-root acceptance
  and capacity fail-closed.
- `nr/bearer/srb-epoch:*` — an old epoch cannot enter a newer signalling bearer.
- `nr/bearer/up-keys:*` — clear/move retire directional UP keys; no in-place
  re-establishment.
- `nr/bearer/drb-epoch:*` — identical DRB ID/LCID/generation under a new epoch is
  rejected; wrong generation/LCID/direction/bearer are rejected independently.
- `nr/pdcp/release:*` — released Tx/Rx contexts refuse further work.

## Explicit unsupported / not claimed

- Real-core AS security lifecycle verification is `BLOCKED_AUTHORIZATION`; only
  isolated synthetic AMF/UPF fixtures are used.
- NH/NCC key refresh, handover K_gNB* derivation, RRC_INACTIVE, Resume and
  Reestablishment are out of scope.
- A same-key PDCP COUNT reset is prohibited by design (`AsKeyHistory` and
  `UpKeys` epoch), not a supported path.
- Direct byte-level zeroization of `UpKeys` optional storage is verified
  semantically (`context()` fails after `clear()`), not via a production getter;
  no production API exposes key bytes.