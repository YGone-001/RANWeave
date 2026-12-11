# Initial NR RRC access stratum security

This profile covers native initial 5GS registration with a fresh NAS
security context on 3GPP access. It selects NEA2 and NIA2. The UE NAS
sender captures the UL NAS COUNT used in NAS Security Mode Complete
before encryption increments it. The fixture observes COUNT zero for
this fresh context; the derivation consumes the actual recorded count.
Nonzero initial-type procedures, reactivation, NH/NCC and mobility
key refresh are outside this production profile.

## K_gNB and NGAP coordination

- The UE derives K_gNB from K_AMF in the NAS actor and attaches the
  resulting key to the same queued NAS send with the current radio epoch.
  Permanent credentials and the NAS key hierarchy stay with NAS.
- The gNB uses the 256-bit Security Key IE on the matched NGAP Initial
  Context Setup Request. UE Security Capabilities must advertise both
  NEA2 and NIA2. NGAP stages the request, and RRC owns the one-shot security
  transaction. Root and derived keys are passed by a narrow move-only
  owner and wiped when consumed, cleared or destroyed.
- The initial context and optional NAS delivery progress after the
  authenticated RRC completion. The fixture supplies protected NAS
  Registration Accept in Initial Context Setup in bearer-aware mode.
  Failed procedures send Initial Context Setup Failure and clear the
  staged request. Duplicate or stale results cannot complete the operation.
  A limited NAS queue holds subsequent DL NAS while activation is pending.

## Signaling transitions

TS 38.331 V18.4.0 §5.3.4 and figures 5.3.4.1-1 and 5.3.4.1-2 plus
TS 38.323 V18.4.0 §§5.8–5.9 define the exchange. The command and completion
are actual UPER RRC messages on SRB1. The command begins integrity
protection without ciphering. The UE peeks only into the bounded clear
RRC payload to identify the candidate algorithm and transaction;
authentication at the expected COUNT must succeed before promotion.
It seals SecurityModeComplete with integrity in the clear. Both
directions use ciphering plus integrity on subsequent SRB1 traffic.
The gNB accepts Complete only for the matching RRC transaction and
candidate integrity count. An unsupported command or failed command MAC
uses SecurityModeFailure on the prior unprotected configuration. This
failure can terminate the pending procedure; it cannot commit security.

Initial SRB promotion preserves PDCP sequence state. An already sealed
pending TX PDU keeps its bytes, and RLC retransmission stays independent
of key promotion. The candidate identity includes direction, bearer ID
and generation. Verification failure consumes no PDCP RX COUNT. Release
invalidates the key arrays. Both actors also retain a bounded process-lifetime
digest of spent initial roots. Reusing a root or exhausting that history
fails closed. Restarting a process requires fresh keys from the peers. The implementation emits no key material.

Normative key and core references are
[TS 33.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/18.08.00_60/ts_133501v180800p.pdf)
§6.8 and Annex A.8/A.9,
[TS 24.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf)
§§4.4.3 and 5.4.2, and
[TS 38.413 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.04.00_60/ts_138413v180400p.pdf)
§8.3.1 and §9.2.2.1. The [integration test](../operations/nr-deterministic-integration-testing.md)
verifies production SDUs and an independent Python/OpenSSL MAC-I and
cipher oracle against RLS wire bytes, using fixture-owned keys only.
