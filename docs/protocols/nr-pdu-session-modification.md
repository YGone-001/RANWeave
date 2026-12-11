# NR network-initiated PDU Session Modification

The bounded procedure uses active Profile 2 AS security and a single named
PSI in PDU Session Resource Modify Request. It handles one additional
non-GBR flow add, modify or release. The generated NGAP request transfer
must have a supported flow list. Duplicate QFIs, the default QFI, unsupported
characteristics, unknown sessions and transport change IEs are refused
before dispatching NAS. The N3 peer, UL/DL TEIDs and rate buckets stay in
the current session.

A QFI-set change uses protected RRCReconfiguration on SRB1. Its
`DRB-ToAddMod` carries the existing DRB and an SDAP mapping addition or
release. Its dedicated NAS list carries the protected PDU Session
Modification Command. The UE checks the full candidate against that mapping,
the existing default flow and the active session family. It advances the
local NAS policy when RRC applies the mapping. The UE sends protected
Modification Complete or applicable failure with PTI 0 for a standalone
network-initiated command. Other PTIs require a UE transaction and are
refused by this profile.

The gNB waits for the matching protected RRCReconfigurationComplete and
confirmation from the GTP owner before sending a successful Resource Modify
Response for a mapping change. The core receives NAS completion independently.
A rule or supported metadata update for the already mapped flow needs only a
NAS delivery on the existing SRB1 for the UE. The gNB may finish its own N2
resource update before the NAS response. The core coordinates a rejected
NAS policy separately from the RAN's N2 result.

Tokens, AS epoch, active PSI and the committed DRB/LCID/bearer generation
fence the RRC and GTP exchanges. A timeout sends the per-session NGAP
failure and keeps the prior GTP authorization. Further modification of
that uncertain session is refused pending session release. This allows
the default and unrelated sessions to continue, even if the UE received
and applied the attempted radio update. A release command for the pending
session supersedes the change. Late completion cannot affect its replacement.
An extra QFI removed from an active session cannot be reused in that same
session. A new session starts with a fresh binding.

Protected NAS rules can create, delete, replace, add or remove filters, or
change precedence without replacing filters. A candidate always retains the
default rule. Optional flow descriptions can create, modify or delete the
additional flow. The accepted description parameter is 5QI. Unsupported
NAS options, default-flow changes, per-flow rate guarantees and RAN transport
or AMBR changes are outside the modification profile.

## References

- [TS 23.502 V18.11.0](https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/18.11.00_60/ts_123502v181100p.pdf) §4.3.3.2, especially the N2 request, access signalling, N2 response and independent NAS completion.
- [TS 24.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf) §6.3.2 and §§8.3.9–11 cover the network-requested NAS messages and transaction.
- [TS 38.413 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.04.00_60/ts_138413v180400p.pdf) §8.2.3 covers NGAP Resource Modify.
- [TS 38.331 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138331/18.04.00_60/ts_138331v180400p.pdf) §5.3.5 and §6.3.2 cover RRC reconfiguration and SDAP-Config. See the [QoS flow profile](nr-qos-flow-management.md) for packet filters and protection.

A real SMF policy qualification requires separately authorized scope, named
test subscriber and DNN, explicit non-GBR rule operations and recovery plan,
and correlated independent NAS, N2, N3, N4 and N6 evidence. The deterministic
profile exercises the production executables with isolated synthetic peers.

## Rate control

A bounded rate-only NGAP Resource Modify commits Session-AMBR through the owning GTP task. NAS Session-AMBR is processed separately as an authenticated rate-only command. The DRB binding, PDCP/RLC state and TUN remain in place.

Details are in [LTE and NR rate enforcement](../user-plane/dual-rat-qos-enforcement.md).
