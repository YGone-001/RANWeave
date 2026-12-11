# NR registration and IPv4 PDU session runtime

The deterministic integration profile uses the production `nr-ue` and
`nr-gnb`. The gNB and the AMF-side fixture exchange NGAP over SCTP with PPID
60. The UE uses UDP RLS for simulated cell discovery, UPER RRC and IPv4 user
traffic.

| Sequence | Evidence |
| --- | --- |
| NG Setup | Stream zero and the request's Global RAN Node ID, Supported TA List and Default Paging DRX. The gNB accepts the fixture's response and broadcasts MIB/SIB1. |
| RRC Setup | UE cell selection and Setup Request, gNB Setup, then Setup Complete with the Initial NAS PDU. |
| Initial Registration | Initial UE Message carries the NAS request, RAN UE NGAP ID, location and establishment cause. The gNB uses the first Requested NSSAI SST to select the AMF and removes only the matching IE from a plain Registration Request. All other wire bytes are preserved, including the UE security capability. |
| 5G-AKA | The fixture supplies fixed synthetic RAND/AUTN and independently compares the UE's returned RES* with the fixture's expected result. The fixture and UE use the repository's Milenage and KDF primitives. |
| NAS security mode | Both sides use the synthetic context and derive NAS keys. They use NIA2 and NEA2. The fixture checks the Security Mode Complete header, uplink COUNT, MAC and decrypted message. Registration Accept is integrity-protected and ciphered. The fixture verifies the protected Registration Complete. |
| PDU session | The fixture checks protected establishment requests for PSI 1 and 2, IPv4, DNN `alpha` and `beta`, and slice SST 1. NGAP resource setup and protected NAS accepts configure the gNB tunnels and UE TUNs. |
| Release | NGAP and protected NAS release run for each session. A UE Context Release Command completes over N2, and the production UE receives RRC Release. |

After a configured session is released, the UE can request it again. The fixture
verifies those requests and leaves them pending, so it can observe release of
the old resources without accepting a replacement session.

The suite verifies NGAP Paging dispatch on stream zero and verifies the
RRC PCCH encoding of the full 5G-S-TMSI in a separate task test. Paging-triggered
service restoration is outside this profile. The selected registration profile
also leaves EAP-AKA', real 5GC interoperability, handover and NR AS security
outside its acceptance scope.

See [NR deterministic integration testing](../operations/nr-deterministic-integration-testing.md).
