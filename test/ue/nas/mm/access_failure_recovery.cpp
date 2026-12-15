#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <ext/doctest/doctest.h>
#include <lib/crypt/crypt.hpp>
#include <lib/nas/encode.hpp>
#include <lib/nas/msg.hpp>
#include <nr/ue/nas/enc.hpp>
#include <test/support/ue_nas_harness.hpp>
#include <utils/octet_string.hpp>
#include <utils/octet_view.hpp>

// NR access-failure recovery: what the production NAS task does when the RRC side reports an establishment failure, a
// release or a radio link failure, and when the Service Request timer T3517 expires or a Service Reject arrives. Every
// case drives NAS through the same NmUeRrcToNas / downlink NAS events the real RRC task would, and asserts the retained
// 5GMM/RM/CM state, the uplink NAS COUNT, the timers, the security context and the session inventory.

using namespace nr::ue;

namespace
{

constexpr auto Ia2 = nas::ETypeOfIntegrityProtectionAlgorithm::IA2_128;
constexpr auto Ea2 = nas::ETypeOfCipheringAlgorithm::EA2_128;
constexpr Plmn HomePlmn{286, 1, false};
constexpr int Ksi = 3;
constexpr uint8_t InitialUplinkCount = 0x10;

OctetString TestKey()
{
    return OctetString::FromHex("00112233445566778899aabbccddeeff");
}

NasSecurityContext Security(uint8_t uplinkCount = InitialUplinkCount)
{
    NasSecurityContext context{};
    context.tsc = nas::ETypeOfSecurityContext::NATIVE_SECURITY_CONTEXT;
    context.ngKsi = Ksi;
    context.integrity = Ia2;
    context.ciphering = Ea2;
    context.keys.kAmf = OctetString::FromSpare(32);
    context.keys.kNasInt = TestKey();
    context.keys.kNasEnc = TestKey();
    context.uplinkCount.sqn = uplinkCount;
    return context;
}

nas::IE5gsTrackingAreaIdentityList TaiList(std::initializer_list<int> tacs)
{
    nas::IE5gsTrackingAreaIdentityList list;
    nas::VPartialTrackingAreaIdentityList partial;
    partial.present = 0;

    std::vector<octet3> values;
    for (int tac : tacs)
        values.push_back(octet3{0, 0, static_cast<uint8_t>(tac)});

    partial.list00.emplace(nas::VPlmn{HomePlmn.mcc, HomePlmn.mnc, false}, std::move(values));
    list.list.push_back(std::move(partial));
    return list;
}

nas::IE5gsMobileIdentity Guti()
{
    nas::IE5gsMobileIdentity identity;
    identity.type = nas::EIdentityType::GUTI;
    identity.gutiOrTmsi = GutiMobileIdentity{HomePlmn, 1, 1, 1, octet4{0x11223344}};
    return identity;
}

nas::RegistrationAccept Accept(std::initializer_list<int> tacs,
                               std::optional<nas::IEGprsTimer3> t3512 = std::nullopt, bool withGuti = true)
{
    nas::RegistrationAccept accept;
    accept.registrationResult.registrationResult = nas::E5gsRegistrationResult::THREEGPP_ACCESS;
    if (withGuti)
        accept.mobileIdentity = Guti();
    accept.taiList = TaiList(tacs);
    accept.t3512Value = t3512;
    accept.allowedNSSAI.emplace();
    accept.allowedNSSAI->sNssais.emplace_back(1, std::nullopt, std::nullopt, std::nullopt);
    return accept;
}

nas::IEGprsTimer3 TenSeconds()
{
    return nas::IEGprsTimer3{5, nas::EGprsTimerValueUnit3::MULTIPLES_OF_2SEC};
}

// The network side of a registered UE: it protects downlink NAS with the same NIA2/NEA2 context the UE holds.
struct Peer
{
    NasSecurityContext context{};
    uint8_t downlinkCount{};

    OctetString Protect(const nas::PlainMmMessage &msg)
    {
        auto count = downlinkCount++;
        nr::ue::NasCount nasCount{};
        nasCount.sqn = count;

        OctetString bytes;
        nas::EncodeNasMessage(msg, bytes);
        crypto::EncryptEea2(static_cast<uint32_t>(nasCount.toOctet4()), 1, 1, bytes, context.keys.kNasEnc);

        nas::SecuredMmMessage envelope{};
        envelope.epd = nas::EExtendedProtocolDiscriminator::MOBILITY_MANAGEMENT_MESSAGES;
        envelope.sht = nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED;
        envelope.sequenceNumber = count;
        envelope.messageAuthenticationCode = octet4{
            nas_enc::ComputeMac(context.integrity, nasCount, true, false, context.keys.kNasInt, bytes)};
        envelope.plainNasMessage = std::move(bytes);

        OctetString pdu;
        nas::EncodeNasMessage(envelope, pdu);
        return pdu;
    }
};

// Brings a UE to 5GMM-REGISTERED / CM-IDLE with an installed native security context and a running T3512.
void Register(UeNasHarness &ue, Peer &peer, std::initializer_list<int> tacs,
              std::optional<nas::IEGprsTimer3> t3512 = std::nullopt)
{
    ue.selectCell(ECellCategory::SUITABLE_CELL, 1);
    ue.connectionSetup();
    ue.takeUplinkNas();

    ue.receive(Accept(tacs, t3512));
    // The assigned 5G-GUTI makes the UE acknowledge it.
    ue.takeUplinkNas();

    peer.context = Security();
    ue.installNasSecurity(Security());
    ue.connectionRelease();
}

struct SecuredUplink
{
    std::unique_ptr<nas::SecuredMmMessage> envelope;
    nr::ue::NasCount count;
    std::unique_ptr<nas::NasMessage> outer;
};

// Takes the single secured uplink NAS message the UE produced, checks its MAC over the wire bytes and returns it.
SecuredUplink TakeSecured(UeNasHarness &ue, const Peer &peer)
{
    auto uplink = ue.takeUplinkNas();
    REQUIRE_EQ(uplink.size(), 1u);

    auto *secured = dynamic_cast<nas::SecuredMmMessage *>(uplink[0].get());
    REQUIRE(secured != nullptr);
    uplink[0].release();

    SecuredUplink result;
    result.count.sqn = secured->sequenceNumber;
    result.envelope.reset(secured);
    CHECK_EQ(static_cast<uint32_t>(secured->messageAuthenticationCode),
             nas_enc::ComputeMac(peer.context.integrity, result.count, true, true, peer.context.keys.kNasInt,
                                 secured->plainNasMessage));
    result.outer = nas::DecodeNasMessage(OctetView{secured->plainNasMessage});
    return result;
}

struct ProtectedRegistration
{
    std::unique_ptr<nas::SecuredMmMessage> envelope;
    std::unique_ptr<nas::RegistrationRequest> outer;
    nr::ue::NasCount count;
};

ProtectedRegistration TakeProtectedRegistration(UeNasHarness &ue, const Peer &peer)
{
    auto uplink = ue.takeUplinkNas();
    REQUIRE_EQ(uplink.size(), 1u);

    auto *secured = dynamic_cast<nas::SecuredMmMessage *>(uplink[0].get());
    REQUIRE(secured != nullptr);
    uplink[0].release();
    ProtectedRegistration result;
    result.envelope.reset(secured);
    result.count.sqn = secured->sequenceNumber;

    CHECK_EQ(static_cast<uint32_t>(secured->messageAuthenticationCode),
             nas_enc::ComputeMac(peer.context.integrity, result.count, true, true, peer.context.keys.kNasInt,
                                 secured->plainNasMessage));

    auto outer = nas::DecodeNasMessage(OctetView{secured->plainNasMessage});
    auto *outerRequest = dynamic_cast<nas::RegistrationRequest *>(outer.get());
    REQUIRE(outerRequest != nullptr);
    outer.release();
    result.outer.reset(outerRequest);
    return result;
}

bool IsRegistered(const UeNasHarness &ue)
{
    return ue.mmState().find("MM-REGISTERED") != std::string::npos;
}

bool IsServiceRequestInitiated(const UeNasHarness &ue)
{
    return ue.mmState().find("MM-SERVICE-REQUEST-INITIATED") != std::string::npos;
}

} // namespace

TEST_CASE("ue/nas/mm/access-failure: an RRC establishment failure during a registration update rolls the NAS COUNT "
          "back and retransmits with the same COUNT")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    // A TAI outside the registered list starts a mobility registration update that the RRC cannot carry.
    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    auto first = TakeProtectedRegistration(ue, peer);
    CHECK_EQ(first.outer->registrationType.registrationType, nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
    // The protected request raised the COUNT for the fresh establishment; it has not been answered.
    CHECK_EQ(first.count.sqn, InitialUplinkCount);
    CHECK_EQ(ue.nasUplinkCount(), static_cast<uint8_t>(InitialUplinkCount + 1));

    // The RRC connection could not be established, so the initial NAS message never left the UE: roll back exactly one.
    ue.establishmentFailure();
    CHECK_EQ(ue.nasUplinkCount(), InitialUplinkCount);
    CHECK(IsRegistered(ue));
    CHECK(ue.mmSubState().find("ATTEMPTING-REGISTRATION-UPDATE") != std::string::npos);
    CHECK(ue.nasTimerRunning(3511));
    CHECK(ue.nasHasSecurityContext());

    // T3511 expiry retransmits the same registration with the restored COUNT.
    ue.advance(12'000);
    auto second = TakeProtectedRegistration(ue, peer);
    CHECK_EQ(second.count.sqn, InitialUplinkCount);
    CHECK_EQ(second.outer->registrationType.registrationType, nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/access-failure: a duplicated establishment failure never decrements the NAS COUNT twice")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    auto first = TakeProtectedRegistration(ue, peer);
    CHECK_EQ(first.count.sqn, InitialUplinkCount);
    CHECK_EQ(ue.nasUplinkCount(), static_cast<uint8_t>(InitialUplinkCount + 1));

    ue.establishmentFailure();
    CHECK_EQ(ue.nasUplinkCount(), InitialUplinkCount);

    // A second, duplicated indication must not roll the COUNT back again.
    ue.establishmentFailure();
    CHECK_EQ(ue.nasUplinkCount(), InitialUplinkCount);
    CHECK(ue.nasHasSecurityContext());
}

TEST_CASE("ue/nas/mm/access-failure: an RRC establishment failure during a Service Request rolls the NAS COUNT back, "
          "keeps the security context and returns to MM-REGISTERED")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    auto request = TakeSecured(ue, peer);
    auto *serviceRequest = dynamic_cast<nas::ServiceRequest *>(request.outer.get());
    REQUIRE(serviceRequest != nullptr);
    CHECK_EQ(serviceRequest->serviceType.serviceType, nas::EServiceType::SIGNALLING);
    CHECK_EQ(request.count.sqn, InitialUplinkCount);
    CHECK(IsServiceRequestInitiated(ue));
    CHECK(ue.nasTimerRunning(3517));
    CHECK_EQ(ue.nasUplinkCount(), static_cast<uint8_t>(InitialUplinkCount + 1));

    ue.establishmentFailure();

    // Abort, not a registration update: the retained registration, security context and COUNT survive.
    CHECK_EQ(ue.nasUplinkCount(), InitialUplinkCount);
    CHECK(IsRegistered(ue));
    CHECK_FALSE(IsServiceRequestInitiated(ue));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK(ue.nasHasSecurityContext());

    // The next Service Request retransmits with the restored COUNT and the same ngKSI.
    ue.triggerServiceRequest();
    auto retry = TakeSecured(ue, peer);
    auto *retryRequest = dynamic_cast<nas::ServiceRequest *>(retry.outer.get());
    REQUIRE(retryRequest != nullptr);
    CHECK_EQ(retry.count.sqn, InitialUplinkCount);
    CHECK_EQ(retryRequest->ngKSI.ksi, Ksi);
}

TEST_CASE("ue/nas/mm/access-failure: a Service Request after an establishment failure completes and continues the COUNT")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    auto first = TakeSecured(ue, peer);
    CHECK_EQ(first.count.sqn, InitialUplinkCount);
    ue.establishmentFailure();
    CHECK_EQ(ue.nasUplinkCount(), InitialUplinkCount);
    CHECK(IsRegistered(ue));

    // The retry reuses the restored COUNT and, once accepted, the NAS COUNT continues from there.
    ue.triggerServiceRequest();
    auto retry = TakeSecured(ue, peer);
    CHECK_EQ(retry.count.sqn, InitialUplinkCount);
    ue.connectionSetup();
    ue.receive(peer.Protect(nas::ServiceAccept{}));

    CHECK(IsRegistered(ue));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK_EQ(ue.nasServiceRequestAttemptCounter(), 0);
    CHECK(ue.nasHasSecurityContext());
    CHECK_EQ(ue.nasUplinkCount(), static_cast<uint8_t>(InitialUplinkCount + 1));
}

TEST_CASE("ue/nas/mm/access-failure: a normal RRC release while registered keeps the registration and restarts T3512")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1}, TenSeconds());

    CHECK(ue.cmState() == ToJson(ECmState::CM_IDLE).str());
    CHECK(ue.nasTimerRunning(3512));

    ue.connectionSetup();
    CHECK(ue.cmState() == ToJson(ECmState::CM_CONNECTED).str());
    CHECK_FALSE(ue.nasTimerRunning(3512));

    ue.connectionRelease();
    CHECK(ue.cmState() == ToJson(ECmState::CM_IDLE).str());
    CHECK(IsRegistered(ue));
    CHECK(ue.nasHasSecurityContext());
    CHECK(ue.nasTimerRunning(3512));
    // A release is not a deregistration: nothing goes uplink.
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/access-failure: an RRC release during a Service Request aborts it to MM-REGISTERED without "
          "losing the security context")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    TakeSecured(ue, peer);
    CHECK(IsServiceRequestInitiated(ue));
    CHECK(ue.nasTimerRunning(3517));

    ue.connectionSetup();
    ue.connectionRelease();

    CHECK(IsRegistered(ue));
    CHECK_FALSE(IsServiceRequestInitiated(ue));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK(ue.nasHasSecurityContext());
}

TEST_CASE("ue/nas/mm/access-failure: a radio link failure while registered keeps the registration, the security "
          "context and restarts T3512")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1}, TenSeconds());

    ue.connectionSetup();
    ue.radioLinkFailure();

    CHECK(ue.cmState() == ToJson(ECmState::CM_IDLE).str());
    CHECK(IsRegistered(ue));
    CHECK(ue.nasHasSecurityContext());
    CHECK(ue.nasTimerRunning(3512));
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/access-failure: a radio link failure during a Service Request aborts it and keeps NAS security")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    TakeSecured(ue, peer);
    ue.connectionSetup();
    ue.radioLinkFailure();

    CHECK(IsRegistered(ue));
    CHECK_FALSE(IsServiceRequestInitiated(ue));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK(ue.nasHasSecurityContext());

    // Recovery: a subsequent Service Request still protects with the retained context and ngKSI.
    ue.triggerServiceRequest();
    auto recovered = TakeSecured(ue, peer);
    auto *request = dynamic_cast<nas::ServiceRequest *>(recovered.outer.get());
    REQUIRE(request != nullptr);
    CHECK_EQ(request->ngKSI.ksi, Ksi);
}

TEST_CASE("ue/nas/mm/access-failure: a duplicated radio link failure changes nothing after the first")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.connectionSetup();
    ue.radioLinkFailure();
    ue.radioLinkFailure();

    CHECK(ue.cmState() == ToJson(ECmState::CM_IDLE).str());
    CHECK(IsRegistered(ue));
    CHECK(ue.nasHasSecurityContext());
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/access-failure: T3517 expiry counts the attempt and the fifth failure blocks with T3525")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    for (int attempt = 0; attempt < 5; attempt++)
    {
        ue.triggerServiceRequest();
        TakeSecured(ue, peer);
        CHECK(ue.nasTimerRunning(3517));
        // No Service Accept: T3517 expires and the attempt is counted, with no fabricated success.
        ue.advance(17'000);
        CHECK(IsRegistered(ue));
        CHECK_FALSE(IsServiceRequestInitiated(ue));
    }

    CHECK_EQ(ue.nasServiceRequestAttemptCounter(), 5);
    CHECK(ue.nasTimerRunning(3525));

    // While T3525 runs, an ordinary Service Request is not sent.
    ue.triggerServiceRequest();
    CHECK(ue.takeUplinkNas().empty());
    CHECK(ue.nasHasSecurityContext());
}

TEST_CASE("ue/nas/mm/access-failure: Service Accept stops T3517 and resets the attempt counter")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    TakeSecured(ue, peer);
    ue.connectionSetup();

    ue.receive(peer.Protect(nas::ServiceAccept{}));

    CHECK(IsRegistered(ue));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK_EQ(ue.nasServiceRequestAttemptCounter(), 0);
    CHECK(ue.nasHasSecurityContext());
}

TEST_CASE("ue/nas/mm/access-failure: a congestion Service Reject starts T3346, keeps the registration and blocks "
          "retries until it expires")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    TakeSecured(ue, peer);
    ue.connectionSetup();

    nas::ServiceReject reject;
    reject.mmCause.value = nas::EMmCause::CONGESTION;
    reject.t3346Value = nas::IEGprsTimer2{5};
    ue.receive(peer.Protect(reject));
    ue.connectionRelease();

    CHECK(IsRegistered(ue));
    CHECK_FALSE(IsServiceRequestInitiated(ue));
    CHECK(ue.nasTimerRunning(3346));
    CHECK_FALSE(ue.nasTimerRunning(3517));
    CHECK(ue.nasHasSecurityContext());

    // T3346 blocks an ordinary Service Request until it expires.
    ue.triggerServiceRequest();
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(4'000);
    CHECK(ue.takeUplinkNas().empty());

    // Past T3346 the pending signalling Service Request is retried over the normal MM cycle, not fabricated.
    ue.advance(5'000);
    CHECK_EQ(ue.takeUplinkNas().size(), 1u);
}

TEST_CASE("ue/nas/mm/access-failure: a permanent Service Reject deregisters and drops the security context")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.triggerServiceRequest();
    TakeSecured(ue, peer);
    ue.connectionSetup();

    nas::ServiceReject reject;
    reject.mmCause.value = nas::EMmCause::ILLEGAL_UE;
    ue.receive(peer.Protect(reject));

    CHECK_FALSE(IsRegistered(ue));
    CHECK_FALSE(ue.nasHasSecurityContext());
    CHECK_FALSE(ue.nasTimerRunning(3517));
}

namespace
{

// A compact non-full-bearer session: the network accepts one IPv4 PDU session so a later case can prove the session
// inventory survives an access failure unchanged.
struct EstablishedSession
{
    UeNasHarness ue;
    int psi{};

    static UeConfig MakeConfig()
    {
        auto config = UeNasHarness::DefaultConfig();
        SessionConfig session{};
        session.type = nas::EPduSessionType::IPV4;
        session.apn = "internet";
        config.defaultSessions.push_back(session);
        return config;
    }

    EstablishedSession() : ue(MakeConfig()) {}

    void establish()
    {
        ue.selectCell();
        ue.connectionSetup();
        ue.takeUplinkNas();

        // A REGISTRATION ACCEPT (3GPP access) that makes the UE ask for its configured PDU session.
        ue.receive(OctetString::FromHex("7e00420101"));

        auto uplink = ue.takeUplinkNas();
        REQUIRE_EQ(uplink.size(), 1u);
        auto *transport = dynamic_cast<nas::UlNasTransport *>(uplink[0].get());
        REQUIRE(transport != nullptr);
        auto decoded = nas::DecodeNasMessage(OctetView{transport->payloadContainer.data});
        auto *request = dynamic_cast<nas::PduSessionEstablishmentRequest *>(decoded.get());
        REQUIRE(request != nullptr);

        psi = request->pduSessionId;
        deliverAccept(*request);
    }

    void deliverAccept(const nas::PduSessionEstablishmentRequest &request)
    {
        nas::PduSessionEstablishmentAccept accept;
        accept.pduSessionId = request.pduSessionId;
        accept.pti = request.pti;
        accept.selectedPduSessionType.pduSessionType = nas::EPduSessionType::IPV4;
        accept.selectedSscMode.sscMode = nas::ESscMode::SSC_MODE_1;
        accept.pduAddress = nas::IEPduAddress{nas::EPduSessionType::IPV4, OctetString::FromHex("0a460102")};
        accept.authorizedQoSRules = nas::IEQoSRules{OctetString::FromHex("0100063130010120")};
        accept.sessionAmbr = nas::IESessionAmbr{nas::EUnitForSessionAmbr::MULT_4Kbps, octet2{1},
                                                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{1}};

        nas::DlNasTransport transport;
        transport.payloadContainerType.payloadContainerType = nas::EPayloadContainerType::N1_SM_INFORMATION;
        transport.pduSessionId = nas::IEPduSessionIdentity2{static_cast<uint8_t>(psi)};
        nas::EncodeNasMessage(accept, transport.payloadContainer.data);

        OctetString pdu;
        nas::EncodeNasMessage(transport, pdu);
        ue.receive(pdu);
    }
};

} // namespace

TEST_CASE("ue/nas/mm/access-failure: an active PDU session survives a radio link failure and a fresh access")
{
    EstablishedSession peer;
    peer.establish();
    REQUIRE(peer.psi != 0);
    REQUIRE(peer.ue.sessionActive(peer.psi));

    // A serving access and then a radio link failure.
    peer.ue.connectionSetup();
    peer.ue.radioLinkFailure();

    CHECK(peer.ue.cmState() == ToJson(ECmState::CM_IDLE).str());
    CHECK(peer.ue.sessionActive(peer.psi));
    // No fabricated traffic, no re-establishment on the access failure.
    CHECK(peer.ue.takeUplinkNas().empty());

    // A later access keeps the same single session identity.
    peer.ue.connectionSetup();
    CHECK(peer.ue.sessionActive(peer.psi));
}
