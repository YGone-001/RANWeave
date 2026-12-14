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

void Register(UeNasHarness &ue, Peer &peer, std::initializer_list<int> tacs,
              std::optional<nas::IEGprsTimer3> t3512 = TenSeconds())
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

struct ProtectedRegistration
{
    std::unique_ptr<nas::SecuredMmMessage> envelope;
    std::unique_ptr<nas::RegistrationRequest> outer;
    std::unique_ptr<nas::RegistrationRequest> inner;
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

    if (secured->sht == nas::ESecurityHeaderType::INTEGRITY_PROTECTED)
        CHECK_EQ(static_cast<uint32_t>(secured->messageAuthenticationCode),
                 nas_enc::ComputeMac(peer.context.integrity, result.count, true, true, peer.context.keys.kNasInt,
                                     secured->plainNasMessage));

    auto outer = nas::DecodeNasMessage(OctetView{secured->plainNasMessage});
    auto *outerRequest = dynamic_cast<nas::RegistrationRequest *>(outer.get());
    REQUIRE(outerRequest != nullptr);
    outer.release();
    result.outer.reset(outerRequest);

    if (result.outer->nasMessageContainer)
    {
        auto innerBytes = result.outer->nasMessageContainer->data.copy();
        crypto::DecryptEea2(static_cast<uint32_t>(result.count.toOctet4()), 1, 0, innerBytes,
                            peer.context.keys.kNasEnc);
        auto inner = nas::DecodeNasMessage(OctetView{innerBytes});
        auto *innerRequest = dynamic_cast<nas::RegistrationRequest *>(inner.get());
        REQUIRE(innerRequest != nullptr);
        inner.release();
        result.inner.reset(innerRequest);
    }

    return result;
}

void AcceptUpdate(UeNasHarness &ue, Peer &peer, std::initializer_list<int> tacs,
                  std::optional<nas::IEGprsTimer3> t3512 = std::nullopt, bool withGuti = false)
{
    ue.connectionSetup();
    ue.receive(peer.Protect(Accept(tacs, t3512, withGuti)));
}

template <typename T> std::unique_ptr<T> TakeProtectedUplink(UeNasHarness &ue, const Peer &peer, uint8_t expectedCount)
{
    auto uplink = ue.takeUplinkNas();
    REQUIRE_EQ(uplink.size(), 1u);

    auto *secured = dynamic_cast<nas::SecuredMmMessage *>(uplink[0].get());
    REQUIRE(secured != nullptr);
    CHECK_EQ(secured->sht, nas::ESecurityHeaderType::INTEGRITY_PROTECTED_AND_CIPHERED);
    CHECK_EQ(secured->sequenceNumber, expectedCount);

    nr::ue::NasCount count{};
    count.sqn = expectedCount;
    CHECK_EQ(static_cast<uint32_t>(secured->messageAuthenticationCode),
             nas_enc::ComputeMac(peer.context.integrity, count, true, true, peer.context.keys.kNasInt,
                                 secured->plainNasMessage));

    auto bytes = secured->plainNasMessage.copy();
    crypto::DecryptEea2(static_cast<uint32_t>(count.toOctet4()), 1, 0, bytes, peer.context.keys.kNasEnc);
    auto decoded = nas::DecodeNasMessage(OctetView{bytes});
    auto *typed = dynamic_cast<T *>(decoded.get());
    REQUIRE(typed != nullptr);
    decoded.release();
    return std::unique_ptr<T>{typed};
}

} // namespace

TEST_CASE("ue/nas/mm/registration: a valid T3512 triggers one protected periodic update with the current ngKSI")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.advance(9'900);
    CHECK(ue.takeUplinkNas().empty());

    ue.advance(1'500);
    auto request = TakeProtectedRegistration(ue, peer);

    CHECK_EQ(request.outer->registrationType.registrationType,
             nas::ERegistrationType::PERIODIC_REGISTRATION_UPDATING);
    CHECK_EQ(request.outer->nasKeySetIdentifier.ksi, Ksi);
    CHECK_NE(request.outer->nasKeySetIdentifier.ksi,
             static_cast<int>(nas::IENasKeySetIdentifier::NOT_AVAILABLE_OR_RESERVED));
    CHECK_EQ(request.outer->nasKeySetIdentifier.tsc, nas::ETypeOfSecurityContext::NATIVE_SECURITY_CONTEXT);
    CHECK_EQ(request.envelope->sht, nas::ESecurityHeaderType::INTEGRITY_PROTECTED);
    CHECK_EQ(request.count.sqn, InitialUplinkCount);
    CHECK(request.inner != nullptr);
    CHECK_EQ(request.inner->registrationType.registrationType,
             nas::ERegistrationType::PERIODIC_REGISTRATION_UPDATING);
    CHECK(ue.mmSubState().find("MM-REGISTER-INITIATED") != std::string::npos);

    ue.advance(5'000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: T3512 does not expire while the UE stays CM-CONNECTED")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.connectionSetup();
    ue.advance(20'000);
    CHECK(ue.takeUplinkNas().empty());

    ue.connectionRelease();
    ue.advance(9'900);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(1'500);
    CHECK_EQ(TakeProtectedRegistration(ue, peer).outer->registrationType.registrationType,
             nas::ERegistrationType::PERIODIC_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/registration: an absent T3512 never starts the default interval")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1}, std::nullopt);

    ue.advance(55 * 60 * 1000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: a deactivated T3512 never restarts the previous or default interval")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1}, nas::IEGprsTimer3{0, nas::EGprsTimerValueUnit3::DEACTIVATED});

    ue.advance(55 * 60 * 1000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: an absent T3512 IE keeps the stored interval and the NAS COUNT advances")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.advance(10'100);
    auto first = TakeProtectedRegistration(ue, peer);
    REQUIRE(first.inner != nullptr);
    CHECK_EQ(first.count.sqn, InitialUplinkCount);

    AcceptUpdate(ue, peer, {1});
    ue.connectionRelease();

    ue.advance(9'900);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(1'500);
    auto second = TakeProtectedRegistration(ue, peer);
    CHECK_EQ(second.count.sqn, static_cast<uint8_t>(InitialUplinkCount + 1));
}

TEST_CASE("ue/nas/mm/registration: moving inside the registered TAI list does not start an update")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1, 2});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    ue.advance(1'000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: moving outside the registered TAI list sends one protected mobility update")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    auto request = TakeProtectedRegistration(ue, peer);

    CHECK_EQ(request.outer->registrationType.registrationType,
             nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
    CHECK_EQ(request.outer->nasKeySetIdentifier.ksi, Ksi);
    CHECK_EQ(request.count.sqn, InitialUplinkCount);
    CHECK(request.inner != nullptr);
    CHECK(request.inner->lastVisitedRegisteredTai.has_value());
    CHECK_EQ(static_cast<int>(request.inner->lastVisitedRegisteredTai->trackingAreaCode),
             static_cast<int>(octet3{0, 0, 1}));
    CHECK(request.inner->pduSessionStatus.has_value());

    // The same serving cell again is not a second change.
    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    ue.advance(500);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: a mobility accept refreshes the TAI list and the next update is periodic")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    AcceptUpdate(ue, peer, {2});
    CHECK(ue.mmState().find("MM-REGISTERED") != std::string::npos);
    ue.connectionRelease();

    ue.advance(10'100);
    CHECK_EQ(TakeProtectedRegistration(ue, peer).outer->registrationType.registrationType,
             nas::ERegistrationType::PERIODIC_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/registration: T3510 expiry starts T3511 and no retry is sent before it expires")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    ue.advance(15'500);
    CHECK(ue.mmSubState().find("ATTEMPTING-REGISTRATION-UPDATE") != std::string::npos);
    CHECK(ue.takeUplinkNas().empty());

    ue.advance(9'000);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(1'500);
    CHECK_EQ(TakeProtectedRegistration(ue, peer).outer->registrationType.registrationType,
             nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/registration: five failed attempts start T3502 and no update escapes it")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    for (int i = 0; i < 4; i++)
    {
        ue.advance(15'500);
        ue.advance(10'500);
        TakeProtectedRegistration(ue, peer);
    }

    ue.advance(15'500);
    CHECK(ue.takeUplinkNas().empty());

    // T3502 started at the fifth failure; 700 more seconds leave it running.
    ue.advance(700'000);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(30'000);
    CHECK_EQ(TakeProtectedRegistration(ue, peer).outer->registrationType.registrationType,
             nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/registration: T3346 from a congestion reject blocks updates until it expires")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    nas::RegistrationReject reject;
    reject.mmCause.value = nas::EMmCause::CONGESTION;
    reject.t3346value = nas::IEGprsTimer2{5};
    ue.receive(reject);

    ue.advance(4'000);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(1'500);
    CHECK_EQ(TakeProtectedRegistration(ue, peer).outer->registrationType.registrationType,
             nas::ERegistrationType::MOBILITY_REGISTRATION_UPDATING);
}

TEST_CASE("ue/nas/mm/registration: a permanent area reject leaves registered service and does not retry immediately")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    nas::RegistrationReject reject;
    reject.mmCause.value = nas::EMmCause::TA_NOT_ALLOWED;
    ue.receive(reject);

    CHECK(ue.mmSubState().find("LIMITED-SERVICE") != std::string::npos);
    CHECK(ue.takeUplinkNas().empty());
    ue.advance(5'000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: a deactivated T3512 after a valid value stops periodic updates")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    TakeProtectedRegistration(ue, peer);

    AcceptUpdate(ue, peer, {2}, nas::IEGprsTimer3{0, nas::EGprsTimerValueUnit3::DEACTIVATED});
    ue.connectionRelease();
    ue.advance(20'000);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: a mobility accept with a GUTI sends one protected Registration Complete")
{
    UeNasHarness ue;
    Peer peer;
    Register(ue, peer, {1});

    ue.selectCell(ECellCategory::SUITABLE_CELL, 2);
    auto request = TakeProtectedRegistration(ue, peer);
    REQUIRE(request.inner != nullptr);
    CHECK_EQ(request.count.sqn, InitialUplinkCount);

    AcceptUpdate(ue, peer, {2}, std::nullopt, true);
    auto complete = TakeProtectedUplink<nas::RegistrationComplete>(ue, peer, static_cast<uint8_t>(InitialUplinkCount + 1));
    CHECK_EQ(complete->messageType, nas::EMessageType::REGISTRATION_COMPLETE);
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/mm/registration: T3512 decodes all five value bits")
{
    // Unit 1 (hours), timer value 20: 0b00100000 | 0b10100.
    auto decoded = nas::IEGprsTimer3::Decode(OctetView{OctetString::FromOctet(0x34)}, 1);
    CHECK_EQ(decoded.timerValue, 20);
    CHECK_EQ(decoded.unit, nas::EGprsTimerValueUnit3::MULTIPLES_OF_1HOUR);
}
