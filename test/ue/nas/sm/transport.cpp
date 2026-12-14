#include <memory>
#include <string>

#include <ext/doctest/doctest.h>
#include <lib/nas/encode.hpp>
#include <lib/nas/msg.hpp>
#include <nr/ue/nas/enc.hpp>
#include <test/support/ue_nas_harness.hpp>
#include <utils/octet_string.hpp>
#include <utils/octet_view.hpp>

// TS 24.501 §7: what the UE does with a 5GSM message in a DL NAS TRANSPORT that it cannot take as it is. Each test
// starts from a UE that has sent its initial registration request over an RRC connection, and so takes downlink NAS.

static void Register(UeNasHarness &ue)
{
    ue.selectCell();
    ue.connectionSetup();
    ue.takeUplinkNas();
}

static OctetString DlNasTransport(const std::string &smMessage)
{
    nas::DlNasTransport transport;
    transport.payloadContainerType.payloadContainerType = nas::EPayloadContainerType::N1_SM_INFORMATION;
    transport.payloadContainer.data = OctetString::FromHex(smMessage);

    OctetString pdu;
    nas::EncodeNasMessage(transport, pdu);
    return pdu;
}

// The 5GSM message carried by the single uplink NAS message, which has to be a UL NAS TRANSPORT.
static std::unique_ptr<nas::SmMessage> TakeUplinkSm(UeNasHarness &ue)
{
    auto uplink = ue.takeUplinkNas();
    REQUIRE_EQ(uplink.size(), 1u);
    auto *transport = dynamic_cast<nas::UlNasTransport *>(uplink[0].get());
    REQUIRE(transport != nullptr);

    auto decoded = nas::DecodeNasMessage(OctetView{transport->payloadContainer.data});
    auto *sm = dynamic_cast<nas::SmMessage *>(decoded.get());
    REQUIRE(sm != nullptr);
    decoded.release();
    return std::unique_ptr<nas::SmMessage>{sm};
}

TEST_CASE("ue/nas/sm/transport: a 5GSM message of an unknown type is answered with 5GSM STATUS #97")
{
    UeNasHarness ue;
    Register(ue);

    // §7.4: PDU session 5, PTI 7, message type 0xC0, which is not defined.
    ue.receive(DlNasTransport("2e0507c0"));

    auto sm = TakeUplinkSm(ue);
    auto *status = dynamic_cast<nas::FiveGSmStatus *>(sm.get());
    REQUIRE(status != nullptr);
    CHECK_EQ(status->pduSessionId, 5);
    CHECK_EQ(status->pti, 7);
    CHECK_EQ(status->smCause.value, nas::ESmCause::MESSAGE_TYPE_NON_EXISTENT_OR_NOT_IMPLEMENTED);
}

TEST_CASE("ue/nas/sm/transport: a 5GSM message without a mandatory IE is answered with 5GSM STATUS #96")
{
    UeNasHarness ue;
    Register(ue);

    // §7.5.1: a PDU SESSION ESTABLISHMENT REJECT that ends before its 5GSM cause.
    ue.receive(DlNasTransport("2e0507c3"));

    auto sm = TakeUplinkSm(ue);
    auto *status = dynamic_cast<nas::FiveGSmStatus *>(sm.get());
    REQUIRE(status != nullptr);
    CHECK_EQ(status->pduSessionId, 5);
    CHECK_EQ(status->pti, 7);
    CHECK_EQ(status->smCause.value, nas::ESmCause::INVALID_MANDATORY_INFORMATION);
}

TEST_CASE("ue/nas/sm/transport: a 5GSM message of a type the UE does not take is answered with 5GSM STATUS #97")
{
    UeNasHarness ue;
    Register(ue);

    // §7.4: a PDU SESSION ESTABLISHMENT REQUEST, which only the UE sends.
    ue.receive(DlNasTransport("2e0507c1ffff"));

    auto sm = TakeUplinkSm(ue);
    auto *status = dynamic_cast<nas::FiveGSmStatus *>(sm.get());
    REQUIRE(status != nullptr);
    CHECK_EQ(status->smCause.value, nas::ESmCause::MESSAGE_TYPE_NON_EXISTENT_OR_NOT_IMPLEMENTED);
}

TEST_CASE("ue/nas/sm/transport: a 5GSM message for a reserved PDU session identity is ignored")
{
    UeNasHarness ue;
    Register(ue);

    // §7.3.2: a PDU SESSION RELEASE COMMAND for PDU session 200, "regular deactivation".
    ue.receive(DlNasTransport("2ec800d324"));
    CHECK(ue.takeUplinkNas().empty());

    // The same, not decoding.
    ue.receive(DlNasTransport("2ec800d3"));
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/sm/transport: a 5GSM STATUS for a reserved procedure transaction identity aborts nothing")
{
    UeNasHarness ue;
    Register(ue);

    // Cause #81 "invalid PTI value", for PTI 255.
    ue.receive(DlNasTransport("2e05ffd651"));
    CHECK(ue.takeUplinkNas().empty());
}

TEST_CASE("ue/nas/sm/transport: a PDU SESSION ESTABLISHMENT ACCEPT without a mandatory IE has the session released "
          "with cause #96")
{
    auto config = UeNasHarness::DefaultConfig();
    nr::ue::SessionConfig session{};
    session.type = nas::EPduSessionType::IPV4;
    session.apn = "internet";
    config.defaultSessions.push_back(session);

    UeNasHarness ue{std::move(config)};
    Register(ue);

    // A REGISTRATION ACCEPT ("3GPP access"), on which the UE asks for its PDU session.
    ue.receive(OctetString::FromHex("7e00420101"));
    auto request = TakeUplinkSm(ue);
    REQUIRE_EQ(request->messageType, nas::EMessageType::PDU_SESSION_ESTABLISHMENT_REQUEST);
    REQUIRE_EQ(request->pduSessionId, 1);
    REQUIRE_EQ(request->pti, 1);

    // §7.5.3 a): the accept for it, ending before its selected PDU session type.
    ue.receive(DlNasTransport("2e0101c2"));

    auto sm = TakeUplinkSm(ue);
    auto *release = dynamic_cast<nas::PduSessionReleaseRequest *>(sm.get());
    REQUIRE(release != nullptr);
    CHECK_EQ(release->pduSessionId, 1);
    REQUIRE(release->smCause.has_value());
    CHECK_EQ(release->smCause->value, nas::ESmCause::INVALID_MANDATORY_INFORMATION);
}

TEST_CASE("ue/nas/sm/transport: a PDU SESSION RELEASE COMMAND without a mandatory IE is answered with a release "
          "complete with cause #96")
{
    UeNasHarness ue;
    Register(ue);

    // §7.5.3 c): a PDU SESSION RELEASE COMMAND that ends before its 5GSM cause.
    ue.receive(DlNasTransport("2e0507d3"));

    auto sm = TakeUplinkSm(ue);
    auto *complete = dynamic_cast<nas::PduSessionReleaseComplete *>(sm.get());
    REQUIRE(complete != nullptr);
    CHECK_EQ(complete->pduSessionId, 5);
    CHECK_EQ(complete->pti, 7);
    REQUIRE(complete->smCause.has_value());
    CHECK_EQ(complete->smCause->value, nas::ESmCause::INVALID_MANDATORY_INFORMATION);
}

namespace
{

using namespace nr::ue;

// The RRC side of the fixture supplies the bindings that it has accepted.
// The production NAS task must authenticate each message and commit the batch.
class FullBearerReleasePeer
{
    static constexpr auto Integrity = nas::ETypeOfIntegrityProtectionAlgorithm::IA2_128;
    const OctetString m_key = OctetString::FromHex("00112233445566778899aabbccddeeff");
    uint8_t m_dlSequence{};
    UeNasHarness m_ue{configuration()};

    static UeConfig configuration()
    {
        auto config = UeNasHarness::DefaultConfig();
        config.rlsFullBearer = true;
        for (const char *dnn : {"alpha", "beta"})
        {
            SessionConfig session{};
            session.type = nas::EPduSessionType::IPV4;
            session.apn = dnn;
            config.defaultSessions.push_back(session);
        }
        return config;
    }

    OctetString protect(const nas::SmMessage &message)
    {
        nas::DlNasTransport transport;
        transport.payloadContainerType.payloadContainerType = nas::EPayloadContainerType::N1_SM_INFORMATION;
        transport.pduSessionId = nas::IEPduSessionIdentity2{static_cast<uint8_t>(message.pduSessionId)};
        nas::EncodeNasMessage(message, transport.payloadContainer.data);

        NasCount count{};
        count.sqn = m_dlSequence++;
        nas::SecuredMmMessage envelope{};
        envelope.epd = nas::EExtendedProtocolDiscriminator::MOBILITY_MANAGEMENT_MESSAGES;
        envelope.sht = nas::ESecurityHeaderType::INTEGRITY_PROTECTED;
        envelope.sequenceNumber = count.sqn;
        nas::EncodeNasMessage(transport, envelope.plainNasMessage);
        envelope.messageAuthenticationCode =
            octet4{nas_enc::ComputeMac(Integrity, count, true, false, m_key, envelope.plainNasMessage)};
        OctetString pdu;
        nas::EncodeNasMessage(envelope, pdu);
        return pdu;
    }

    std::unique_ptr<nas::NasMessage> decodeUplink(const NmUeNasToRrc &message)
    {
        auto decoded = nas::DecodeNasMessage(OctetView{message.nasPdu});
        auto *envelope = dynamic_cast<nas::SecuredMmMessage *>(decoded.get());
        REQUIRE(envelope != nullptr);
        NasCount count{};
        count.sqn = envelope->sequenceNumber;
        CHECK_EQ(static_cast<uint32_t>(envelope->messageAuthenticationCode),
                 nas_enc::ComputeMac(Integrity, count, true, true, m_key, envelope->plainNasMessage));
        auto clear = nas::DecodeNasMessage(OctetView{envelope->plainNasMessage});
        auto *transport = dynamic_cast<nas::UlNasTransport *>(clear.get());
        REQUIRE(transport != nullptr);
        return nas::DecodeNasMessage(OctetView{transport->payloadContainer.data});
    }


    OctetString establishmentAccept(const nr::bearer::Binding &binding, const nas::PduSessionEstablishmentRequest &request)
    {
        nas::PduSessionEstablishmentAccept accept;
        accept.pduSessionId = request.pduSessionId;
        accept.pti = request.pti;
        accept.selectedPduSessionType.pduSessionType = nas::EPduSessionType::IPV4;
        accept.selectedSscMode.sscMode = nas::ESscMode::SSC_MODE_1;
        accept.pduAddress = nas::IEPduAddress{nas::EPduSessionType::IPV4, OctetString::FromHex("0a460102")};
        accept.pduAddress->pduAddressInformation.data()[2] = binding.map.session;
        auto rules = OctetString::FromHex("0100063130010120");
        rules.appendOctet(binding.map.flow);
        accept.authorizedQoSRules = nas::IEQoSRules{std::move(rules)};
        accept.sessionAmbr = nas::IESessionAmbr{nas::EUnitForSessionAmbr::MULT_4Kbps, octet2{1},
                                                nas::EUnitForSessionAmbr::MULT_1Kbps, octet2{1}};
        return protect(accept);
    }

  public:
    static constexpr nr::bearer::Binding A{{1, 9, 1, 32}, 21, 1};
    static constexpr nr::bearer::Binding B{{2, 17, 2, 31}, 21, 2};

    FullBearerReleasePeer()
    {
        m_ue.selectCell();
        m_ue.connectionSetup(A.epoch);
        m_ue.takeUplinkNas();
        m_ue.receive(OctetString::FromHex("7e00420101"));

        const auto uplink = m_ue.takeUplinkNas();
        NasSecurityContext context{};
        context.integrity = Integrity;
        context.keys.kNasInt = m_key.copy();
        m_ue.installNasSecurity(std::move(context));

        NmUeRrcToNas setup{NmUeRrcToNas::DRB_CONFIGURATION};
        setup.radioEpoch = A.epoch;
        for (auto binding : {A, B})
        {
            const nas::PduSessionEstablishmentRequest *request = nullptr;
            std::unique_ptr<nas::NasMessage> decoded;
            for (const auto &outer : uplink)
            {
                const auto *transport = dynamic_cast<const nas::UlNasTransport *>(outer.get());
                if (!transport || !transport->pduSessionId || transport->pduSessionId->value != binding.map.session)
                    continue;
                decoded = nas::DecodeNasMessage(OctetView{transport->payloadContainer.data});
                request = dynamic_cast<const nas::PduSessionEstablishmentRequest *>(decoded.get());
                break;
            }
            REQUIRE(request != nullptr);

            setup.drbAdd.push_back(binding);
            setup.dedicatedNas.push_back(establishmentAccept(binding, *request));
        }
        m_ue.configureDrbs(std::move(setup));
        const auto response = m_ue.takeToRrc();
        REQUIRE_EQ(response.size(), 1U);
        REQUIRE_EQ(response[0]->present, NmUeNasToRrc::DRB_RESULT);
        REQUIRE(response[0]->dataAccepted);
    }

    void cmIdleReleaseAndRestore()
    {
        m_ue.connectionRelease();
        CHECK(m_ue.cmState().find("CM-IDLE") != std::string::npos);
        CHECK(m_ue.sessionActive(A.map.session));
        CHECK(m_ue.sessionActive(B.map.session));

        nr::bearer::Binding restored = A;
        restored.epoch = A.epoch + 1;
        m_ue.connectionSetup(restored.epoch);
        NmUeRrcToNas setup{NmUeRrcToNas::DRB_CONFIGURATION};
        setup.radioEpoch = restored.epoch;
        setup.drbAdd.push_back(restored);
        m_ue.configureDrbs(std::move(setup));
        auto response = m_ue.takeToRrc();
        REQUIRE_EQ(response.size(), 1U);
        REQUIRE_EQ(response[0]->present, NmUeNasToRrc::DRB_RESULT);
        CHECK(response[0]->dataAccepted);
        CHECK(m_ue.sessionActive(A.map.session));

        nr::bearer::Binding unknown{{3, 7, 3, 31}, restored.epoch + 1, 9};
        m_ue.connectionSetup(unknown.epoch);
        NmUeRrcToNas bad{NmUeRrcToNas::DRB_CONFIGURATION};
        bad.radioEpoch = unknown.epoch;
        bad.drbAdd.push_back(unknown);
        m_ue.configureDrbs(std::move(bad));
        auto rejected = m_ue.takeToRrc();
        REQUIRE_EQ(rejected.size(), 1U);
        REQUIRE_EQ(rejected[0]->present, NmUeNasToRrc::DRB_RESULT);
        CHECK_FALSE(rejected[0]->dataAccepted);
    }

    int request(int psi)
    {
        m_ue.requestSessionRelease(psi);
        const auto response = m_ue.takeToRrc();
        REQUIRE_EQ(response.size(), 1U);
        REQUIRE_EQ(response[0]->present, NmUeNasToRrc::UPLINK_NAS_DELIVERY);
        auto decoded = decodeUplink(*response[0]);
        const auto *request = dynamic_cast<const nas::PduSessionReleaseRequest *>(decoded.get());
        REQUIRE(request != nullptr);
        REQUIRE_EQ(request->pduSessionId, psi);
        REQUIRE_GT(request->pti, 0);
        return request->pti;
    }

    OctetString releaseCommand(int psi, int pti, nas::ESmCause cause = nas::ESmCause::REGULAR_DEACTIVATION)
    {
        nas::PduSessionReleaseCommand release;
        release.pduSessionId = psi;
        release.pti = pti;
        release.smCause.value = cause;
        return protect(release);
    }

    void deliver(nr::bearer::Binding binding, OctetString pdu, bool accepted, int pti = 0)
    {
        deliverRelease(binding, std::move(pdu), accepted, pti, nullptr);
    }

    void recreate(nr::bearer::Binding old, nr::bearer::Binding next, int pti)
    {
        std::unique_ptr<nas::NasMessage> reactivation;
        deliverRelease(old, releaseCommand(old.map.session, pti, nas::ESmCause::REACTIVATION_REQUESTED), true, pti,
                       &reactivation);
        const auto *request = dynamic_cast<const nas::PduSessionEstablishmentRequest *>(reactivation.get());
        REQUIRE(request != nullptr);
        REQUIRE_EQ(request->pduSessionId, next.map.session);
        CHECK_NE(request->pti, pti);

        NmUeRrcToNas setup{NmUeRrcToNas::DRB_CONFIGURATION};
        setup.radioEpoch = next.epoch;
        setup.drbAdd.push_back(next);
        setup.dedicatedNas.push_back(establishmentAccept(next, *request));
        m_ue.configureDrbs(std::move(setup));
        const auto response = m_ue.takeToRrc();
        REQUIRE_EQ(response.size(), 1U);
        REQUIRE_EQ(response[0]->present, NmUeNasToRrc::DRB_RESULT);
        REQUIRE(response[0]->dataAccepted);
    }

    void retryRequest(int psi)
    {
        m_ue.requestSessionRelease(psi);
        CHECK(m_ue.takeUplinkNas().empty());
    }

    void elapseReleaseInterval()
    {
        m_ue.advance(16100);
        for (const auto &message : m_ue.takeToRrc())
        {
            if (message->present == NmUeNasToRrc::UPLINK_NAS_DELIVERY)
            {
                const auto decoded = decodeUplink(*message);
                CHECK(dynamic_cast<const nas::PduSessionReleaseRequest *>(decoded.get()) == nullptr);
            }
        }
    }

  private:
    void deliverRelease(nr::bearer::Binding binding, OctetString pdu, bool accepted, int pti,
                        std::unique_ptr<nas::NasMessage> *reactivation)
    {
        NmUeRrcToNas release{NmUeRrcToNas::DRB_CONFIGURATION};
        release.radioEpoch = binding.epoch;
        release.drbRelease.push_back(binding);
        release.dedicatedNas.push_back(std::move(pdu));
        m_ue.configureDrbs(std::move(release));
        const auto response = m_ue.takeToRrc();
        REQUIRE_EQ(response.size(), reactivation ? 4U : (accepted ? 2U : 1U));
        const auto &result = *response.back();
        REQUIRE_EQ(result.present, NmUeNasToRrc::DRB_RESULT);
        CHECK_EQ(result.dataAccepted, accepted);
        if (accepted)
        {
            REQUIRE_EQ(response[0]->present, NmUeNasToRrc::UPLINK_NAS_DELIVERY);
            auto decoded = decodeUplink(*response[0]);
            const auto *complete = dynamic_cast<const nas::PduSessionReleaseComplete *>(decoded.get());
            REQUIRE(complete != nullptr);
            CHECK_EQ(complete->pduSessionId, binding.map.session);
            CHECK_EQ(complete->pti, pti);
            if (reactivation)
            {
                REQUIRE_EQ(response[1]->present, NmUeNasToRrc::PERFORM_UAC);
                REQUIRE_EQ(response[2]->present, NmUeNasToRrc::UPLINK_NAS_DELIVERY);
                *reactivation = decodeUplink(*response[2]);
            }
        }
    }
};

} // namespace

TEST_CASE("nr/nas/full-release: CM-IDLE retains PDU sessions and restores the existing DRB")
{
    FullBearerReleasePeer peer;
    peer.cmIdleReleaseAndRestore();
}

TEST_CASE("nr/nas/full-release: accepts a matching nonzero PTI and rejects duplicates without releasing the sibling")
{
    FullBearerReleasePeer peer;
    const int pti = peer.request(1);
    auto command = peer.releaseCommand(1, pti);
    peer.deliver(peer.A, command.copy(), true, pti);
    peer.deliver(peer.A, std::move(command), false);
    peer.deliver(peer.B, peer.releaseCommand(2, pti), false);
    peer.deliver(peer.B, peer.releaseCommand(2, 0), true);
}

TEST_CASE("nr/nas/full-release: rejects wrong PTI, wrong PSI and a stale DRB generation")
{
    FullBearerReleasePeer peer;
    const int pti = peer.request(1);
    peer.deliver(peer.A, peer.releaseCommand(1, pti + 1), false);
    peer.deliver(peer.B, peer.releaseCommand(2, pti), false);
    peer.deliver(peer.A, peer.releaseCommand(2, pti), false);
    auto stale = peer.A;
    ++stale.generation;
    peer.deliver(stale, peer.releaseCommand(1, pti), false);
    peer.deliver(peer.A, peer.releaseCommand(1, pti), true, pti);
    peer.deliver(peer.B, peer.releaseCommand(2, 0), true);
}

TEST_CASE("nr/nas/full-release: admits a network-initiated release independently of the sibling request")
{
    FullBearerReleasePeer peer;
    const int pti = peer.request(1);
    peer.deliver(peer.B, peer.releaseCommand(2, 0), true);
    peer.deliver(peer.A, peer.releaseCommand(1, pti), true, pti);
}

TEST_CASE("nr/nas/full-release: a retained PTI cannot release a recreated PSI")
{
    FullBearerReleasePeer peer;
    const int first = peer.request(1);
    peer.retryRequest(1);
    constexpr nr::bearer::Binding next{{1, 9, 3, 30}, peer.A.epoch, 3};
    peer.recreate(peer.A, next, first);
    const int current = peer.request(1);
    CHECK_NE(current, first);
    // Fresh NAS envelopes prove this is a PSI/PTI and generation check, not a NAS replay drop.
    peer.deliver(peer.A, peer.releaseCommand(1, current), false);
    peer.deliver(next, peer.releaseCommand(1, first), false);
    peer.deliver(next, peer.releaseCommand(1, current), true, current);
    peer.elapseReleaseInterval();
    CHECK_EQ(peer.request(2), first);
    peer.deliver(peer.B, peer.releaseCommand(2, 0), true);
    peer.elapseReleaseInterval();
}
