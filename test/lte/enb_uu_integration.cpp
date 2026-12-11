// Phase 18-F-B6-D1: one production EnbMultiplexer managing two SRB1 UE peers.
//
// The UEs are independent UeSrb1Runtime instances on their own UDP endpoints;
// the multiplexer owns the Uu socket and the bridge; the MME is a deterministic
// fixture that only ever talks through the S1AP boundary.
#include <ext/doctest/doctest.h>

#include <lte/enb/multiplexer.hpp>
#include <lte/common/rrc-runtime/rrc_srb1_runtime.hpp>
#include <lte/ue/nas.hpp>
#include <lte/ue/uu_transport.hpp>
#include <lte/ue/types.hpp>

#include <chrono>
#include <deque>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace lte;
using namespace lte::enb;
using namespace lte::enb::s1ap;
using namespace lte::rrc;

namespace
{

constexpr uint32_t AssocA = 0x7A01;
constexpr uint32_t AssocB = 0x7A02;
constexpr uint32_t MmeIdA = 0x4101;
constexpr uint32_t MmeIdB = 0x4102;

class Sender : public IS1apSender
{
  public:
    void sendS1ap(uint16_t, const std::vector<uint8_t> &pdu) override
    {
        sent.push_back(pdu);
    }
    std::vector<std::vector<uint8_t>> sent;
};

EnbConfig MakeConfig(uint16_t uuPort)
{
    EnbConfig config;
    config.plmn = {"460", "02"};
    config.enbId = 1;
    config.tac = 1;
    config.localAddress = "127.0.0.1";
    config.s1uAddress = "127.0.0.1";
    config.ueLinkAddress = "127.0.0.1";
    config.s1uPort = 0;
    config.ueLinkPort = 0;
    config.maxUes = 8;
    config.allowLoopbackS1u = true;
    config.uuAddress = "127.0.0.1";
    config.uuPort = uuPort;
    return config;
}

security::Key256 Kasme(uint8_t seed)
{
    security::Key256 key{};
    for (size_t i = 0; i < key.size(); i++)
        key[i] = static_cast<uint8_t>(seed + i);
    return key;
}

RrcConnectionSetupMessage Setup()
{
    RrcConnectionSetupMessage setup;
    setup.srbIdentity = 1;
    setup.tPollRetransmit = 2;
    setup.pollPdu = 7;
    setup.pollByte = 14;
    setup.maxRetxThreshold = 5;
    setup.tReordering = 1;
    setup.tStatusProhibit = 1;
    return setup;
}

std::vector<uint8_t> AttachRequest()
{
    lte::ue::Config config{};
    config.imsi = "460020000000400";
    config.plmn = {"460", "02"};
    return lte::ue::nas::EncodeAttachRequest(config);
}

// One Uu peer: its own socket, its own SRB1 runtime, its own NAS fixtures.
struct Peer
{
    uint32_t association{0};
    uint32_t mmeId{0};
    std::unique_ptr<uu::Socket> socket{};
    std::unique_ptr<UeSrb1Runtime> runtime{};
    std::vector<std::vector<uint8_t>> downlinkNas{};
    std::deque<std::vector<uint8_t>> uplinkNas{};
    std::vector<uint8_t> lastUplinkNas{};
    size_t responded{0};
    security::Key256 kasme{};

    bool Build(uint32_t assoc, uint32_t mme, uint8_t seed, uint16_t enbPort)
    {
        association = assoc;
        mmeId = mme;
        kasme = Kasme(seed);
        auto sock = uu::Socket::BindLoopback(0, nullptr);
        if (!sock)
            return false;
        socket = std::make_unique<uu::Socket>(std::move(*sock));

        UeSrb1Runtime::Config config;
        config.association = assoc;
        config.mmec = 0x01;
        config.mTmsi = 0xC0000000U | (assoc & 0xFFU);
        config.selectedPlmnIdentity = 1;
        runtime = std::make_unique<UeSrb1Runtime>(*socket, enbPort, config);
        runtime->SetNasCallback([this](const std::vector<uint8_t> &nas) {
            downlinkNas.push_back(nas);
            if (downlinkNas.size() == 1)
            {
                // The NAS Security Mode Command: NAS security is complete, so the
                // RRC layer may start the AS procedure.
                runtime->PrepareAsSecurity(kasme, 7, 1);
            }
        });
        return true;
    }
};

// A deterministic MME view of one UE.
struct MmeView
{
    uint32_t mmeId{0};
    uint32_t enbUeS1apId{0};
    size_t initialUeMessages{0};
    size_t uplinkNasTransports{0};
    size_t setupResponses{0};
    std::vector<std::vector<uint8_t>> uplinkNas{};
};

} // namespace

TEST_CASE("lte/enb-uu/one multiplexer manages two srb1 ues with independent s1ap and security state")
{
    // A free UDP port for the eNB's Uu endpoint.
    uint16_t uuPort = 0;
    {
        auto probe = uu::Socket::BindLoopback(0, nullptr);
        REQUIRE(probe.has_value());
        uuPort = probe->Port();
    }

    Sender sender;
    EnbMultiplexer mux(MakeConfig(uuPort), sender);
    REQUIRE(mux.uuEnabled());

    Peer a;
    Peer b;
    REQUIRE(a.Build(AssocA, MmeIdA, 0x11, uuPort));
    REQUIRE(b.Build(AssocB, MmeIdB, 0x71, uuPort));

    a.runtime->StartAccess();
    b.runtime->StartAccess();

    MmeView viewA;
    MmeView viewB;
    viewA.mmeId = MmeIdA;
    viewB.mmeId = MmeIdB;
    const auto attachRequest = AttachRequest();
    bool setupA = false;
    bool setupB = false;
    bool nasA = false;   // downlink NAS sent to A
    bool nasB = false;
    bool icsA = false;
    bool icsB = false;
    bool uplinkA = false;
    bool uplinkB = false;
    size_t responses = 0;

    auto findMme = [&](uint32_t mmeId) -> MmeView & { return mmeId == MmeIdA ? viewA : viewB; };

    for (int round = 0; round < 900; round++)
    {
        mux.poll();
        a.runtime->Pump(0);
        b.runtime->Pump(0);
        a.runtime->Tick();
        b.runtime->Tick();

        if (!setupA && a.runtime->State() == RrcState::RRC_SRB1_CONFIGURING)
        {
            a.runtime->SubmitSetupComplete(attachRequest);
            setupA = true;
        }
        if (!setupB && b.runtime->State() == RrcState::RRC_SRB1_CONFIGURING)
        {
            b.runtime->SubmitSetupComplete(attachRequest);
            setupB = true;
        }

        // Absorb Initial UE Messages and answer each with one downlink NAS.
        for (const auto &pdu : sender.sent)
        {
            if (pdu.empty())
                continue;
            const auto probe = ProbeS1apPdu(pdu.data(), pdu.size());
            if (probe.kind == S1apPdu::Kind::SUCCESSFUL_OUTCOME)
            {
                responses++;
                continue;
            }
            if (probe.kind != S1apPdu::Kind::INITIATING)
                continue;
            UplinkNas uplink;
            try
            {
                uplink = DecodeUplinkNas(pdu.data(), pdu.size());
            }
            catch (const CodecError &)
            {
                continue;  // not an uplink NAS carrier
            }
            if (uplink.mmeUeS1apId.has_value())
            {
                // An Uplink NAS Transport: count it for the right UE.
                auto &view = findMme(uplink.mmeUeS1apId.value());
                view.uplinkNasTransports++;
                view.uplinkNas.push_back(uplink.nasPdu);
                if (uplink.mmeUeS1apId.value() == MmeIdA)
                    uplinkA = true;
                else
                    uplinkB = true;
                continue;
            }
            // An Initial UE Message: bind the MME identity and answer.
            auto &view = (uplink.enbUeS1apId == viewA.enbUeS1apId || viewA.enbUeS1apId == 0) && !viewA.initialUeMessages
                             ? viewA
                             : viewB;
            if (view.initialUeMessages == 0)
            {
                view.enbUeS1apId = uplink.enbUeS1apId;
                view.initialUeMessages++;
                const std::vector<uint8_t> nas{0x07, 0x5D, 0x02, 0x00, 0x02, 0xA0, 0x20};
                const auto downlink = EncodeDownlinkNasTransport(view.mmeId, view.enbUeS1apId, nas);
                mux.handleS1ap(downlink.data(), downlink.size(), 1);
                if (view.mmeId == MmeIdA)
                    nasA = true;
                else
                    nasB = true;
            }
        }
        sender.sent.clear();

        // The UE answers each downlink NAS through ULInformationTransfer.
        for (Peer *peer : {&a, &b})
        {
            // One uplink NAS per downlink NAS, exactly as a NAS state machine
            // would answer, and never a second one for the same stimulus.
            if (peer->downlinkNas.size() > peer->responded)
            {
                peer->responded = peer->downlinkNas.size();
                peer->runtime->SubmitNas(std::vector<uint8_t>{0x07, 0x5E, 0x11, 0x22, 0x33});
            }
        }

        // Once both are connected and have answered, start their AS security with
        // the KeNB the MME derives.
        if (!icsA && viewA.initialUeMessages == 1 && uplinkA && viewA.enbUeS1apId != 0)
        {
            InitialContextSetupRequest request;
            request.mmeUeS1apId = MmeIdA;
            request.enbUeS1apId = viewA.enbUeS1apId;
            request.ueAmbrUl = request.ueAmbrDl = 100000000;
            ErabToBeSetupItem erab;
            erab.erabId = 5;
            erab.qci = 9;
            erab.transportLayerAddress = {10, 0, 0, 1};
            erab.gtpTeid = {0x11, 0x22, 0x33, 0x44};
            request.erabs.push_back(erab);
            request.encryptionAlgorithms = {0xE0, 0x00};
            request.integrityAlgorithms = {0xE0, 0x00};
            request.securityKey = security::DeriveKenb(a.kasme, 7);
            // The first UE's request carries the message-level NAS-PDU, which may
            // only be delivered after AS security is active.
            request.nasPduPresent = true;
            request.nasPdu = {0x07, 0x42, 0x01, 0x30, 0xAB, 0xCD};
            const auto pdu = EncodeInitialContextSetupRequest(request);
            mux.handleS1ap(pdu.data(), pdu.size(), 1);
            icsA = true;
        }
        if (!icsB && viewB.initialUeMessages == 1 && uplinkB && viewB.enbUeS1apId != 0)
        {
            InitialContextSetupRequest request;
            request.mmeUeS1apId = MmeIdB;
            request.enbUeS1apId = viewB.enbUeS1apId;
            request.ueAmbrUl = request.ueAmbrDl = 100000000;
            ErabToBeSetupItem erab;
            erab.erabId = 5;
            erab.qci = 9;
            erab.transportLayerAddress = {10, 0, 0, 2};
            erab.gtpTeid = {0x55, 0x66, 0x77, 0x88};
            request.erabs.push_back(erab);
            request.encryptionAlgorithms = {0xE0, 0x00};
            request.integrityAlgorithms = {0xE0, 0x00};
            request.securityKey = security::DeriveKenb(b.kasme, 7);
            const auto pdu = EncodeInitialContextSetupRequest(request);
            mux.handleS1ap(pdu.data(), pdu.size(), 1);
            icsB = true;
        }


        if (responses == 2)
            break;
    }

    // Both UEs are managed by this one multiplexer.
    // The message-level NAS-PDU of the committed Initial Context Setup is
    // emitted after the response; with the Uu path drained per poll the test
    // loop may reach the second response before the UEs have received it, so a
    // bounded wait observes the delivery rather than assuming a turn count.
    const auto acceptDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < acceptDeadline &&
           (a.downlinkNas.size() < 2 || b.downlinkNas.size() < 2))
    {
        mux.poll();
        a.runtime->Pump(0);
        b.runtime->Pump(0);
        a.runtime->Tick();
        b.runtime->Tick();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    CHECK(mux.bridgeAssociationCount() == 2);
    CHECK(mux.bridgeHasAssociation(AssocA));
    CHECK(mux.bridgeHasAssociation(AssocB));

    REQUIRE(viewA.initialUeMessages == 1);
    REQUIRE(viewB.initialUeMessages == 1);
    CHECK(viewA.enbUeS1apId != viewB.enbUeS1apId);
    CHECK(viewA.uplinkNasTransports == 1);
    CHECK(viewB.uplinkNasTransports == 1);
    CHECK(responses == 2);
    CHECK(mux.pendingInitialContextSetups() == 0);

    // AS security activated on both, from their own KeNB.
    CHECK(mux.asSecurityActive(AssocA));
    CHECK(mux.asSecurityActive(AssocB));
    CHECK(a.runtime->AsSecurityActive());
    CHECK(b.runtime->AsSecurityActive());
    CHECK(a.runtime->SecurityContext()->ActiveKenb() != b.runtime->SecurityContext()->ActiveKenb());

    // UE A received the security mode command and then the NAS-PDU from its
    // Initial Context Setup, exactly once; UE B received only its command.
    REQUIRE(a.downlinkNas.size() == 2);
    CHECK(a.downlinkNas[0] == b.downlinkNas[0]);
    CHECK(a.downlinkNas[1] == std::vector<uint8_t>({0x07, 0x42, 0x01, 0x30, 0xAB, 0xCD}));
    REQUIRE(b.downlinkNas.size() == 1);
    CHECK(mux.bridgeDroppedLegacyFrames() == 0);
}

TEST_CASE("lte/enb-uu/the initial context setup nas-pdu survives the aper round trip")
{
    InitialContextSetupRequest request;
    request.mmeUeS1apId = 0x4101;
    request.enbUeS1apId = 0x1234;
    request.ueAmbrUl = request.ueAmbrDl = 100000000;
    ErabToBeSetupItem erab;
    erab.erabId = 5;
    erab.qci = 9;
    erab.transportLayerAddress = {10, 0, 0, 1};
    erab.gtpTeid = {0x11, 0x22, 0x33, 0x44};
    request.erabs.push_back(erab);
    request.encryptionAlgorithms = {0xE0, 0x00};
    request.integrityAlgorithms = {0xE0, 0x00};
    request.securityKey.fill(0x5A);

    // Absent.
    {
        const auto pdu = EncodeInitialContextSetupRequest(request);
        const auto decoded = DecodeInitialContextSetupRequest(pdu.data(), pdu.size());
        CHECK_FALSE(decoded.nasPduPresent);
        CHECK(decoded.nasPdu.empty());
        CHECK(decoded.erabs.size() == 1);
    }

    // Message-level NAS-PDU present, opaque bytes preserved.
    {
        const std::vector<uint8_t> nas{0x07, 0x42, 0x01, 0x30, 0xDE, 0xAD};
        request.nasPduPresent = true;
        request.nasPdu = nas;
        const auto pdu = EncodeInitialContextSetupRequest(request);
        const auto decoded = DecodeInitialContextSetupRequest(pdu.data(), pdu.size());
        REQUIRE(decoded.nasPduPresent);
        CHECK(decoded.nasPdu == nas);
        CHECK(decoded.mmeUeS1apId == request.mmeUeS1apId);
        CHECK(decoded.erabs.size() == 1);
        CHECK(decoded.erabs[0].erabId == 5);
    }

    // Message-level and E-RAB-level NAS-PDU coexist and stay distinct.
    {
        request.erabs[0].nasPduPresent = true;
        request.erabs[0].nasPdu = {0xAA, 0xBB};
        const auto pdu = EncodeInitialContextSetupRequest(request);
        const auto decoded = DecodeInitialContextSetupRequest(pdu.data(), pdu.size());
        CHECK(decoded.nasPduPresent);
        CHECK(decoded.nasPdu == std::vector<uint8_t>({0x07, 0x42, 0x01, 0x30, 0xDE, 0xAD}));
        REQUIRE(decoded.erabs.size() == 1);
        CHECK(decoded.erabs[0].nasPduPresent);
        CHECK(decoded.erabs[0].nasPdu == std::vector<uint8_t>({0xAA, 0xBB}));
    }

    // A truncated PDU is refused, never repaired.
    {
        const auto pdu = EncodeInitialContextSetupRequest(request);
        CHECK_THROWS_AS(DecodeInitialContextSetupRequest(pdu.data(), pdu.size() - 2), CodecError);
    }
}


TEST_CASE("lte/enb-uu/a duplicate initial context setup request is refused without a second response")
{
    uint16_t uuPort = 0;
    {
        auto probe = uu::Socket::BindLoopback(0, nullptr);
        REQUIRE(probe.has_value());
        uuPort = probe->Port();
    }

    Sender sender;
    EnbMultiplexer mux(MakeConfig(uuPort), sender);
    Peer a;
    REQUIRE(a.Build(AssocA, MmeIdA, 0x21, uuPort));
    a.runtime->StartAccess();

    bool setupSent = false;
    bool icsSent = false;
    bool uplinkSeen = false;
    uint32_t enbId = 0;
    size_t responses = 0;
    for (int round = 0; round < 900; round++)
    {
        mux.poll();
        a.runtime->Pump(0);
        a.runtime->Tick();
        if (!setupSent && a.runtime->State() == RrcState::RRC_SRB1_CONFIGURING)
        {
            a.runtime->SubmitSetupComplete(AttachRequest());
            setupSent = true;
        }
        for (const auto &pdu : sender.sent)
        {
            const auto probe = ProbeS1apPdu(pdu.data(), pdu.size());
            if (probe.kind == S1apPdu::Kind::SUCCESSFUL_OUTCOME)
            {
                responses++;
                continue;
            }
            if (probe.kind != S1apPdu::Kind::INITIATING)
                continue;
            UplinkNas uplink;
            try
            {
                uplink = DecodeUplinkNas(pdu.data(), pdu.size());
            }
            catch (const CodecError &)
            {
                continue;
            }
            if (uplink.mmeUeS1apId.has_value())
            {
                uplinkSeen = true;
                continue;
            }
            if (enbId != 0)
                continue;
            enbId = uplink.enbUeS1apId;
            const std::vector<uint8_t> nas{0x07, 0x5D, 0x02, 0x00, 0x02, 0xA0, 0x20};
            const auto downlink = EncodeDownlinkNasTransport(MmeIdA, enbId, nas);
            mux.handleS1ap(downlink.data(), downlink.size(), 1);
        }
        sender.sent.clear();
        if (a.downlinkNas.size() > a.responded)
        {
            a.responded = a.downlinkNas.size();
            a.runtime->SubmitNas(std::vector<uint8_t>{0x07, 0x5E, 0x11, 0x22});
        }
        if (!icsSent && enbId != 0 && uplinkSeen)
        {
            InitialContextSetupRequest request;
            request.mmeUeS1apId = MmeIdA;
            request.enbUeS1apId = enbId;
            request.ueAmbrUl = request.ueAmbrDl = 100000000;
            ErabToBeSetupItem erab;
            erab.erabId = 5;
            erab.qci = 9;
            erab.transportLayerAddress = {10, 0, 0, 1};
            erab.gtpTeid = {0x11, 0x22, 0x33, 0x44};
            request.erabs.push_back(erab);
            request.encryptionAlgorithms = {0xE0, 0x00};
            request.integrityAlgorithms = {0xE0, 0x00};
            request.securityKey = security::DeriveKenb(a.kasme, 7);
            const auto pdu = EncodeInitialContextSetupRequest(request);
            // Twice on purpose: the second must be refused while the first is
            // still waiting for AS security.
            mux.handleS1ap(pdu.data(), pdu.size(), 1);
            mux.handleS1ap(pdu.data(), pdu.size(), 1);
            CHECK(mux.pendingInitialContextSetups() == 1);
            icsSent = true;
        }
        if (responses == 1 && mux.pendingInitialContextSetups() == 0 && mux.asSecurityActive(AssocA))
            break;
    }

    CHECK(mux.asSecurityActive(AssocA));
    CHECK(responses == 1);
    CHECK(mux.pendingInitialContextSetups() == 0);
}


TEST_CASE("lte/enb-uu/the production ue nas transport carries the attach request in setupcomplete")
{
    uint16_t uuPort = 0;
    {
        auto probe = uu::Socket::BindLoopback(0, nullptr);
        REQUIRE(probe.has_value());
        uuPort = probe->Port();
    }

    Sender sender;
    EnbMultiplexer mux(MakeConfig(uuPort), sender);

    // The production UE-side transport: it owns the socket and the runtime.
    lte::ue::UuEndpoint endpoint;
    endpoint.localAddress = "127.0.0.1";
    endpoint.localPort = 0;
    endpoint.enbAddress = "127.0.0.1";
    endpoint.enbPort = uuPort;

    lte::rrc::UeSrb1Runtime::Config config;
    config.association = AssocA;
    config.mmec = 0x01;
    config.mTmsi = 0xC000038D;
    config.selectedPlmnIdentity = 1;
    lte::ue::UuNasTransport transport(endpoint, config);

    std::vector<std::vector<uint8_t>> downlink;
    transport.SetNasHandler([&downlink](const std::vector<uint8_t> &nas) { downlink.push_back(nas); });

    transport.Start();
    REQUIRE(transport.LocalPort() != 0);

    const auto attachRequest = AttachRequest();
    bool submitted = false;
    uint32_t enbId = 0;
    bool nasAnswered = false;
    bool secondUplink = false;
    size_t uplinks = 0;

    for (int round = 0; round < 300; round++)
    {
        mux.poll();
        transport.Pump(0);
        transport.Tick();

        if (!submitted && transport.State() == lte::rrc::RrcState::RRC_SRB1_CONFIGURING)
        {
            REQUIRE(transport.SendNas(attachRequest));
            submitted = true;
        }

        for (const auto &pdu : sender.sent)
        {
            if (pdu.empty())
                continue;
            const auto probe = ProbeS1apPdu(pdu.data(), pdu.size());
            if (probe.kind != S1apPdu::Kind::INITIATING)
                continue;
            UplinkNas uplink;
            try
            {
                uplink = DecodeUplinkNas(pdu.data(), pdu.size());
            }
            catch (const CodecError &)
            {
                continue;
            }
            if (uplink.mmeUeS1apId.has_value())
            {
                uplinks++;
                // The second connected-mode NAS message the state machine sends.
                if (uplink.nasPdu == std::vector<uint8_t>({0x07, 0x53, 0x99}))
                    secondUplink = true;
                continue;
            }
            enbId = uplink.enbUeS1apId;
            // The Initial UE Message must carry the real Attach Request.
            CHECK(uplink.nasPdu == attachRequest);
            const std::vector<uint8_t> nas{0x07, 0x5D, 0x02, 0x00, 0x02, 0xA0, 0x20};
            const auto downlinkPdu = EncodeDownlinkNasTransport(MmeIdA, enbId, nas);
            mux.handleS1ap(downlinkPdu.data(), downlinkPdu.size(), 1);
            nasAnswered = true;
        }
        sender.sent.clear();

        if (nasAnswered && !downlink.empty() && !secondUplink)
        {
            // The NAS state machine answers the downlink message; it now goes
            // through ULInformationTransfer rather than the legacy link.
            REQUIRE(transport.SendNas({0x07, 0x53, 0x99}));
        }
        if (secondUplink)
            break;
    }

    CHECK(transport.SetupCompleteSent());
    CHECK(nasAnswered);
    REQUIRE(downlink.size() == 1);
    CHECK(downlink[0] == std::vector<uint8_t>({0x07, 0x5D, 0x02, 0x00, 0x02, 0xA0, 0x20}));
    CHECK(secondUplink);
    CHECK(uplinks == 1);

    // Releasing the transport closes the endpoint and refuses further sends.
    transport.Release();
    CHECK_FALSE(transport.SendNas(attachRequest));
}


TEST_CASE("lte/enb-uu/a ue context release sends the rrc release and drops the drb user plane")
{
    // Phase 18-F-B6-D6: the production multiplexer must turn an MME release into
    // the real RRCConnectionRelease on SRB1, answer with one Release Complete,
    // destroy the access DRB user plane and keep the EPS bearer context. The
    // deterministic peer exercises the bridge alone; this case drives the
    // multiplexer's own delegation.
    uint16_t uuPort = 0;
    {
        auto probe = uu::Socket::BindLoopback(0, nullptr);
        REQUIRE(probe.has_value());
        uuPort = probe->Port();
    }

    Sender sender;
    EnbMultiplexer mux(MakeConfig(uuPort), sender);
    REQUIRE(mux.uuEnabled());

    Peer a;
    REQUIRE(a.Build(AssocA, MmeIdA, 0x11, uuPort));
    a.runtime->StartAccess();

    const auto attachRequest = AttachRequest();
    bool setup = false;
    bool nas = false;
    bool uplink = false;
    bool ics = false;
    uint32_t enbUeS1apId = 0;
    size_t responses = 0;

    for (int round = 0; round < 900; round++)
    {
        mux.poll();
        a.runtime->Pump(0);
        a.runtime->Tick();

        if (!setup && a.runtime->State() == RrcState::RRC_SRB1_CONFIGURING)
        {
            a.runtime->SubmitSetupComplete(attachRequest);
            setup = true;
        }

        for (const auto &pdu : sender.sent)
        {
            if (pdu.empty())
                continue;
            const auto probe = ProbeS1apPdu(pdu.data(), pdu.size());
            if (probe.kind == S1apPdu::Kind::SUCCESSFUL_OUTCOME)
            {
                responses++;
                continue;
            }
            if (probe.kind != S1apPdu::Kind::INITIATING)
                continue;
            UplinkNas uplinkNas;
            try
            {
                uplinkNas = DecodeUplinkNas(pdu.data(), pdu.size());
            }
            catch (const CodecError &)
            {
                continue;
            }
            if (uplinkNas.mmeUeS1apId.has_value())
            {
                uplink = true;
                continue;
            }
            if (!nas)
            {
                enbUeS1apId = uplinkNas.enbUeS1apId;
                nas = true;
                const std::vector<uint8_t> downlink{0x07, 0x5D, 0x02, 0x00, 0x02, 0xA0, 0x20};
                const auto answer = EncodeDownlinkNasTransport(MmeIdA, enbUeS1apId, downlink);
                mux.handleS1ap(answer.data(), answer.size(), 1);
            }
        }
        sender.sent.clear();

        if (a.downlinkNas.size() > a.responded)
        {
            a.responded = a.downlinkNas.size();
            a.runtime->SubmitNas(std::vector<uint8_t>{0x07, 0x5E, 0x11, 0x22, 0x33});
        }

        if (!ics && nas && uplink && enbUeS1apId != 0)
        {
            InitialContextSetupRequest request;
            request.mmeUeS1apId = MmeIdA;
            request.enbUeS1apId = enbUeS1apId;
            request.ueAmbrUl = request.ueAmbrDl = 100000000;
            ErabToBeSetupItem erab;
            erab.erabId = 5;
            erab.qci = 9;
            erab.transportLayerAddress = {10, 0, 0, 1};
            erab.gtpTeid = {0x11, 0x22, 0x33, 0x44};
            request.erabs.push_back(erab);
            request.encryptionAlgorithms = {0xE0, 0x00};
            request.integrityAlgorithms = {0xE0, 0x00};
            request.securityKey = security::DeriveKenb(a.kasme, 7);
            const auto pdu = EncodeInitialContextSetupRequest(request);
            mux.handleS1ap(pdu.data(), pdu.size(), 1);
            ics = true;
        }

        if (responses == 1)
        {
            // The Initial Context Setup is committed and the DRB runtime exists.
            REQUIRE(mux.bridgeHasAssociation(AssocA));
            REQUIRE(mux.uuDrbCount(AssocA) == 1);

            const auto release = EncodeUeContextReleaseCommand(MmeIdA, enbUeS1apId, "radioNetwork", 20);
            mux.handleS1ap(release.data(), release.size(), 1);

            // The bridge emits the Release Complete synchronously. It is the
            // only successful outcome this turn and it is not a second response
            // invented by the multiplexer.
            size_t completes = 0;
            for (const auto &sent : sender.sent)
                if (ProbeS1apPdu(sent.data(), sent.size()).kind == S1apPdu::Kind::SUCCESSFUL_OUTCOME)
                    completes++;
            CHECK(completes == 1);
            CHECK_FALSE(mux.bridgeHasAssociation(AssocA));
            CHECK(mux.uuDrbCount(AssocA) == 0);
            break;
        }
    }

    REQUIRE(ics);
    REQUIRE(responses == 1);

    // The UE consumes the RRCConnectionRelease and leaves the connection only at
    // Tick, once the bearer that delivered it is off the stack.
    for (int round = 0; round < 100 && a.runtime->State() != RrcState::RRC_IDLE; ++round)
    {
        mux.poll();
        a.runtime->Pump(0);
        a.runtime->Tick();
    }
    CHECK(a.runtime->State() == RrcState::RRC_IDLE);
    CHECK(mux.bridgeAssociationCount() == 0);
}

TEST_CASE("lte/enb-uu/uu-only progress keeps the production drain turning")
{
    // R1B: a Uu frame is user-plane work. The production loop must not treat a
    // turn that dispatched only Uu frames as idle, or DrainUserPlane stops
    // after one 64-frame batch and the socket backlog is left for a later turn.
    uint16_t uuPort = 0;
    {
        auto probe = uu::Socket::BindLoopback(0, nullptr);
        REQUIRE(probe.has_value());
        uuPort = probe->Port();
    }
    EnbConfig config = MakeConfig(uuPort);
    Sender sender;
    EnbMultiplexer multiplexer{config, sender};
    auto client = uu::Socket::BindLoopback(0, nullptr);
    REQUIRE(client.has_value());

    auto keepalive = [&](size_t count) {
        for (size_t i = 0; i < count; ++i)
        {
            uu::Frame frame;
            frame.association = 1;
            frame.direction = uu::Direction::UPLINK;
            frame.channel = uu::LogicalChannel::KEEPALIVE;
            REQUIRE(client->Send(uuPort, frame, nullptr));
        }
    };

    keepalive(1);
    CHECK(multiplexer.poll(0, 0));
    CHECK(multiplexer.uuFramesReceived() == 1);

    keepalive(128);
    CHECK(DrainUserPlane(multiplexer) >= 2);
    CHECK(multiplexer.uuFramesReceived() == 129);
}
