#include <ext/doctest/doctest.h>

#include <memory>
#include <vector>

#include <asn/rrc/ASN_RRC_DL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_DL-DCCH-Message.h>
#include <asn/rrc/ASN_RRC_UL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_UL-DCCH-Message.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest.h>
#include <asn/rrc/ASN_RRC_RRCSetup.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete.h>
#include <asn/rrc/ASN_RRC_RRCReject-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReject.h>
#include <asn/rrc/ASN_RRC_RRCRelease.h>
#include <lib/asn/utils.hpp>
#include <lib/rls/bearer_frame.hpp>
#include <lib/rrc/encode.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <nr/gnb/rls/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <test/support/nts_driver.hpp>

namespace
{
using namespace nr::gnb;

OctetString encodeUlCcch(ASN_RRC_UL_CCCH_Message *pdu)
{
    auto out = rrc::encode::EncodeS(asn_DEF_ASN_RRC_UL_CCCH_Message, pdu);
    asn::Free(asn_DEF_ASN_RRC_UL_CCCH_Message, pdu);
    return out;
}

OctetString encodeUlDcch(ASN_RRC_UL_DCCH_Message *pdu)
{
    auto out = rrc::encode::EncodeS(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu);
    asn::Free(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu);
    return out;
}

ASN_RRC_UL_CCCH_Message *makeSetupRequest(long cause, uint64_t randomValue)
{
    auto *pdu = asn::New<ASN_RRC_UL_CCCH_Message>();
    pdu->message.present = ASN_RRC_UL_CCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_UL_CCCH_MessageType__c1_PR_rrcSetupRequest;
    auto &r = pdu->message.choice.c1->choice.rrcSetupRequest = asn::New<ASN_RRC_RRCSetupRequest>();
    r->rrcSetupRequest.ue_Identity.present = ASN_RRC_InitialUE_Identity_PR_randomValue;
    asn::SetBitStringLong<39>(static_cast<int64_t>(randomValue), r->rrcSetupRequest.ue_Identity.choice.randomValue);
    r->rrcSetupRequest.establishmentCause = cause;
    asn::SetSpareBits<1>(r->rrcSetupRequest.spare);
    return pdu;
}

ASN_RRC_UL_DCCH_Message *makeSetupComplete(int tid, const OctetString &nas)
{
    auto *pdu = asn::New<ASN_RRC_UL_DCCH_Message>();
    pdu->message.present = ASN_RRC_UL_DCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_rrcSetupComplete;
    auto &sc = pdu->message.choice.c1->choice.rrcSetupComplete = asn::New<ASN_RRC_RRCSetupComplete>();
    sc->rrc_TransactionIdentifier = tid;
    sc->criticalExtensions.present = ASN_RRC_RRCSetupComplete__criticalExtensions_PR_rrcSetupComplete;
    auto &ies = sc->criticalExtensions.choice.rrcSetupComplete = asn::New<ASN_RRC_RRCSetupComplete_IEs>();
    ies->selectedPLMN_Identity = 1;
    asn::SetOctetString(ies->dedicatedNAS_Message, nas);
    return pdu;
}

struct RrcOut
{
    int ueId{};
    rrc::RrcChannel channel{};
    OctetString pdu{};
};

class RrcFixture
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    GnbRlsTask radio{&base};
    GnbRrcTask rrc{&base};
    NgapTask ngap{&base};

  public:
    explicit RrcFixture(bool bearerAware)
    {
        config.linkIp = "127.0.0.1";
        config.plmn.mcc = 1;
        config.plmn.mnc = 1;
        config.plmn.isLongMnc = false;
        config.nci = 0x1234;
        config.gnbIdLength = 22;
        config.tac = 1;
        config.name = "test-gnb";
        config.pagingDrx = EPagingDrx::V128;
        config.rlsBearerAware = bearerAware;
        base.rlsTask = &radio;
        base.rrcTask = &rrc;
        base.ngapTask = &ngap;
    }
    ~RrcFixture()
    {
        NtsTaskDriver::quit(rrc);
        NtsTaskDriver::quit(radio);
        NtsTaskDriver::quit(ngap);
    }

    bool step() { return NtsTaskDriver::runOnce(rrc); }
    bool rrcPush(std::unique_ptr<NtsMessage> msg) { return rrc.push(std::move(msg)); }
    void sendUplink(int ueId, rrc::RrcChannel channel, const OctetString &pdu)
    {
        auto m = std::make_unique<NmGnbRlsToRrc>(NmGnbRlsToRrc::UPLINK_RRC);
        m->ueId = ueId;
        m->rrcChannel = channel;
        m->data = pdu.copy();
        REQUIRE(rrc.push(std::move(m)));
    }
    void sendRequest(int ueId, long cause, uint64_t random = 0x123456789ULL)
    {
        sendUplink(ueId, rrc::RrcChannel::UL_CCCH, encodeUlCcch(makeSetupRequest(cause, random)));
    }
    void sendRequestBearer(int ueId, long cause, uint64_t epoch, uint64_t random = 0x123456789ULL)
    {
        rls::BearerFrame frame{rls::BearerDirection::Uplink, rls::SignallingBearer::Srb0, epoch,
                               encodeUlCcch(makeSetupRequest(cause, random))};
        sendUplink(ueId, rrc::RrcChannel::SIMULATED_BEARER, rls::EncodeBearerFrame(frame));
    }
    void applyPolicy(uint64_t revision, bool enforce, EOverloadAction action,
                     EOverloadPolicyReason reason = EOverloadPolicyReason::SINGLE_READY_SUPPORTED,
                     int owner = 100, int generation = 1)
    {
        auto m = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AMF_OVERLOAD_POLICY);
        m->overloadPolicy.revision = revision;
        m->overloadPolicy.enforce = enforce;
        m->overloadPolicy.action = action;
        m->overloadPolicy.reason = reason;
        m->overloadPolicy.ownerAmfId = owner;
        m->overloadPolicy.generation = generation;
        REQUIRE(rrc.push(std::move(m)));
    }
    void radioPowerOn()
    {
        auto m = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::RADIO_POWER_ON);
        REQUIRE(rrc.push(std::move(m)));
    }
    std::vector<RrcOut> takeRadio()
    {
        std::vector<RrcOut> out;
        while (auto m = NtsTaskDriver::take(radio))
        {
            if (m->msgType != NtsMessageType::GNB_RRC_TO_RLS)
                continue;
            auto &w = dynamic_cast<NmGnbRrcToRls &>(*m);
            out.push_back(RrcOut{w.ueId, w.channel, w.pdu.copy()});
        }
        return out;
    }
    std::vector<std::unique_ptr<NmGnbRrcToNgap>> takeNgap()
    {
        std::vector<std::unique_ptr<NmGnbRrcToNgap>> out;
        while (auto m = NtsTaskDriver::take(ngap))
        {
            if (m->msgType != NtsMessageType::GNB_RRC_TO_NGAP)
                continue;
            out.push_back(std::unique_ptr<NmGnbRrcToNgap>(dynamic_cast<NmGnbRrcToNgap *>(m.release())));
        }
        return out;
    }
    void drainAll()
    {
        takeRadio();
        takeNgap();
    }
};

ASN_RRC_DL_CCCH_Message *decodeDlCcch(const OctetString &pdu)
{
    return rrc::encode::Decode<ASN_RRC_DL_CCCH_Message>(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
}
ASN_RRC_DL_DCCH_Message *decodeDlDcch(const OctetString &pdu)
{
    return rrc::encode::Decode<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu);
}

void expectReject(const OctetString &pdu, bool expectWaitTime, int expectedWait = 5)
{
    auto *decoded = decodeDlCcch(pdu);
    REQUIRE(decoded != nullptr);
    REQUIRE(decoded->message.present == ASN_RRC_DL_CCCH_MessageType_PR_c1);
    REQUIRE(decoded->message.choice.c1->present == ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcReject);
    const auto &reject = decoded->message.choice.c1->choice.rrcReject;
    REQUIRE(reject->criticalExtensions.present == ASN_RRC_RRCReject__criticalExtensions_PR_rrcReject);
    REQUIRE(reject->criticalExtensions.choice.rrcReject != nullptr);
    if (expectWaitTime)
    {
        REQUIRE(reject->criticalExtensions.choice.rrcReject->waitTime != nullptr);
        CHECK(*reject->criticalExtensions.choice.rrcReject->waitTime == expectedWait);
    }
    else
    {
        CHECK(reject->criticalExtensions.choice.rrcReject->waitTime == nullptr);
    }
    asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, decoded);
}

int expectSetup(const OctetString &pdu)
{
    auto *decoded = decodeDlCcch(pdu);
    REQUIRE(decoded != nullptr);
    REQUIRE(decoded->message.present == ASN_RRC_DL_CCCH_MessageType_PR_c1);
    REQUIRE(decoded->message.choice.c1->present == ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcSetup);
    REQUIRE(decoded->message.choice.c1->choice.rrcSetup->criticalExtensions.present ==
            ASN_RRC_RRCSetup__criticalExtensions_PR_rrcSetup);
    int tid = decoded->message.choice.c1->choice.rrcSetup->rrc_TransactionIdentifier;
    asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, decoded);
    return tid;
}

} // namespace

TEST_CASE("nr/gnb/rrc: overload early reject honours release cause waitTime and leaves no context")
{
    RrcFixture f(false);
    // Real policy snapshot consumption through the RRC task FIFO.
    f.applyPolicy(1, true, EOverloadAction::REJECT_SIGNALLING);
    REQUIRE(f.step());

    const int ue = 5;
    f.sendRequest(ue, ASN_RRC_EstablishmentCause_mo_Signalling);
    REQUIRE(f.step());
    auto radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].ueId == ue);
    CHECK(radio[0].channel == rrc::RrcChannel::DL_CCCH);
    expectReject(radio[0].pdu, true, kOverloadRejectWaitTimeSeconds);
    CHECK(f.takeNgap().empty()); // no RRC UE context / no Initial NAS delivery

    // The same UE can retry immediately at the RRC component boundary with an allowed emergency cause; no discarded
    // "context already exists" state from the rejected request.
    f.sendRequest(ue, ASN_RRC_EstablishmentCause_emergency);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].channel == rrc::RrcChannel::DL_CCCH);
    expectSetup(radio[0].pdu);
    CHECK(f.takeNgap().empty());

    // Stale snapshot revision is ignored: rev2 (reject signalling) remains active when an older rev1 non-enforcing
    // snapshot arrives. Use a fresh UE so the first setup context does not interfere.
    f.applyPolicy(2, true, EOverloadAction::REJECT_SIGNALLING);
    REQUIRE(f.step());
    f.applyPolicy(1, false, EOverloadAction::UNSPECIFIED_OVERLOAD, EOverloadPolicyReason::NONE);
    REQUIRE(f.step());
    f.sendRequest(6, ASN_RRC_EstablishmentCause_mo_Signalling);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    expectReject(radio[0].pdu, true, kOverloadRejectWaitTimeSeconds);

    // Current rev3 replacement (reject non-emergency MO data) allows mo_Signalling setup.
    f.applyPolicy(3, true, EOverloadAction::REJECT_NON_EMERGENCY_MO_DATA);
    REQUIRE(f.step());
    f.sendRequest(7, ASN_RRC_EstablishmentCause_mo_Signalling);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    expectSetup(radio[0].pdu);

    // A newer non-enforcing snapshot reopens admission for a cause that the previous policy rejected.
    f.applyPolicy(4, false, EOverloadAction::UNSPECIFIED_OVERLOAD, EOverloadPolicyReason::NONE);
    REQUIRE(f.step());
    f.sendRequest(8, ASN_RRC_EstablishmentCause_mo_Data);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    expectSetup(radio[0].pdu);
}

TEST_CASE("nr/gnb/rrc: overload decision is linearized in the RRC FIFO with no queued retroactive reject")
{
    // Request before Start: the request sees the old state and is answered with RRCSetup; the later policy does not
    // retroactively reject it.
    {
        RrcFixture f(false);
        f.sendRequest(1, ASN_RRC_EstablishmentCause_mo_Signalling);
        f.applyPolicy(1, true, EOverloadAction::REJECT_SIGNALLING);
        REQUIRE(f.step());
        auto radio = f.takeRadio();
        REQUIRE(radio.size() == 1);
        expectSetup(radio[0].pdu);
        REQUIRE(f.step());
        // Next request after the policy is active is rejected.
        f.sendRequest(2, ASN_RRC_EstablishmentCause_mo_Signalling);
        REQUIRE(f.step());
        radio = f.takeRadio();
        REQUIRE(radio.size() == 1);
        expectReject(radio[0].pdu, true, kOverloadRejectWaitTimeSeconds);
    }

    // Request before Stop while Start is active: the queued request is rejected; the later Stop only affects the next
    // request.
    {
        RrcFixture f(false);
        f.applyPolicy(1, true, EOverloadAction::REJECT_SIGNALLING);
        REQUIRE(f.step());
        f.sendRequest(3, ASN_RRC_EstablishmentCause_mo_Signalling);
        f.applyPolicy(2, false, EOverloadAction::UNSPECIFIED_OVERLOAD, EOverloadPolicyReason::NONE);
        REQUIRE(f.step());
        auto radio = f.takeRadio();
        REQUIRE(radio.size() == 1);
        expectReject(radio[0].pdu, true, kOverloadRejectWaitTimeSeconds);
        REQUIRE(f.step());
        f.sendRequest(4, ASN_RRC_EstablishmentCause_mo_Signalling);
        REQUIRE(f.step());
        radio = f.takeRadio();
        REQUIRE(radio.size() == 1);
        expectSetup(radio[0].pdu);
    }
}

TEST_CASE("nr/gnb/rrc: overload cell barring retains no-waitTime reject and SRB0 bearer reject stays phase correct")
{
    RrcFixture f(true);
    // Default cell state is barred; policy is active but cell barring must keep its exact legacy no-waitTime reject.
    f.applyPolicy(1, true, EOverloadAction::REJECT_SIGNALLING);
    REQUIRE(f.step());

    f.sendRequestBearer(5, ASN_RRC_EstablishmentCause_mo_Signalling, 11);
    REQUIRE(f.step());
    auto radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].ueId == 5);
    CHECK(radio[0].channel == rrc::RrcChannel::SIMULATED_BEARER);
    auto frame = rls::DecodeBearerFrame(radio[0].pdu);
    REQUIRE(frame);
    CHECK(frame->direction == rls::BearerDirection::Downlink);
    CHECK(frame->bearer == rls::SignallingBearer::Srb0);
    CHECK(frame->epoch == 11);
    expectReject(frame->pdu, false);
    CHECK(f.takeNgap().empty());

    // Unbar the cell; the still-active overload policy then rejects through SRB0 with waitTime=5 and no UE/SRB1.
    f.radioPowerOn();
    REQUIRE(f.step());
    f.takeRadio(); // BCCH broadcast
    f.sendRequestBearer(5, ASN_RRC_EstablishmentCause_mo_Signalling, 12);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].channel == rrc::RrcChannel::SIMULATED_BEARER);
    frame = rls::DecodeBearerFrame(radio[0].pdu);
    REQUIRE(frame);
    CHECK(frame->direction == rls::BearerDirection::Downlink);
    CHECK(frame->bearer == rls::SignallingBearer::Srb0);
    CHECK(frame->epoch == 12);
    expectReject(frame->pdu, true, kOverloadRejectWaitTimeSeconds);
    CHECK(f.takeNgap().empty());

    // Stop clears the policy: a new SRB0 epoch succeeds with a real SRB0 RRCSetup (no dangling UE/SRB1 state).
    f.applyPolicy(2, false, EOverloadAction::UNSPECIFIED_OVERLOAD, EOverloadPolicyReason::NONE);
    REQUIRE(f.step());
    f.sendRequestBearer(5, ASN_RRC_EstablishmentCause_mo_Signalling, 13);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].channel == rrc::RrcChannel::SIMULATED_BEARER);
    frame = rls::DecodeBearerFrame(radio[0].pdu);
    REQUIRE(frame);
    CHECK(frame->direction == rls::BearerDirection::Downlink);
    CHECK(frame->bearer == rls::SignallingBearer::Srb0);
    CHECK(frame->epoch == 13);
    expectSetup(frame->pdu);
}

TEST_CASE("nr/gnb/rrc: overload pre-InitialUEMessage cleanup is a DL-DCCH release with clean retry")
{
    RrcFixture f(false);
    const int ue = 9;
    f.sendRequest(ue, ASN_RRC_EstablishmentCause_mo_Signalling);
    REQUIRE(f.step());
    auto radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].channel == rrc::RrcChannel::DL_CCCH);
    const int tid = expectSetup(radio[0].pdu);

    // Complete RRC setup with real UI-DCCH SetupComplete carrying NAS, then the NGAP boundary asks for AN_RELEASE
    // after SetupComplete (the pre-InitialUEMessage rejection race from OVERLOAD-04).
    const OctetString nas = OctetString::FromHex("7e004101");
    f.sendUplink(ue, rrc::RrcChannel::UL_DCCH, encodeUlDcch(makeSetupComplete(tid, nas)));
    REQUIRE(f.step());
    auto ngapMessages = f.takeNgap();
    REQUIRE(ngapMessages.size() == 1);
    CHECK(ngapMessages[0]->present == NmGnbRrcToNgap::INITIAL_NAS_DELIVERY);
    CHECK(ngapMessages[0]->ueId == ue);
    CHECK(ngapMessages[0]->pdu.toHexString() == nas.toHexString());
    CHECK(f.takeRadio().empty());

    auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
    release->ueId = ue;
    release->radioEpoch = 0;
    release->transaction = 0;
    REQUIRE(f.rrcPush(std::move(release)));
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].ueId == ue);
    CHECK(radio[0].channel == rrc::RrcChannel::DL_DCCH); // phase-correct release, never a retroactive DL-CCCH reject
    auto *dcch = decodeDlDcch(radio[0].pdu);
    REQUIRE(dcch != nullptr);
    REQUIRE(dcch->message.present == ASN_RRC_DL_DCCH_MessageType_PR_c1);
    REQUIRE(dcch->message.choice.c1->present == ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcRelease);
    asn::Free(asn_DEF_ASN_RRC_DL_DCCH_Message, dcch);
    CHECK(f.takeNgap().empty()); // transaction=0 cleanup is silent

    // Context and SRB1 were closed: the same UE ID can immediately establish again.
    f.sendRequest(ue, ASN_RRC_EstablishmentCause_mo_Signalling);
    REQUIRE(f.step());
    radio = f.takeRadio();
    REQUIRE(radio.size() == 1);
    CHECK(radio[0].channel == rrc::RrcChannel::DL_CCCH);
    expectSetup(radio[0].pdu);
}
