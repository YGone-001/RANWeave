#include <ext/doctest/doctest.h>

#include <memory>
#include <unordered_set>
#include <vector>

#include <asn/rrc/ASN_RRC_DL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_UL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_RRCReject-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReject.h>
#include <asn/rrc/ASN_RRC_RejectWaitTime.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest.h>
#include <lib/asn/utils.hpp>
#include <lib/nas/msg.hpp>
#include <lib/rrc/encode.hpp>
#include <nr/ue/nas/task.hpp>
#include <nr/ue/rls/task.hpp>
#include <nr/ue/rrc/task.hpp>
#include <test/support/fake_clock.hpp>
#include <test/support/nts_driver.hpp>

namespace
{
using namespace nr::ue;

OctetString encodeReject(bool hasWaitTime, int waitSeconds)
{
    auto *pdu = asn::New<ASN_RRC_DL_CCCH_Message>();
    pdu->message.present = ASN_RRC_DL_CCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcReject;
    auto &reject = pdu->message.choice.c1->choice.rrcReject = asn::New<ASN_RRC_RRCReject>();
    reject->criticalExtensions.present = ASN_RRC_RRCReject__criticalExtensions_PR_rrcReject;
    auto &ies = reject->criticalExtensions.choice.rrcReject = asn::New<ASN_RRC_RRCReject_IEs>();
    if (hasWaitTime)
    {
        ies->waitTime = asn::New<ASN_RRC_RejectWaitTime_t>();
        *ies->waitTime = waitSeconds;
    }
    auto out = rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
    return out;
}

class UeRrcFixture
{
    FakeClock clock;
    LogBase log{""};
    UeConfig config{};
    TaskBase base{};
    std::unique_ptr<UeRlsTask> rls;
    std::unique_ptr<NasTask> nas;
    std::unique_ptr<UeRrcTask> rrc;

    static constexpr int kCell = 5;

  public:
    UeRrcFixture()
    {
        config.supi = Supi::Parse("imsi-286010000000001");
        config.hplmn.mcc = 286;
        config.hplmn.mnc = 1;
        config.hplmn.isLongMnc = false;
        config.protectionScheme = 0;
        config.homeNetworkPublicKeyId = 1;
        config.routingIndicator = "0000";
        config.key = OctetString::FromHex("465B5CE8B199B49FAA5F0A2EE238A6BC");
        config.opC = OctetString::FromHex("E8ED289DEBA952E4283B54E88E6183CA");
        config.opType = OpType::OP;
        config.amf = OctetString::FromHex("8000");
        config.prefixLogger = false;
        base.config = &config;
        base.logBase = &log;
        rls = std::make_unique<UeRlsTask>(&base);
        nas = std::make_unique<NasTask>(&base);
        rrc = std::make_unique<UeRrcTask>(&base);
        base.rlsTask = rls.get();
        base.nasTask = nas.get();
        base.rrcTask = rrc.get();
    }
    ~UeRrcFixture()
    {
        NtsTaskDriver::quit(*rrc);
        NtsTaskDriver::quit(*nas);
        NtsTaskDriver::quit(*rls);
    }

    UeRrcTask &task() { return *rrc; }
    FakeClock &time() { return clock; }

    void activateCell()
    {
        Plmn plmn = config.hplmn;
        ActiveCellInfo cell{};
        cell.cellId = kCell;
        cell.category = ECellCategory::SUITABLE_CELL;
        cell.plmn = plmn;
        cell.tac = 1;
        base.shCtx.availablePlmns.set(std::unordered_set<Plmn>{plmn});
        base.shCtx.selectedPlmn.set(plmn);
        base.shCtx.currentCell.set(cell);

        auto signal = std::make_unique<NmUeRlsToRrc>(NmUeRlsToRrc::SIGNAL_CHANGED);
        signal->cellId = kCell;
        signal->dbm = -70;
        REQUIRE(rrc->push(std::move(signal)));
        REQUIRE(NtsTaskDriver::runOnce(*rrc));
        drainNas();
    }

    bool step() { return NtsTaskDriver::runOnce(*rrc); }

    void sendUplinkNas(uint32_t pduId = 1, OctetString nas = OctetString::FromHex("7e004101"))
    {
        auto msg = std::make_unique<NmUeNasToRrc>(NmUeNasToRrc::UPLINK_NAS_DELIVERY);
        msg->pduId = pduId;
        msg->nasPdu = std::move(nas);
        REQUIRE(rrc->push(std::move(msg)));
    }

    void deliverReject(bool hasWaitTime, int waitSeconds = 5)
    {
        auto msg = std::make_unique<NmUeRlsToRrc>(NmUeRlsToRrc::DOWNLINK_RRC_DELIVERY);
        msg->cellId = kCell;
        msg->channel = rrc::RrcChannel::DL_CCCH;
        msg->pdu = encodeReject(hasWaitTime, waitSeconds);
        REQUIRE(rrc->push(std::move(msg)));
    }

    void localRelease()
    {
        auto msg = std::make_unique<NmUeNasToRrc>(NmUeNasToRrc::LOCAL_RELEASE_CONNECTION);
        msg->treatBarred = false;
        REQUIRE(rrc->push(std::move(msg)));
    }

    std::vector<std::unique_ptr<NmUeRrcToRls>> takeRls()
    {
        std::vector<std::unique_ptr<NmUeRrcToRls>> out;
        while (auto msg = NtsTaskDriver::take(*rls))
        {
            if (msg->msgType != NtsMessageType::UE_RRC_TO_RLS)
                continue;
            out.push_back(std::unique_ptr<NmUeRrcToRls>(dynamic_cast<NmUeRrcToRls *>(msg.release())));
        }
        return out;
    }

    std::vector<std::unique_ptr<NmUeRrcToNas>> takeNas()
    {
        std::vector<std::unique_ptr<NmUeRrcToNas>> out;
        while (auto msg = NtsTaskDriver::take(*nas))
        {
            if (msg->msgType != NtsMessageType::UE_RRC_TO_NAS)
                continue;
            out.push_back(std::unique_ptr<NmUeRrcToNas>(dynamic_cast<NmUeRrcToNas *>(msg.release())));
        }
        return out;
    }

    void drainNas()
    {
        while (NtsTaskDriver::take(*nas) != nullptr)
        {
        }
    }

    void drainRls()
    {
        while (NtsTaskDriver::take(*rls) != nullptr)
        {
        }
    }
};

int expectSetupRequest(const NmUeRrcToRls &msg)
{
    REQUIRE(msg.present == NmUeRrcToRls::RRC_PDU_DELIVERY);
    CHECK(msg.channel == rrc::RrcChannel::UL_CCCH);
    auto *pdu = rrc::encode::Decode<ASN_RRC_UL_CCCH_Message>(asn_DEF_ASN_RRC_UL_CCCH_Message, msg.pdu);
    REQUIRE(pdu != nullptr);
    REQUIRE(pdu->message.present == ASN_RRC_UL_CCCH_MessageType_PR_c1);
    REQUIRE(pdu->message.choice.c1->present == ASN_RRC_UL_CCCH_MessageType__c1_PR_rrcSetupRequest);
    const int cause = pdu->message.choice.c1->choice.rrcSetupRequest->rrcSetupRequest.establishmentCause;
    asn::Free(asn_DEF_ASN_RRC_UL_CCCH_Message, pdu);
    return cause;
}

} // namespace

TEST_CASE("nr/ue/rrc: T302 rejects block establishment, expires after waitTime, upper retry then succeeds")
{
    UeRrcFixture f;
    f.activateCell();

    // Initial NAS delivery sends one real UL-CCCH RRCSetupRequest.
    f.sendUplinkNas(1);
    REQUIRE(f.step());
    auto rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    expectSetupRequest(*rls[0]);

    // Network rejects with explicit waitTime=5; NAS is notified once and T302 arms with the parsed value.
    f.deliverReject(true, 5);
    REQUIRE(f.step());
    auto nas = f.takeNas();
    REQUIRE(nas.size() == 1);
    CHECK(nas[0]->present == NmUeRrcToNas::RRC_ESTABLISHMENT_FAILURE);
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 5);
    CHECK(f.takeRls().empty());

    // A second NAS delivery while T302 runs cannot bypass the wait gate, and does not fabricate a retry/failure.
    f.sendUplinkNas(2);
    REQUIRE(f.step());
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 5);
    CHECK(f.takeRls().empty());
    CHECK(f.takeNas().empty());

    // Just before 5 s the gate is still closed and still emits no RRCSetupRequest.
    f.time().advance(4999);
    f.sendUplinkNas(3);
    REQUIRE(f.step());
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.takeRls().empty());

    // Strictly past +5 s the real timer fires; T302 expires without any forced retry.
    f.time().advance(2);
    REQUIRE(f.step());
    CHECK_FALSE(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 0);
    CHECK(f.takeRls().empty());
    CHECK(f.takeNas().empty());

    // The next NAS retry after eligibility succeeds through the normal RRCSetupRequest path.
    f.sendUplinkNas(4);
    REQUIRE(f.step());
    rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    expectSetupRequest(*rls[0]);
}

TEST_CASE("nr/ue/rrc: T302 parses a non-default waitTime and stale old timer cannot shorten a later arm")
{
    UeRrcFixture f;
    f.activateCell();

    // Non-default waitTime=3 proves the value comes from decoded RRCReject, not a constant/5-second fallback.
    f.sendUplinkNas(1);
    REQUIRE(f.step());
    REQUIRE(f.takeRls().size() == 1);
    f.deliverReject(true, 3);
    REQUIRE(f.step());
    f.drainNas();
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 3);
    REQUIRE(f.step() == false);

    // At +2000 ms re-arm T302 for 5 s (e.g. another reject). The old 3 s timer is due at +3001 ms and must be ignored
    // as stale; it must not clear the new 5 s wait.
    f.time().advance(2000);
    f.deliverReject(true, 5);
    REQUIRE(f.step());
    f.drainNas();
    CHECK(f.task().t302RemainingSeconds() == 5);

    f.time().advance(1001); // old timer's end is now strictly in the past; new timer still has ~4 s
    REQUIRE(f.step());
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 4);
    CHECK(f.takeRls().empty());

    // A NAS delivery while the stale timer has been ignored remains blocked.
    f.sendUplinkNas(2);
    REQUIRE(f.step());
    CHECK(f.takeRls().empty());
    CHECK(f.task().isAccessBarredByT302());

    // The current 5 s T302 is anchored at +2000 ms, expires at +7000 ms. Advance to strictly past +7000 ms.
    f.time().advance(3999); // at +7000 ms, timer end is equal, not strictly expired
    REQUIRE(f.step() == false);
    CHECK(f.task().isAccessBarredByT302());
    f.time().advance(1); // +7001 ms > timer end
    REQUIRE(f.step());
    CHECK_FALSE(f.task().isAccessBarredByT302());
    CHECK(f.takeRls().empty());

    f.sendUplinkNas(3);
    REQUIRE(f.step());
    auto rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    expectSetupRequest(*rls[0]);
}

TEST_CASE("nr/ue/rrc: RRCReject without waitTime remains compatible and allows immediate normal retry")
{
    UeRrcFixture f;
    f.activateCell();
    f.sendUplinkNas(1);
    REQUIRE(f.step());
    REQUIRE(f.takeRls().size() == 1);

    f.deliverReject(false);
    REQUIRE(f.step());
    auto nas = f.takeNas();
    REQUIRE(nas.size() == 1);
    CHECK(nas[0]->present == NmUeRrcToNas::RRC_ESTABLISHMENT_FAILURE);
    CHECK_FALSE(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 0);
    REQUIRE(f.step() == false); // no timer was armed

    // Upper layer may retry immediately with no T302 delay.
    f.sendUplinkNas(2);
    REQUIRE(f.step());
    auto rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    expectSetupRequest(*rls[0]);
}

TEST_CASE("nr/ue/rrc: T302 teardown/local release stops access gate and bounded cleanup ignores stale expiry")
{
    UeRrcFixture f;
    f.activateCell();
    f.sendUplinkNas(1);
    REQUIRE(f.step());
    REQUIRE(f.takeRls().size() == 1);
    f.deliverReject(true, 5);
    REQUIRE(f.step());
    f.drainNas();
    CHECK(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 5);

    f.localRelease();
    REQUIRE(f.step());
    CHECK_FALSE(f.task().isAccessBarredByT302());
    CHECK(f.task().t302RemainingSeconds() == 0);
    auto rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    CHECK(rls[0]->present == NmUeRrcToRls::RESET_STI);
    auto nas = f.takeNas();
    REQUIRE(nas.size() == 1);
    CHECK(nas[0]->present == NmUeRrcToNas::RRC_CONNECTION_RELEASE);

    // The old 5 s timer entry fires later; since T302 is stopped, it is ignored without state change or new output.
    f.time().advance(5001);
    REQUIRE(f.step());
    CHECK_FALSE(f.task().isAccessBarredByT302());
    CHECK(f.takeRls().empty());
    CHECK(f.takeNas().empty());

    // Local release leaves the UE able to start a fresh normal establishment.
    f.sendUplinkNas(2);
    REQUIRE(f.step());
    rls = f.takeRls();
    REQUIRE(rls.size() == 1);
    expectSetupRequest(*rls[0]);
}
