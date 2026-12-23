#include <ext/doctest/doctest.h>

#include <memory>
#include <unordered_map>
#include <unistd.h>

#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_NGSetupFailure.h>
#include <asn/ngap/ASN_NGAP_NGSetupResponse.h>
#include <asn/ngap/ASN_NGAP_ProcedureCode.h>
#include <asn/ngap/ASN_NGAP_SuccessfulOutcome.h>
#include <lib/asn/utils.hpp>
#include <nr/gnb/app/task.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/ngap/encode.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <nr/gnb/sctp/task.hpp>
#include <test/support/nts_driver.hpp>
#include <test/support/fake_clock.hpp>
#include <nr/gnb/nts.hpp>
#include <utils/logger.hpp>

namespace nr::gnb
{

// Narrow test-only probe: grants the test access to the private context registry and lookup helpers so identity
// ownership and idempotent deletion can be verified deterministically without building ASN.1 PDUs. It exposes no
// production API and never bypasses the resolver that the message path uses.
struct NgapContextProbe
{
    static void addUe(NgapTask &task, int ctxId, int64_t ran, int64_t amf, int assoc, uint64_t epoch = 1)
    {
        auto *ue = new NgapUeContext(ctxId);
        ue->ranUeNgapId = ran;
        ue->amfUeNgapId = amf;
        ue->associatedAmfId = assoc;
        ue->radioEpoch = epoch;
        task.m_ueCtx[ctxId] = ue;
    }
    static void addAmf(NgapTask &task, int amfId) { task.m_amfCtx[amfId] = new NgapAmfContext(); }
    static size_t ueCount(NgapTask &task) { return task.m_ueCtx.size(); }
    static size_t amfCount(NgapTask &task) { return task.m_amfCtx.size(); }
    static NgapUeContext *pair(NgapTask &task, int amf, const NgapIdPair &id) { return task.findUeByNgapIdPair(amf, id); }
    static NgapUeContext *byAmf(NgapTask &task, int amf, int64_t id) { return task.findUeByAmfId(amf, id); }
    static NgapUeContext *byId(NgapTask &task, int id) { return task.findUeContext(id); }
    static void delUe(NgapTask &task, int id) { task.deleteUeContext(id); }
    static void delAmf(NgapTask &task, int id) { task.deleteAmfContext(id); }
    static NgapAmfContext *addAmfId(NgapTask &task, int amfId)
    {
        auto *ctx = new NgapAmfContext();
        ctx->ctxId = amfId;
        task.m_amfCtx[amfId] = ctx;
        return ctx;
    }
    static void fireSetupTimeout(NgapTask &task, int amfId) { task.onSetupTimeout(amfId); }
    static void fireReconnectTimer(NgapTask &task, int amfId) { task.onReconnectTimer(amfId); }
    static void schedule(NgapTask &task, int amfId) { task.scheduleReconnect(amfId); }
    // Exercise the real Setup send path (builds/sends the NG Setup Request and arms the unique Setup deadline).
    static void sendSetup(NgapTask &task, int amfId) { task.sendNgSetupRequest(amfId); }
    // Arm a timer of an explicit generation through the production arm helper (so a test can construct a stale arm and
    // then let the real timer queue + dispatch deliver it).
    static int armSetup(NgapTask &task, int amfId, int generation, int64_t delayMs)
    {
        return task.armAmfTimer(NgapTask::AmfTimerArm::Kind::SetupDeadline, amfId, generation, delayMs);
    }
    static int armReconnect(NgapTask &task, int amfId, int generation, int64_t delayMs)
    {
        return task.armAmfTimer(NgapTask::AmfTimerArm::Kind::Reconnect, amfId, generation, delayMs);
    }
    static size_t timerArmCount(NgapTask &task) { return task.m_amfTimers.size(); }
    // Deliver a decoded NG Setup outcome through the production handler (the message is empty; only the state carries).
    static void deliverResponse(NgapTask &task, int amfId)
    {
        ASN_NGAP_NGSetupResponse msg{};
        task.receiveNgSetupResponse(amfId, &msg);
    }
    static void deliverFailure(NgapTask &task, int amfId)
    {
        ASN_NGAP_NGSetupFailure msg{};
        task.receiveNgSetupFailure(amfId, &msg);
    }
    // Set an AMF UE NGAP ID / radio epoch / uplink stream on a UE prepared with addUe.
    static void setUe(NgapTask &task, int ctxId, int64_t amf, uint64_t epoch, int uplinkStream)
    {
        auto *ue = task.findUeContext(ctxId);
        if (ue)
        {
            ue->amfUeNgapId = amf;
            ue->radioEpoch = epoch;
            ue->uplinkStream = uplinkStream;
        }
    }
    static void beginRelease(NgapTask &task, int ueId) { task.beginContextRelease(task.findUeContext(ueId)); }
    static uint64_t pendingToken(NgapTask &task, int ueId)
    {
        const auto it = task.m_pendingRelease.find(ueId);
        return it == task.m_pendingRelease.end() ? 0 : it->second.token;
    }
    static size_t pendingCount(NgapTask &task) { return task.m_pendingRelease.size(); }
    // Seed/observe a genuine pending data transaction so the release cancellation and late-result isolation can be
    // asserted deterministically on the real NgapTask dispatch (not by wall-clock time or log strings).
    static void seedPendingData(NgapTask &task, int ueId, uint64_t token, uint64_t epoch)
    {
        NgapTask::PendingData pd;
        pd.token = token;
        pd.epoch = epoch;
        task.m_pendingData[ueId] = std::move(pd);
    }
    static bool hasPendingData(NgapTask &task, int ueId) { return task.m_pendingData.count(ueId) != 0; }

    static void seedPendingGtpSetup(NgapTask &task, int ueId, uint64_t token, const bearer::Binding &binding,
                                    std::unique_ptr<PduSessionResource> resource)
    {
        seedPendingData(task, ueId, token, binding.epoch);
        auto &pending = task.m_pendingData.at(ueId);
        pending.additions.push_back({binding.map.session, std::move(resource), OctetString::FromHex("00"), binding});
    }

    static bool isAwaitingGtp(NgapTask &task, int ueId)
    {
        const auto it = task.m_pendingData.find(ueId);
        return it != task.m_pendingData.end() && it->second.awaitingGtp;
    }

    static bool hasSession(NgapTask &task, int ueId, int psi)
    {
        const auto *ue = task.findUeContext(ueId);
        return ue && (ue->pduSessions.count(psi) || ue->qosSessions.count(psi));
    }
};

} // namespace nr::gnb

namespace
{
using namespace nr::gnb;

NgapIdPair ranOnly(int64_t ran) { return NgapIdPair{std::nullopt, ran}; }
NgapIdPair amfOnly(int64_t amf) { return NgapIdPair{amf, std::nullopt}; }
NgapIdPair both(int64_t amf, int64_t ran) { return NgapIdPair{amf, ran}; }
} // namespace

TEST_CASE("nr/gnb/ngap: AMF association scopes RAN and AMF UE NGAP identity")
{
    // UE 1 lives on AMF association 100 (RAN 10, AMF 20); UE 2 on association 200 (RAN 30, AMF 40).
    NgapUeContext ue1(1);
    ue1.ranUeNgapId = 10;
    ue1.amfUeNgapId = 20;
    ue1.associatedAmfId = 100;
    NgapUeContext ue2(2);
    ue2.ranUeNgapId = 30;
    ue2.amfUeNgapId = 40;
    ue2.associatedAmfId = 200;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &ue1}, {2, &ue2}};

    // (1) correct AMF + correct RAN id (RAN-only message)
    CHECK(resolveUe(100, ranOnly(10), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, ranOnly(10), ctx).ue == &ue1);
    // (2) correct AMF + correct AMF id (AMF-only message)
    CHECK(resolveUe(100, amfOnly(20), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(20), ctx).ue == &ue1);
    // (3) correct AMF + matching pair
    CHECK(resolveUe(100, both(20, 10), ctx).status == UeLookupStatus::Found);
    // (4) wrong AMF with a correct RAN id
    CHECK(resolveUe(200, ranOnly(10), ctx).status == UeLookupStatus::WrongAssociation);
    // (5) wrong AMF with a correct AMF UE NGAP id (scoped: not visible to the other association)
    CHECK(resolveUe(200, amfOnly(20), ctx).status == UeLookupStatus::UnknownAmfId);
    // (6) wrong AMF with an otherwise matching pair
    CHECK(resolveUe(200, both(20, 10), ctx).status == UeLookupStatus::WrongAssociation);
    // (7) correct AMF with a mismatched pair (RAN matches, AMF id does not)
    CHECK(resolveUe(100, both(99, 10), ctx).status == UeLookupStatus::AmfIdMismatch);
    // (8) unknown RAN id
    CHECK(resolveUe(100, ranOnly(999), ctx).status == UeLookupStatus::UnknownRanId);
    // (9) unknown AMF id
    CHECK(resolveUe(100, amfOnly(999), ctx).status == UeLookupStatus::UnknownAmfId);
    // (10) empty pair
    CHECK(resolveUe(100, NgapIdPair{}, ctx).status == UeLookupStatus::EmptyIdPair);
    // rejected resolutions never hand back a context (no mutation, no cross-UE operation)
    CHECK(resolveUe(200, ranOnly(10), ctx).ue == nullptr);
    CHECK(resolveUe(200, amfOnly(20), ctx).ue == nullptr);
}

TEST_CASE("nr/gnb/ngap: the same numeric AMF UE NGAP ID is isolated per association")
{
    NgapUeContext a(1);
    a.ranUeNgapId = 10;
    a.amfUeNgapId = 7; // same numeric AMF UE NGAP ID in both associations
    a.associatedAmfId = 100;
    NgapUeContext b(2);
    b.ranUeNgapId = 30;
    b.amfUeNgapId = 7;
    b.associatedAmfId = 200;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &a}, {2, &b}};

    CHECK(resolveUe(100, amfOnly(7), ctx).ue == &a);
    CHECK(resolveUe(200, amfOnly(7), ctx).ue == &b);
    // A third association must not see either UE.
    CHECK(resolveUe(300, amfOnly(7), ctx).status == UeLookupStatus::UnknownAmfId);
}

TEST_CASE("nr/gnb/ngap: AMF UE NGAP ID zero is a valid identifier, -1 is unassigned")
{
    NgapUeContext zeroId(1);
    zeroId.ranUeNgapId = 10;
    zeroId.amfUeNgapId = 0; // valid zero identifier, distinct from the -1 sentinel
    zeroId.associatedAmfId = 100;
    std::unordered_map<int, NgapUeContext *> ctx{{1, &zeroId}};

    CHECK(resolveUe(100, amfOnly(0), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(0), ctx).ue == &zeroId);
    CHECK(resolveUe(100, both(0, 10), ctx).status == UeLookupStatus::Found);
    CHECK(resolveUe(100, amfOnly(-1), ctx).status == UeLookupStatus::UnknownAmfId);
}

TEST_CASE("nr/gnb/ngap: first assignment binds the AMF UE NGAP ID under the matching association")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, -1, 100); // RAN 10, unassigned AMF id, owned by association 100

    auto *ue = NgapContextProbe::pair(ngap, 100, both(55, 10));
    REQUIRE(ue != nullptr);
    CHECK(ue->amfUeNgapId == 55); // bound exactly once, under the matching association

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: scoped AMF lookup accepts zero and rejects a different association")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, 0, 100);
    NgapContextProbe::addUe(ngap, 2, 30, 0, 200);

    CHECK(NgapContextProbe::byAmf(ngap, 100, 0) != nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 200, 0) != nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 100, 0) != NgapContextProbe::byAmf(ngap, 200, 0));
    CHECK(NgapContextProbe::byAmf(ngap, 300, 0) == nullptr);
    CHECK(NgapContextProbe::byAmf(ngap, 100, -1) == nullptr);

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: deleting a UE context is idempotent and never poisons the registry")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addUe(ngap, 1, 10, 0, 100);
    REQUIRE(NgapContextProbe::ueCount(ngap) == 1);

    NgapContextProbe::delUe(ngap, 1);
    CHECK(NgapContextProbe::ueCount(ngap) == 0);
    CHECK(NgapContextProbe::byId(ngap, 1) == nullptr);

    // Deleting an unknown / already-deleted id must not insert a null entry.
    NgapContextProbe::delUe(ngap, 1);
    NgapContextProbe::delUe(ngap, 424242);
    CHECK(NgapContextProbe::ueCount(ngap) == 0);

    // The same internal UE ID can be recreated cleanly after deletion.
    NgapContextProbe::addUe(ngap, 1, 11, 0, 100);
    CHECK(NgapContextProbe::ueCount(ngap) == 1);
    CHECK(NgapContextProbe::byId(ngap, 1) != nullptr);

    NtsTaskDriver::quit(ngap);
}

TEST_CASE("nr/gnb/ngap: deleting an AMF context is idempotent")
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    NgapTask ngap{&base};
    NgapContextProbe::addAmf(ngap, 100);
    REQUIRE(NgapContextProbe::amfCount(ngap) == 1);

    NgapContextProbe::delAmf(ngap, 100);
    CHECK(NgapContextProbe::amfCount(ngap) == 0);
    NgapContextProbe::delAmf(ngap, 100);   // repeated deletion is safe
    NgapContextProbe::delAmf(ngap, 999);   // unknown deletion does not insert
    CHECK(NgapContextProbe::amfCount(ngap) == 0);

    NtsTaskDriver::quit(ngap);
}

namespace
{
using namespace nr::gnb;

// Drives the release barrier through the production NTS dispatch with real RRC/GTP/NGAP task objects as message sinks.
class NgapReleaseFixture
{
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    SctpTask sctp{&base};
    GnbRrcTask rrc{&base};
    static qos::Tick clock() { return 1000; }
    GtpTask gtp{&base, clock};
    NgapTask ngap{&base};

  public:
    NgapReleaseFixture()
    {
        base.sctpTask = &sctp;
        base.rrcTask = &rrc;
        base.gtpTask = &gtp;
        base.ngapTask = &ngap;
        NgapContextProbe::addAmf(ngap, 100);
        NgapContextProbe::addUe(ngap, 1, 10, 0, 100);
        NgapContextProbe::setUe(ngap, 1, 0, 7, 1); // AMF UE NGAP ID 0, radio epoch 7, uplink stream 1
    }
    ~NgapReleaseFixture()
    {
        NtsTaskDriver::quit(ngap);
        NtsTaskDriver::quit(rrc);
        NtsTaskDriver::quit(gtp);
        NtsTaskDriver::quit(sctp);
    }

    uint64_t begin()
    {
        NgapContextProbe::beginRelease(ngap, 1);
        return NgapContextProbe::pendingToken(ngap, 1);
    }
    uint64_t takeRrcRequest()
    {
        auto m = NtsTaskDriver::take(rrc);
        REQUIRE(m);
        auto &w = dynamic_cast<NmGnbNgapToRrc &>(*m);
        CHECK(w.present == NmGnbNgapToRrc::AN_RELEASE);
        CHECK(w.ueId == 1);
        return w.transaction;
    }
    uint64_t takeGtpRequest(uint64_t epoch = 7)
    {
        auto m = NtsTaskDriver::take(gtp);
        REQUIRE(m);
        auto &w = dynamic_cast<NmGnbNgapToGtp &>(*m);
        CHECK(w.present == NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
        CHECK(w.ueId == 1);
        CHECK(w.epoch == epoch);
        return w.transaction;
    }
    void rrcAck(uint64_t token, uint64_t epoch = 7)
    {
        auto m = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::AN_RELEASE_COMPLETE);
        m->ueId = 1;
        m->radioEpoch = epoch;
        m->transaction = token;
        ngap.push(std::move(m));
        REQUIRE(NtsTaskDriver::runOnce(ngap));
    }
    void gtpAck(uint64_t token, uint64_t epoch = 7)
    {
        auto m = std::make_unique<NmGnbGtpToNgap>();
        m->ueReleased = true;
        m->ueId = 1;
        m->epoch = epoch;
        m->transaction = token;
        ngap.push(std::move(m));
        REQUIRE(NtsTaskDriver::runOnce(ngap));
    }
    void startD06Transport()
    {
        const auto pid = static_cast<unsigned>(getpid());
        config.gtpIp = "127.78." + std::to_string((pid >> 8) & 255) + "." + std::to_string(pid & 255);
        // The batch path requires its normal UDP task to exist. The fixture invokes no network sends.
        NtsTaskDriver::start(gtp);
    }

    void addGtpOwner(int ue, uint64_t epoch)
    {
        auto m = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_UPDATE);
        m->update = std::make_unique<GtpUeContextUpdate>(true, ue, AggregateMaximumBitRate{}, epoch);
        REQUIRE(gtp.push(std::move(m)));
        REQUIRE(NtsTaskDriver::runOnce(gtp));
    }

    void queueGtpSetup(int ue, uint64_t epoch, uint64_t transaction, uint32_t teid, bool target = false)
    {
        const nr::bearer::Binding binding{{1, 9, 1, 4, 0}, epoch, 1};
        auto resource = std::make_unique<PduSessionResource>(ue, 1);
        resource->sessionType = PduSessionType::IPv4;
        resource->upTunnel.address = OctetString::FromHex("7f000001");
        resource->upTunnel.teid = teid;
        resource->downTunnel.teid = teid;
        resource->radioBinding = binding;
        if (target)
        {
            NgapContextProbe::seedPendingGtpSetup(ngap, ue, transaction, binding, std::move(resource));
            auto r = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::DRB_RESULT);
            r->ueId = ue;
            r->radioEpoch = epoch;
            r->transaction = transaction;
            r->securityAccepted = true;
            r->dataBindings.push_back(binding);
            REQUIRE(ngap.push(std::move(r)));
            REQUIRE(NtsTaskDriver::runOnce(ngap));
            REQUIRE(NgapContextProbe::isAwaitingGtp(ngap, ue));
            return;
        }
        auto m = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
        m->ueId = ue;
        m->epoch = epoch;
        m->transaction = transaction;
        m->additions.push_back(std::move(resource));
        REQUIRE(gtp.push(std::move(m)));
    }

    std::unique_ptr<NtsMessage> stepGtpAndTakeResult()
    {
        REQUIRE(NtsTaskDriver::runOnce(gtp));
        auto r = NtsTaskDriver::take(ngap);
        REQUIRE(r);
        return r;
    }

    void dispatchGtpResult(std::unique_ptr<NtsMessage> r)
    {
        REQUIRE(ngap.push(std::move(r)));
        REQUIRE(NtsTaskDriver::runOnce(ngap));
    }

    bool noPendingGtpWork() { return NtsTaskDriver::take(gtp) == nullptr; }

    // Drop the context and recreate a live context that reuses the same internal id but a new RAN id/epoch, so stale
    // acknowledgements from the previous lifecycle can be tested against the new one.
    void dropAndRecreateContext(uint32_t newRan, uint64_t newEpoch)
    {
        NgapContextProbe::delUe(ngap, 1);
        NgapContextProbe::addUe(ngap, 1, newRan, 0, 100);
        NgapContextProbe::setUe(ngap, 1, 0, newEpoch, 1);
    }
    bool contextPresent() { return NgapContextProbe::byId(ngap, 1) != nullptr; }
    size_t pending() { return NgapContextProbe::pendingCount(ngap); }
    NgapTask &task() { return ngap; }
    bool noSctp() { return NtsTaskDriver::take(sctp) == nullptr; }
    int takeReleaseComplete()
    {
        auto m = NtsTaskDriver::take(sctp);
        if (!m)
            return -1;
        auto &s = dynamic_cast<NmGnbSctp &>(*m);
        CHECK(s.present == NmGnbSctp::SEND_MESSAGE);
        auto *pdu = ngap_encode::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, s.buffer.data(), s.buffer.size());
        REQUIRE(pdu);
        int code = -1;
        if (pdu->present == ASN_NGAP_NGAP_PDU_PR_successfulOutcome)
            code = pdu->choice.successfulOutcome->procedureCode;
        asn::Free(asn_DEF_ASN_NGAP_NGAP_PDU, pdu);
        return code;
    }
};

} // namespace

TEST_CASE("nr/gnb/ngap: Release Complete waits for both acknowledgements (GTP first)")
{
    NgapReleaseFixture f;
    const uint64_t token = f.begin();
    CHECK(token != 0);
    CHECK(f.takeRrcRequest() == token);
    CHECK(f.takeGtpRequest() == token);
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    f.gtpAck(token); // one acknowledgement is not enough
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    f.rrcAck(token); // both now confirmed
    CHECK_FALSE(f.contextPresent());
    CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);
}

TEST_CASE("nr/gnb/ngap: Release Complete waits for both acknowledgements (RRC first)")
{
    NgapReleaseFixture f;
    const uint64_t token = f.begin();
    CHECK(f.takeRrcRequest() == token);
    CHECK(f.takeGtpRequest() == token);

    f.rrcAck(token);
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    f.gtpAck(token);
    CHECK_FALSE(f.contextPresent());
    CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);
}

TEST_CASE("nr/gnb/ngap: stale and duplicate release acknowledgements never complete the transaction")
{
    NgapReleaseFixture f;
    const uint64_t token = f.begin();
    CHECK(f.takeRrcRequest() == token);
    CHECK(f.takeGtpRequest() == token);

    f.rrcAck(token + 100); // stale token: ignored
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    f.gtpAck(token); // correct GTP ack, but RRC is not done for the correct token
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    f.rrcAck(token); // correct RRC ack now completes
    CHECK_FALSE(f.contextPresent());
    CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);

    f.gtpAck(token); // duplicate acknowledgement after completion: no second Release Complete
    CHECK(f.noSctp());
    CHECK(f.pending() == 0);
}

TEST_CASE("nr/gnb/ngap: same internal id recreation isolates stale acknowledgements from the live context")
{
    NgapReleaseFixture f;
    const uint64_t tokenA = f.begin();
    CHECK(f.takeRrcRequest() == tokenA);
    CHECK(f.takeGtpRequest() == tokenA);

    // The context is dropped and a new live context reuses the same internal id with a new RAN id and epoch.
    f.dropAndRecreateContext(11, 9);
    const uint64_t tokenB = f.begin();
    CHECK(tokenB != tokenA);
    CHECK(f.takeRrcRequest() == tokenB);
    CHECK(f.takeGtpRequest(9) == tokenB);
    CHECK(f.contextPresent());

    // Stale acknowledgements from lifecycle A (old token + old epoch) must not complete lifecycle B.
    f.rrcAck(tokenA, 7);
    f.gtpAck(tokenA, 7);
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    // A stale token with the current epoch and a stale epoch with the current token are both ignored.
    f.rrcAck(tokenB + 1000, 9);
    f.gtpAck(tokenB, 7);
    CHECK(f.contextPresent());
    CHECK(f.noSctp());

    // The live B lifecycle completes with exactly one correctly addressed Release Complete.
    f.gtpAck(tokenB, 9);
    f.rrcAck(tokenB, 9);
    CHECK_FALSE(f.contextPresent());
    CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);
    CHECK(f.pending() == 0);
}

TEST_CASE("nr/gnb/ngap: release cancels the pending data transaction and a late DRB result is a no-op")
{
    // D05 at the deterministic component layer: a genuine pending data transaction exists at the acceptance point,
    // the release cancels it, and a late RRC DRB result for the cancelled transaction neither emits a Setup Response
    // nor resurrects state, and does not block the normal barrier/Complete.
    NgapReleaseFixture f;
    NgapContextProbe::seedPendingData(f.task(), 1, 4242, 7);
    REQUIRE(NgapContextProbe::hasPendingData(f.task(), 1));
    const uint64_t token = f.begin(); // beginContextRelease observes then cancels (erases) the pending data transaction
    CHECK(token != 0);
    CHECK_FALSE(NgapContextProbe::hasPendingData(f.task(), 1)); // acceptance-point cancellation observed

    // A late DRB result for the cancelled transaction must be a no-op: no Setup Response, no resurrection.
    {
        auto m = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::DRB_RESULT);
        m->ueId = 1;
        m->radioEpoch = 7;
        m->transaction = 4242;
        m->securityAccepted = false;
        f.task().push(std::move(m));
        REQUIRE(NtsTaskDriver::runOnce(f.task()));
    }
    CHECK(f.noSctp());         // no PDU Session Resource Setup Response emitted for the cancelled transaction
    CHECK(f.contextPresent()); // context still present: the release is awaiting both ACKs (late result did not block)

    // The release still completes normally with exactly one correctly addressed Release Complete.
    CHECK(f.takeRrcRequest() == token);
    CHECK(f.takeGtpRequest() == token);
    f.rrcAck(token);
    f.gtpAck(token);
    CHECK_FALSE(f.contextPresent());
    CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);
}

TEST_CASE("nr/gnb/ngap: D06 queued GTP setup and in-flight completion cannot resurrect a released context")
{
    for (const bool callbackAlreadyProduced : {false, true})
    {
        CAPTURE(callbackAlreadyProduced);
        NgapReleaseFixture f;
        f.startD06Transport();
        f.addGtpOwner(1, 7);
        f.addGtpOwner(2, 8);
        constexpr uint32_t targetTeid = 101;
        constexpr uint32_t siblingTeid = 202;
        constexpr uint64_t setupToken = 4242;
        f.queueGtpSetup(2, 8, 41, siblingTeid);
        auto sibling = f.stepGtpAndTakeResult();
        REQUIRE(dynamic_cast<const NmGnbGtpToNgap &>(*sibling).accepted);

        f.queueGtpSetup(1, 7, setupToken, targetTeid, true);
        REQUIRE(NgapContextProbe::hasPendingData(f.task(), 1));
        std::unique_ptr<NtsMessage> old;
        if (callbackAlreadyProduced)
            old = f.stepGtpAndTakeResult();

        // A batch still queued at release acceptance remains ahead of cleanup in the GTP FIFO.
        // Otherwise hold the authentic result at the task boundary until NGAP accepts Release.
        const auto releaseToken = f.begin();
        REQUIRE(releaseToken != 0);
        CHECK(releaseToken != setupToken);
        CHECK(f.takeRrcRequest() == releaseToken);
        CHECK_FALSE(NgapContextProbe::hasPendingData(f.task(), 1));
        if (!old)
            old = f.stepGtpAndTakeResult();

        const auto &oldResult = dynamic_cast<const NmGnbGtpToNgap &>(*old);
        REQUIRE(oldResult.accepted);
        CHECK_FALSE(oldResult.ueReleased);
        CHECK(oldResult.ueId == 1);
        CHECK(oldResult.epoch == 7);
        CHECK(oldResult.transaction == setupToken);

        std::unique_ptr<NtsMessage> cleanup;
        if (callbackAlreadyProduced)
            cleanup = f.stepGtpAndTakeResult();
        f.dispatchGtpResult(std::move(old));
        CHECK(f.contextPresent());
        CHECK(f.pending() == 1);
        CHECK_FALSE(NgapContextProbe::hasSession(f.task(), 1, 1));
        CHECK_FALSE(NgapContextProbe::hasPendingData(f.task(), 1));
        CHECK(f.noSctp());

        if (!cleanup)
            cleanup = f.stepGtpAndTakeResult();
        const auto &ack = dynamic_cast<const NmGnbGtpToNgap &>(*cleanup);
        REQUIRE(ack.ueReleased);
        CHECK(ack.ueId == 1);
        CHECK(ack.epoch == 7);
        CHECK(ack.transaction == releaseToken);
        f.dispatchGtpResult(std::move(cleanup));
        CHECK(f.contextPresent());
        CHECK(f.noSctp());
        f.rrcAck(releaseToken);
        CHECK_FALSE(f.contextPresent());
        CHECK(f.pending() == 0);
        CHECK(f.takeReleaseComplete() == ASN_NGAP_ProcedureCode_id_UEContextRelease);
        CHECK(f.noSctp());
        CHECK(f.noPendingGtpWork());

        // Numeric TEID reuse under a distinct owner witnesses cleanup via the same admission path.
        // This does not exercise the production TEID allocator or send a user-plane packet.
        f.addGtpOwner(3, 9);
        f.queueGtpSetup(3, 9, 42, siblingTeid);
        auto conflict = f.stepGtpAndTakeResult();
        CHECK_FALSE(dynamic_cast<const NmGnbGtpToNgap &>(*conflict).accepted);
        f.queueGtpSetup(3, 9, 43, targetTeid);
        auto restored = f.stepGtpAndTakeResult();
        CHECK(dynamic_cast<const NmGnbGtpToNgap &>(*restored).accepted);
    }
}

TEST_CASE("nr/gnb/ngap: stale-generation and unknown SCTP events never touch the current attempt")
{
    FakeClock clock;
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    SctpTask sctp{&base};
    NgapTask ngap{&base};
    base.sctpTask = &sctp;
    auto *amf = NgapContextProbe::addAmfId(ngap, 100);
    amf->generation = 5;

    auto stale = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SHUTDOWN);
    stale->clientId = 100;
    stale->generation = 4; // belongs to the previous attempt
    ngap.push(std::move(stale));
    REQUIRE(NtsTaskDriver::runOnce(ngap));
    CHECK(amf->generation == 5);
    CHECK(NgapContextProbe::amfCount(ngap) == 1);
    CHECK(NtsTaskDriver::take(sctp) == nullptr); // stale generation produced no CONNECTION_CLOSE

    auto unknown = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SHUTDOWN);
    unknown->clientId = 999;
    unknown->generation = 5;
    ngap.push(std::move(unknown));
    REQUIRE(NtsTaskDriver::runOnce(ngap));
    CHECK(NgapContextProbe::amfCount(ngap) == 1); // unknown lookup did not insert an entry

    auto current = std::make_unique<NmGnbSctp>(NmGnbSctp::ASSOCIATION_SHUTDOWN);
    current->clientId = 100;
    current->generation = 5;
    ngap.push(std::move(current));
    REQUIRE(NtsTaskDriver::runOnce(ngap));
    auto out = NtsTaskDriver::take(sctp);
    REQUIRE(out);
    CHECK(dynamic_cast<NmGnbSctp &>(*out).present == NmGnbSctp::CONNECTION_CLOSE);
    CHECK(amf->state == EAmfState::NOT_CONNECTED);

    NtsTaskDriver::quit(ngap);
    NtsTaskDriver::quit(sctp);
}

namespace
{
using namespace nr::gnb;

// Drives a real NgapTask (with SCTP/APP/RRC task sinks) under a fake monotonic clock so Setup-deadline and reconnect
// arms are delivered through the production TIMER_EXPIRED dispatch instead of by poking context fields.
class NgapAmfLifecycleFixture
{
    FakeClock clock;
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    SctpTask sctp{&base};
    GnbAppTask app{&base};
    GnbRrcTask rrc{&base};
    NgapTask ngap{&base};

  public:
    static constexpr int kAmf = 100;
    NgapAmfContext *amf{};

    NgapAmfLifecycleFixture(int generation, EAmfState state)
    {
        config.plmn.mcc = 1;
        config.plmn.mnc = 1;
        config.plmn.isLongMnc = false;
        config.nci = 0x1234;
        config.gnbIdLength = 22;
        config.tac = 1;
        config.name = "test-gnb";
        config.pagingDrx = EPagingDrx::V128;
        config.nssai.slices.push_back(SingleSlice{octet{1}, std::nullopt}); // a valid slice so the Setup Request encodes
        base.sctpTask = &sctp;
        base.appTask = &app;
        base.rrcTask = &rrc;
        base.ngapTask = &ngap;
        amf = NgapContextProbe::addAmfId(ngap, kAmf);
        amf->generation = generation;
        amf->state = state;
    }
    ~NgapAmfLifecycleFixture()
    {
        NtsTaskDriver::quit(ngap);
        NtsTaskDriver::quit(rrc);
        NtsTaskDriver::quit(app);
        NtsTaskDriver::quit(sctp);
    }

    NgapTask &task() { return ngap; }
    void advance(int64_t ms) { clock.advance(ms); }
    // Run one production loop step: consumes one queued message, else one due timer.
    bool step() { return NtsTaskDriver::runOnce(ngap); }
    // Drain the endpoint SEND_MESSAGE (NG Setup Request) so the next step() picks up the due timer.
    void pumpMessages()
    {
        while (NtsTaskDriver::take(sctp) != nullptr)
        {
        }
    }
    int countSctp(NmGnbSctp::PR present)
    {
        int n = 0;
        while (auto m = NtsTaskDriver::take(sctp))
        {
            if (m->msgType == NtsMessageType::GNB_SCTP && dynamic_cast<NmGnbSctp &>(*m).present == present)
                ++n;
        }
        return n;
    }
    int countRrcPowerOn()
    {
        int n = 0;
        while (auto m = NtsTaskDriver::take(rrc))
        {
            if (m->msgType == NtsMessageType::GNB_NGAP_TO_RRC &&
                dynamic_cast<NmGnbNgapToRrc &>(*m).present == NmGnbNgapToRrc::RADIO_POWER_ON)
                ++n;
        }
        return n;
    }
};

} // namespace

TEST_CASE("nr/gnb/ngap: setup deadline arms are per-arm unique; a superseded arm never retires the current attempt")
{
    NgapAmfLifecycleFixture f(1, EAmfState::WAITING_NG_SETUP);

    // Real send path arms deadline A for generation 1.
    NgapContextProbe::sendSetup(f.task(), NgapAmfLifecycleFixture::kAmf);
    f.pumpMessages();
    const int armA = f.amf->setupTimerId;
    REQUIRE(armA != 0);

    // A newer attempt (generation 2) re-arms at the same stage. The production send path must invalidate A first.
    f.advance(1000);
    f.amf->generation = 2;
    f.amf->state = EAmfState::WAITING_NG_SETUP;
    NgapContextProbe::sendSetup(f.task(), NgapAmfLifecycleFixture::kAmf); // cancels A, arms B for generation 2
    f.pumpMessages();
    const int armB = f.amf->setupTimerId;
    REQUIRE(armB != 0);
    CHECK(armB != armA);

    // A expires first at its original deadline but is no longer registered: it must not retire generation 2.
    f.advance(4001); // now > A.end (t0 + 5000)
    f.step();        // deliver the due, superseded arm A -> unknown -> no-op
    CHECK(f.amf->state == EAmfState::WAITING_NG_SETUP);
    CHECK(f.amf->retryAttempt == 0);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 0);

    // B's own deadline retires generation 2 exactly once and schedules a single retry.
    f.advance(1000); // now > B.end (t0 + 6000)
    f.step();
    CHECK(f.amf->state == EAmfState::NOT_CONNECTED);
    CHECK(f.amf->retryAttempt == 1);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 1);
}

TEST_CASE("nr/gnb/ngap: a Setup deadline is consumed once; a duplicate expiry cannot double-retry")
{
    NgapAmfLifecycleFixture f(1, EAmfState::WAITING_NG_SETUP);

    // Two independent arms for the same attempt, both dispatched through the real timer queue.
    NgapContextProbe::armSetup(f.task(), NgapAmfLifecycleFixture::kAmf, 1, 5000);
    NgapContextProbe::armSetup(f.task(), NgapAmfLifecycleFixture::kAmf, 1, 5000);
    REQUIRE(NgapContextProbe::timerArmCount(f.task()) == 2);

    f.advance(5001);
    f.step(); // first expiry retires the attempt
    CHECK(f.amf->state == EAmfState::NOT_CONNECTED);
    CHECK(f.amf->retryAttempt == 1);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 1);

    f.advance(1000);
    f.step(); // second, already-irrelevant expiry: not waiting anymore -> no second retry / close
    CHECK(f.amf->retryAttempt == 1);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 0);
}

TEST_CASE("nr/gnb/ngap: a decoded NG Setup Response settles the waiting attempt exactly once")
{
    NgapAmfLifecycleFixture f(1, EAmfState::WAITING_NG_SETUP);
    NgapContextProbe::sendSetup(f.task(), NgapAmfLifecycleFixture::kAmf);
    f.pumpMessages();

    NgapContextProbe::deliverResponse(f.task(), NgapAmfLifecycleFixture::kAmf);
    CHECK(f.amf->state == EAmfState::CONNECTED);
    CHECK(f.amf->ngapReady);
    CHECK(f.amf->setupTimerId == 0);        // this attempt's deadline retired on settle
    CHECK(f.countRrcPowerOn() == 1);        // first radio initialisation happens once

    // A duplicate/late response in the settled state is a no-op: no second radio init, no state change.
    NgapContextProbe::deliverResponse(f.task(), NgapAmfLifecycleFixture::kAmf);
    CHECK(f.amf->state == EAmfState::CONNECTED);
    CHECK(f.countRrcPowerOn() == 0);

    // The retired deadline never fires against the ready attempt.
    f.advance(6000);
    f.step();
    CHECK(f.amf->state == EAmfState::CONNECTED);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 0);
}

TEST_CASE("nr/gnb/ngap: a decoded NG Setup Failure retires the live transport before one retry")
{
    NgapAmfLifecycleFixture f(1, EAmfState::WAITING_NG_SETUP);
    NgapContextProbe::sendSetup(f.task(), NgapAmfLifecycleFixture::kAmf);
    f.pumpMessages();

    NgapContextProbe::deliverFailure(f.task(), NgapAmfLifecycleFixture::kAmf);
    CHECK(f.amf->state == EAmfState::NOT_CONNECTED);
    CHECK(f.amf->retryAttempt == 1);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 1); // the failed attempt's transport is retired

    // A duplicate failure in the retired state is ignored: no extra close and no second retry.
    NgapContextProbe::deliverFailure(f.task(), NgapAmfLifecycleFixture::kAmf);
    CHECK(f.amf->state == EAmfState::NOT_CONNECTED);
    CHECK(f.amf->retryAttempt == 1);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_CLOSE) == 0);
}

TEST_CASE("nr/gnb/ngap: stale reconnect timer is dropped; the current-generation timer opens exactly one attempt")
{
    NgapAmfLifecycleFixture f(2, EAmfState::NOT_CONNECTED);

    // A reconnect arm left over from generation 1 must not advance or start anything for generation 2.
    NgapContextProbe::armReconnect(f.task(), NgapAmfLifecycleFixture::kAmf, 1, 200);
    f.advance(201);
    f.step();
    CHECK(f.amf->generation == 2);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_REQUEST) == 0);

    // The current generation's arm opens one attempt (connectAmf increments the generation and requests a connect).
    NgapContextProbe::armReconnect(f.task(), NgapAmfLifecycleFixture::kAmf, 2, 200);
    f.advance(201);
    f.step();
    CHECK(f.amf->generation == 3);
    CHECK(f.countSctp(NmGnbSctp::CONNECTION_REQUEST) == 1);
}

TEST_CASE("nr/gnb/ngap: reconnect scheduling is a single pending attempt (no duplicate timer)")
{
    FakeClock clock;
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};
    SctpTask sctp{&base};
    NgapTask ngap{&base};
    base.sctpTask = &sctp;
    auto *amf = NgapContextProbe::addAmfId(ngap, 100);
    amf->state = EAmfState::NOT_CONNECTED;

    NgapContextProbe::schedule(ngap, 100);
    CHECK(amf->retryAttempt == 1);
    CHECK(amf->retryScheduled);
    const auto armed = NtsTaskDriver::nextTimerIn(ngap);
    CHECK(armed > 0);
    NgapContextProbe::schedule(ngap, 100); // second call while a retry is pending must be a no-op
    CHECK(amf->retryAttempt == 1);
    CHECK(NtsTaskDriver::nextTimerIn(ngap) == armed);

    NtsTaskDriver::quit(ngap);
    NtsTaskDriver::quit(sctp);
}
