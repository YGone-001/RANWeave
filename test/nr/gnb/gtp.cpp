#include <ext/doctest/doctest.h>

#include <algorithm>
#include <unistd.h>

#include <nr/gnb/gtp/proto.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <nr/gnb/rls/task.hpp>
#include <test/support/nts_driver.hpp>

namespace
{
using namespace nr::gnb;

class GtpFixture
{
    static GnbConfig localConfig()
    {
        GnbConfig config{};
        unsigned id = static_cast<unsigned>(getpid());
        config.linkIp = "127.77." + std::to_string((id >> 8) & 255) + "." + std::to_string(id & 255);
        config.name = "nr-gnb-gtp-test";
        return config;
    }

    GnbConfig config{localConfig()};
    LogBase log{""};
    TaskBase base{&config, &log};
    GnbRlsTask rls{&base};
    NgapTask ngap{&base};
    static qos::Tick clock() { return 1000; }
    GtpTask gtp{&base, clock};

    void dispatch(std::unique_ptr<NtsMessage> message)
    {
        gtp.push(std::move(message));
        REQUIRE(NtsTaskDriver::runOnce(gtp));
    }

  public:
    GtpFixture()
    {
        base.rlsTask = &rls;
        base.ngapTask = &ngap;
    }

    ~GtpFixture()
    {
        NtsTaskDriver::quit(rls);
    }

    void context(int ue, uint64_t ul = 0, uint64_t dl = 0, uint64_t epoch = 0)
    {
        AggregateMaximumBitRate limit;
        if (ul || dl)
            limit = qos::RatePair{ul * 8, dl * 8};
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_UPDATE);
        message->update = std::make_unique<GtpUeContextUpdate>(true, ue, limit, epoch);
        dispatch(std::move(message));
    }

    void session(int ue, int psi, uint32_t teid, uint64_t ul = 0, uint64_t dl = 0,
                 nr::bearer::Binding binding = {})
    {
        auto resource = std::make_unique<PduSessionResource>(ue, psi);
        resource->sessionType = PduSessionType::IPv4;
        resource->downTunnel.teid = teid;
        resource->radioBinding = binding;
        resource->upTunnel.address = OctetString::FromHex("7f000001");
        if (ul || dl)
            resource->sessionAmbr = qos::RatePair{ul * 8, dl * 8};
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_CREATE);
        message->resource = std::move(resource);
        dispatch(std::move(message));
    }

    bool updateSessionRate(int ue, const nr::bearer::Binding &binding, uint64_t transaction, qos::RatePair rate)
    {
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
        message->ueId = ue;
        message->epoch = binding.epoch;
        message->transaction = transaction;
        message->sessionRate.emplace(binding, rate);
        dispatch(std::move(message));
        auto reply = NtsTaskDriver::take(ngap);
        REQUIRE(reply);
        const auto &outcome = dynamic_cast<const NmGnbGtpToNgap &>(*reply);
        CHECK(outcome.transaction == transaction);
        return outcome.accepted;
    }

    void release(int ue, int psi)
    {
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_RELEASE);
        message->ueId = ue;
        message->psi = psi;
        dispatch(std::move(message));
    }

    void erase(int ue)
    {
        auto message = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
        message->ueId = ue;
        dispatch(std::move(message));
    }

    void receive(OctetString packet, const InetAddress &peer = InetAddress("127.0.0.1", 2152))
    {
        dispatch(std::make_unique<udp::NwUdpServerReceive>(std::move(packet), peer));
    }

    void uplink(int ue, int psi, OctetString packet)
    {
        auto message = std::make_unique<NmGnbRlsToGtp>(NmGnbRlsToGtp::DATA_PDU_DELIVERY);
        message->ueId = ue;
        message->psi = psi;
        message->pdu = std::move(packet);
        dispatch(std::move(message));
    }

    std::unique_ptr<NtsMessage> downlink(uint32_t teid, uint16_t size, uint16_t peerPort = 2152)
    {
        REQUIRE(size >= 20);
        auto ip = OctetString::FromHex("450000000001000040110000c0000201c0000202");
        ip.data()[2] = static_cast<uint8_t>(size >> 8);
        ip.data()[3] = static_cast<uint8_t>(size);
        ip.appendPadding(size - 20);
        gtp::GtpMessage gpdu{};
        gpdu.msgType = gtp::GtpMessage::MT_G_PDU;
        gpdu.teid = teid;
        gpdu.payload = std::move(ip);
        OctetString bytes;
        REQUIRE(gtp::EncodeGtpMessage(gpdu, bytes));
        receive(std::move(bytes), InetAddress("127.0.0.1", peerPort));
        return NtsTaskDriver::take(rls);
    }

    std::unique_ptr<NtsMessage> radioMessage()
    {
        return NtsTaskDriver::take(rls);
    }
};
} // namespace

TEST_CASE("nr/gnb/gtp: one session release preserves UE AMBR and its sibling")
{
    GtpFixture f;
    f.context(11, 0, 256);
    f.session(11, 1, 101);
    f.session(11, 2, 102);
    f.context(12);
    f.session(12, 2, 202);
    CHECK(f.downlink(101, 300) == nullptr);
    CHECK(f.downlink(102, 300) == nullptr);
    f.release(11, 1);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(102, 300) == nullptr);
    auto message = f.downlink(102, 20);
    REQUIRE(message);
    const auto &delivery = dynamic_cast<const nr::gnb::NmGnbGtpToRls &>(*message);
    CHECK(delivery.ueId == 11);
    CHECK(delivery.psi == 2);
    CHECK(f.downlink(202, 300) != nullptr);
    f.release(11, 1);
    f.release(11, 88);
    f.release(99, 2);
    CHECK(f.downlink(102, 300) == nullptr);
}

TEST_CASE("nr/gnb/gtp: context deletion clears all owned TEIDs and allows recreation")
{
    GtpFixture f;
    f.context(11, 500, 500);
    f.session(11, 1, 101, 128, 128);
    f.session(11, 2, 102, 128, 128);
    f.context(12);
    f.session(12, 1, 201);
    CHECK(f.downlink(101, 20) != nullptr);
    CHECK(f.downlink(102, 20) != nullptr);
    f.erase(11);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(102, 20) == nullptr);
    CHECK(f.downlink(201, 300) != nullptr);
    f.erase(11);
    f.erase(99);
    f.context(11);
    f.session(11, 1, 103);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(103, 600) != nullptr);
}

TEST_CASE("nr/gnb/gtp: reverse index enumerates by UE and preserves independent PSI")
{
    PduSessionTree index;
    const auto a = MakeSessionResInd(11, 1);
    const auto b = MakeSessionResInd(11, 2);
    const auto c = MakeSessionResInd(12, 1);
    index.insert(a, 101);
    index.insert(b, 102);
    index.insert(c, 201);
    CHECK(index.findByDownTeid(101) == a);
    CHECK(index.findBySessionId(11, 1) == a);
    CHECK(index.findBySessionId(12, 1) == c);
    std::vector<uint64_t> sessions;
    index.enumerateByUe(11, sessions);
    std::sort(sessions.begin(), sessions.end());
    CHECK(sessions == std::vector<uint64_t>{a, b});
    index.remove(a, 101);
    sessions.clear();
    index.enumerateByUe(11, sessions);
    CHECK(sessions == std::vector<uint64_t>{b});
    CHECK(index.findByDownTeid(101) == 0);
    index.remove(b, 102);
    sessions.clear();
    index.enumerateByUe(11, sessions);
    CHECK(sessions.empty());
    CHECK(index.findByDownTeid(201) == c);
}

TEST_CASE("nr/gnb/gtp: duplicate PSI and TEID do not replace live mappings or limits")
{
    GtpFixture f;
    f.context(11);
    f.context(12);
    f.session(11, 1, 101, 128, 128);
    f.session(11, 1, 102);
    f.session(12, 1, 101);
    CHECK(f.downlink(102, 20) == nullptr);
    CHECK(f.downlink(101, 129) == nullptr);
    auto sent = f.downlink(101, 20);
    REQUIRE(sent);
    CHECK(dynamic_cast<const NmGnbGtpToRls &>(*sent).ueId == 11);
    f.release(12, 1);
    CHECK(f.downlink(101, 20) != nullptr);
    f.release(11, 1);
    f.session(11, 1, 103);
    CHECK(f.downlink(101, 20) == nullptr);
    CHECK(f.downlink(103, 300) != nullptr);
}

TEST_CASE("nr/gnb/gtp: admission of a sibling survives a session refusal in both directions")
{
    RateLimiter limiter;
    const auto a = MakeSessionResInd(1, 1);
    const auto b = MakeSessionResInd(1, 2);
    REQUIRE(limiter.updateUe(1, qos::RatePair{800, 800}, 1, 1000));
    REQUIRE(limiter.updateSession(a, qos::RatePair{80, 80}, 1, 1000));
    for (const bool uplink : {true, false})
    {
        CHECK(qos::Admit(80, 1000, limiter.ue(1, uplink), limiter.session(a, uplink)) ==
              qos::Admission::SecondLimit);
        CHECK(qos::Admit(100, 1000, limiter.ue(1, uplink), limiter.session(b, uplink)) ==
              qos::Admission::Accepted);
    }
}

TEST_CASE("nr/gnb/gtp: limiter isolates both directions, scopes and cleanup")
{
    RateLimiter limits;
    const auto a = MakeSessionResInd(11, 1);
    const auto b = MakeSessionResInd(11, 2);
    const auto c = MakeSessionResInd(12, 1);
    const auto allow = [&](uint64_t id, bool uplink, uint64_t size) {
        return qos::Admit(size, 1000, limits.ue(GetUeId(id), uplink), limits.session(id, uplink)) ==
               qos::Admission::Accepted;
    };
    REQUIRE(limits.updateUe(11, qos::RatePair{800, 1600}, 1, 1000));
    CHECK_FALSE(allow(b, true, 101));
    CHECK(allow(b, false, 101));
    CHECK_FALSE(allow(b, false, 201));
    CHECK(allow(c, true, 200));
    CHECK(allow(c, false, 201));
    REQUIRE(limits.updateSession(a, qos::RatePair{80, 160}, 1, 1000));
    CHECK_FALSE(allow(a, true, 11));
    CHECK_FALSE(allow(a, false, 21));
    CHECK(allow(b, true, 11));
    CHECK(allow(b, false, 21));

    limits.removeSession(a);
    limits.removeSession(a);
    CHECK(allow(a, true, 11));
    CHECK(allow(a, false, 21));
    CHECK_FALSE(allow(b, true, 101));
    CHECK_FALSE(allow(b, false, 201));
    limits.removeUe(11);
    limits.removeUe(11);
    CHECK(allow(a, true, 101));
    CHECK(allow(b, false, 201));
}

TEST_CASE("nr/gnb/gtp: production decoder and task drop incomplete IPv4 or GTP-U")
{
    GtpFixture f;
    f.context(11);
    f.session(11, 1, 101);
    for (auto hex : {"", "30ff0000000000", "30ff001400000065", "30ff000000000065",
                     "30ff00010000006545", "30ff001400000065450000280001000040110000c0000201c0000202",
                     "30ff001400000065650000140001000040110000c0000201c0000202",
                     "34ff0008000000650000008500080000"})
    {
        CAPTURE(hex);
        f.receive(OctetString::FromHex(hex));
        CHECK(f.radioMessage() == nullptr);
    }
    f.uplink(99, 1, OctetString::Empty());
    CHECK(f.radioMessage() == nullptr);
    CHECK(f.downlink(101, 20) != nullptr);
}

TEST_CASE("nr/gnb/gtp: fixed UL session-container vector round trips through the production codec")
{
    auto wire = OctetString::FromHex("34ff001c123400010000008501100900450000140001000040110000c0000201c0000202");
    auto decoded = gtp::DecodeGtpMessage(OctetView(wire));
    REQUIRE(decoded);
    CHECK(decoded->teid == 0x12340001);
    REQUIRE(decoded->extHeaders.size() == 1);
    auto &container = dynamic_cast<gtp::PduSessionContainerExtHeader &>(*decoded->extHeaders[0]);
    auto *ul = dynamic_cast<gtp::UlPduSessionInformation *>(container.pduSessionInformation.get());
    REQUIRE(ul);
    CHECK(ul->qfi == 9);
    OctetString encoded;
    REQUIRE(gtp::EncodeGtpMessage(*decoded, encoded));
    CHECK(encoded.toHexString() == wire.toHexString());
}

TEST_CASE("nr/gnb/gtp: wrong peer and stale session rate changes leave valid credit intact")
{
    GtpFixture f;
    const nr::bearer::Binding first{{1, 9, 1, 4, 0}, 35, 1};
    const nr::bearer::Binding second{{1, 9, 2, 5, 0}, 35, 2};
    f.context(11, 200, 200, 35);
    f.session(11, 1, 101, 100, 100, first);
    CHECK_FALSE(f.downlink(101, 100, 2153));
    CHECK(f.downlink(101, 100));
    CHECK(f.updateSessionRate(11, first, 2, {1600, 1600}));
    CHECK(f.updateSessionRate(11, first, 3, {1600, 1600}));
    CHECK_FALSE(f.updateSessionRate(11, first, 2, {0, 0}));
    CHECK_FALSE(f.downlink(101, 20));
    f.release(11, 1);
    f.session(11, 1, 102, 100, 100, second);
    CHECK_FALSE(f.updateSessionRate(11, first, 4, {0, 0}));
    CHECK_FALSE(f.downlink(101, 20));
    CHECK(f.downlink(102, 100));
}
