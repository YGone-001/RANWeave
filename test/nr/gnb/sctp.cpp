#include <ext/doctest/doctest.h>

#include <functional>
#include <memory>
#include <string>

#include <lib/sctp/client.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/nts.hpp>
#include <nr/gnb/sctp/task.hpp>
#include <test/support/fake_clock.hpp>
#include <test/support/nts_driver.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>

namespace nr::gnb
{

// Test-only probe: installs controlled connect drivers so a component test can hold a connect pending, complete it,
// fail it or cancel it deterministically without a real peer. Production never sets these overrides.
struct SctpConnectProbe
{
    static void setHooks(SctpTask &task, std::function<int(sctp::SctpClient *, const std::string &, uint16_t)> start,
                         std::function<int(sctp::SctpClient *, int64_t)> poll)
    {
        task.m_connectStart = std::move(start);
        task.m_connectPoll = std::move(poll);
    }
    static size_t pendingCount(SctpTask &task) { return task.m_pendingConnects.size(); }
    static size_t clientCount(SctpTask &task) { return task.m_clients.size(); }
    static int64_t budgetMs() { return SctpTask::kConnectBudgetMs; }
};

} // namespace nr::gnb

namespace
{
using namespace nr::gnb;

// Minimal fixture: a real SctpTask (with a collecting task as the associated NGAP-style peer) under a fake clock.
class SctpConnectFixture
{
    FakeClock clock;
    LogBase log{""};
    GnbConfig config{};
    TaskBase base{&config, &log};

  public:
    SctpTask sctp{&base};
    GtpTask peer{&base}; // stands in for the NGAP task that receives CONNECTION_FAILED

    SctpConnectFixture() = default;
    ~SctpConnectFixture()
    {
        NtsTaskDriver::quit(sctp);
        NtsTaskDriver::quit(peer);
    }

    void advance(int64_t ms) { clock.advance(ms); }

    void request(int clientId, int generation)
    {
        auto m = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_REQUEST);
        m->clientId = clientId;
        m->generation = generation;
        m->localAddress = "127.0.0.1";
        m->localPort = 0;
        m->remoteAddress = "127.0.0.1";
        m->remotePort = 65000;
        m->ppid = sctp::PayloadProtocolId::NGAP;
        m->associatedTask = &peer;
        REQUIRE(sctp.push(std::move(m)));
        REQUIRE(NtsTaskDriver::runOnce(sctp));
    }

    void close(int clientId, int generation)
    {
        auto m = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_CLOSE);
        m->clientId = clientId;
        m->generation = generation;
        REQUIRE(sctp.push(std::move(m)));
        REQUIRE(NtsTaskDriver::runOnce(sctp));
    }

    // Consume and return the next message delivered to the associated peer, or nullptr.
    std::unique_ptr<NtsMessage> takePeer() { return NtsTaskDriver::take(peer); }
};

} // namespace

TEST_CASE("nr/gnb/sctp: a pending connect does not block the task and can be cancelled by a same-generation close")
{
    SctpConnectFixture f;
    int startCalls = 0;
    int pollCalls = 0;
    SctpConnectProbe::setHooks(
        f.sctp, [&](sctp::SctpClient *, const std::string &, uint16_t) { ++startCalls; return 0; },
        [&](sctp::SctpClient *, int64_t) { ++pollCalls; return 0; });

    f.request(7, 1); // connect starts and stays pending; onLoop returns immediately (no blocking spin)
    CHECK(startCalls == 1);
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 1);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);       // not installed while pending
    CHECK(NtsTaskDriver::nextTimerIn(f.sctp) > 0);           // poll timer armed -> task stays live
    CHECK(f.takePeer() == nullptr);                          // nothing reported yet

    // A same-generation CONNECTION_CLOSE is the stop/cancel path: free the pending attempt, install nothing.
    f.close(7, 1);
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 0);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);
    CHECK(f.takePeer() == nullptr); // cancellation is not a failure: no CONNECTION_FAILED

    // A late completion arriving after the cancel must not install anything or pollute a later attempt.
    f.advance(50);
    NtsTaskDriver::runOnce(f.sctp); // drive any due poll timer (there is no pending attempt any more)
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 0);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);
    CHECK(f.takePeer() == nullptr);
}

TEST_CASE("nr/gnb/sctp: a stale close for a different generation does not cancel the current pending connect")
{
    SctpConnectFixture f;
    SctpConnectProbe::setHooks(f.sctp, [](sctp::SctpClient *, const std::string &, uint16_t) { return 0; },
                               [](sctp::SctpClient *, int64_t) { return 0; });

    f.request(7, 2);
    REQUIRE(SctpConnectProbe::pendingCount(f.sctp) == 1);

    f.close(7, 1); // stale generation: must be ignored, the generation-2 attempt stays pending
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 1);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);
}

TEST_CASE("nr/gnb/sctp: an over-budget pending connect fails once via CONNECTION_FAILED and frees its client")
{
    SctpConnectFixture f;
    SctpConnectProbe::setHooks(f.sctp, [](sctp::SctpClient *, const std::string &, uint16_t) { return 0; },
                               [](sctp::SctpClient *, int64_t) { return 0; }); // never completes

    f.request(7, 1);
    REQUIRE(SctpConnectProbe::pendingCount(f.sctp) == 1);

    f.advance(SctpConnectProbe::budgetMs() + 1); // past the monotonic 3 s budget
    REQUIRE(NtsTaskDriver::runOnce(f.sctp));   // deliver the due poll timer -> timeout retirement
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 0);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);

    auto fail = f.takePeer();
    REQUIRE(fail);
    CHECK(fail->msgType == NtsMessageType::GNB_SCTP);
    auto &w = dynamic_cast<NmGnbSctp &>(*fail);
    CHECK(w.present == NmGnbSctp::CONNECTION_FAILED);
    CHECK(w.clientId == 7);
    CHECK(w.generation == 1);

    // Exactly one failure: another poll cannot fire a second one.
    f.advance(50);
    NtsTaskDriver::runOnce(f.sctp);
    CHECK(f.takePeer() == nullptr);
}

TEST_CASE("nr/gnb/sctp: stopping the task while CONNECTING frees the pending attempt without installing an owner")
{
    SctpConnectFixture f;
    SctpConnectProbe::setHooks(f.sctp, [](sctp::SctpClient *, const std::string &, uint16_t) { return 0; },
                               [](sctp::SctpClient *, int64_t) { return 0; });

    f.request(7, 1);
    REQUIRE(SctpConnectProbe::pendingCount(f.sctp) == 1);

    // A normal task teardown must cancel the in-flight connect (close its bound FD) rather than wait out the budget.
    NtsTaskDriver::quit(f.sctp);
    CHECK(SctpConnectProbe::pendingCount(f.sctp) == 0);
    CHECK(SctpConnectProbe::clientCount(f.sctp) == 0);
}
