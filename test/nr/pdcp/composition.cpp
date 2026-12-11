#include "fixture.hpp"

#include <ext/doctest/doctest.h>
#include <lib/rlc/encoder.hpp>
#include <lib/rlc/rlc.hpp>
#include <memory>
#include <sstream>

namespace
{
using namespace nr::pdcp;
using namespace nr::pdcp::testing;
using nr::security::Direction;
using Delivery = std::pair<uint32_t, Bytes>;

struct ProfilePair
{
    Profile pdcp;
    int rlcSn;
    bool am;
    uint8_t rb;
    int capacity = 128;
};

struct Frame
{
    uint64_t generation;
    Bytes wire;
};

struct Timer
{
    uint64_t generation;
    Tick due;
};

class Endpoint : private rlc::IRlcConsumer
{
    ProfilePair m_profile;
    Direction m_direction;
    uint64_t m_generation = 1;
    int m_nextSduId = 1;
    std::unique_ptr<rlc::IRlcEntity> m_rlc;
    std::unique_ptr<Tx> m_tx;
    std::unique_ptr<Rx> m_rx;
    Tick m_now = 0;
    std::ostringstream m_trace;

    void event(const char *kind, uint64_t number)
    {
        m_trace << m_now << "ms gen=" << m_generation << ' ' << kind << '=' << number << '\n';
    }

    void open()
    {
        const auto incoming = m_direction == Direction::Uplink ? Direction::Downlink : Direction::Uplink;
        const auto securityGeneration = 100 + m_generation;
        // A replacement uses fresh synthetic key material even though its RLC SN starts again at zero.
        const int perturbation = m_generation == 1 ? 0 : static_cast<int>(m_generation);
        m_rx = std::make_unique<Rx>(RxConfig{m_profile.pdcp, 8, 256},
                                    FixtureContext(m_profile.pdcp, incoming, m_profile.rb, securityGeneration,
                                                   perturbation, perturbation),
                                    [this](uint32_t count, const Bytes &data) {
                                        event("pdcp-delivered", count);
                                        upper.emplace_back(count, data);
                                    });
        m_tx = std::make_unique<Tx>(m_profile.pdcp,
                                    FixtureContext(m_profile.pdcp, m_direction, m_profile.rb, securityGeneration,
                                                   perturbation, perturbation),
                                    [this](const Bytes &pdu) {
                                        attempts.push_back(pdu);
                                        const bool submitted = m_rlc->tryReceiveSdu(pdu.data(), pdu.size(), m_nextSduId);
                                        event(submitted ? "rlc-admitted" : "rlc-backpressure", pdu.size());
                                        if (submitted)
                                            ++m_nextSduId;
                                        return submitted;
                                    });
        const auto c = m_profile.capacity;
        m_rlc.reset(m_profile.am ? rlc::NewAmEntity(this, m_profile.rlcSn, c, c, -1, -1, 4, 20, 10, 0)
                                 : rlc::NewUmEntity(this, m_profile.rlcSn, 10, c, c));
        m_rlc->timerCycle(m_now);
    }

    void deliverSdu(rlc::IRlcEntity *owner, uint8_t *data, int size) override
    {
        REQUIRE(owner == m_rlc.get());
        REQUIRE(size > 0);
        Frame assembled{m_generation, Bytes(data, data + size)};
        rlcDeliveries.push_back(assembled);
        event("rlc-reassembled", size);
        REQUIRE(callback(assembled));
    }

    void maxRetransmissionReached(rlc::IRlcEntity *owner) override
    {
        REQUIRE(owner == m_rlc.get());
        FAIL("unexpected RLC max retransmission");
    }

    void sduSuccessfulDelivery(rlc::IRlcEntity *owner, int id) override
    {
        REQUIRE(owner == m_rlc.get());
        event("am-acknowledged", id);
        acknowledged.push_back(id);
    }

  public:
    std::vector<Bytes> attempts;
    std::vector<Frame> rlcDeliveries;
    std::vector<Delivery> upper;
    std::vector<int> acknowledged;

    Endpoint(ProfilePair profile, Direction direction) : m_profile(profile), m_direction(direction) { open(); }

    TxResult submit(const Bytes &data) { return m_tx->submit(data.data(), data.size()); }
    bool retry() { return m_tx->retry(); }
    bool pending() const { return m_tx->hasPending(); }
    uint64_t count() const { return m_tx->nextCount(); }
    const Rx &rx() const { return *m_rx; }
    std::string trace() const { return m_trace.str(); }

    void seed(uint32_t tx, uint32_t rx)
    {
        StateSeed::Set(*m_tx, tx);
        StateSeed::Set(*m_rx, rx);
    }

    Frame grant(int capacity)
    {
        event("grant", capacity);
        Frame frame{m_generation, Bytes(capacity)};
        const int size = m_rlc->createPdu(frame.wire.data(), capacity);
        REQUIRE(size >= 0);
        REQUIRE(size <= capacity);
        frame.wire.resize(size);
        return frame;
    }

    bool receive(Frame frame)
    {
        if (frame.generation != m_generation)
        {
            event("stale-transport", frame.generation);
            return false;
        }
        REQUIRE_FALSE(frame.wire.empty());
        event("rlc-received", frame.wire.size());
        m_rlc->receivePdu(frame.wire.data(), frame.wire.size());
        return true;
    }

    bool callback(const Frame &assembled)
    {
        if (assembled.generation != m_generation)
        {
            event("stale-callback", assembled.generation);
            return false;
        }
        return m_rx->receive(assembled.wire.data(), assembled.wire.size(), m_now) == RxResult::Accepted;
    }

    void at(Tick time)
    {
        REQUIRE(time >= m_now);
        m_now = time;
    }

    std::optional<Timer> rlcTimer() const
    {
        const auto deadline = m_rlc->nextTimerDeadline();
        return deadline ? std::optional<Timer>(Timer{m_generation, static_cast<Tick>(*deadline)}) : std::nullopt;
    }

    bool dispatchRlc(Timer timer)
    {
        if (timer.generation != m_generation)
        {
            event("stale-rlc-timer", timer.generation);
            return false;
        }
        if (timer.due > m_now)
            return false;
        event("rlc-timer", timer.due);
        m_rlc->timerCycle(m_now);
        return true;
    }

    std::optional<Timer> pdcpTimer() const
    {
        if (const auto deadline = m_rx->state().deadline)
            return Timer{m_generation, *deadline};
        return std::nullopt;
    }

    bool dispatchPdcp(Timer timer)
    {
        if (timer.generation != m_generation)
        {
            event("stale-pdcp-timer", timer.generation);
            return false;
        }
        if (timer.due > m_now)
            return false;
        event("pdcp-timer", timer.due);
        return m_rx->expire(m_now);
    }

    void replace()
    {
        ++m_generation; // fence old events before discarding buffers.
        m_tx->release();
        m_rx->release();
        m_rlc->reestablishment();
        m_nextSduId = 1;
        open();
        event("replacement", m_generation);
    }
};

Frame Route(Endpoint &from, Endpoint &to, int grant)
{
    auto frame = from.grant(grant);
    REQUIRE(to.receive(frame));
    return frame;
}

} // namespace

TEST_CASE("nr/pdcp/composition: full cipher and integrity through SRB12 AM12, DRB12 AM12 and DRB18 AM18")
{
    for (const ProfilePair profile : {ProfilePair{Profile::Srb12, 12, true, 1},
                                     ProfilePair{Profile::Drb12, 12, true, 4},
                                     ProfilePair{Profile::Drb18, 18, true, 32}})
    {
        CAPTURE(static_cast<int>(profile.pdcp));
        Endpoint ue(profile, Direction::Uplink);
        Endpoint gnb(profile, Direction::Downlink);
        INFO(ue.trace());
        INFO(gnb.trace());
        const uint32_t limit = 1u << SnBits(profile.pdcp);
        ue.seed(limit - 1, 0);
        gnb.seed(0, limit - 1);
        const Bytes first{0x13, 0x4a, 0x5e, 0x90};
        const Bytes second{0x6d, 0x75, 0xd1, 0xb3};
        REQUIRE(ue.submit(first) == TxResult::Submitted);
        REQUIRE(ue.submit(second) == TxResult::Submitted);
        REQUIRE(gnb.submit(second) == TxResult::Submitted);

        const auto delayed = ue.grant(64);
        const auto later = ue.grant(64);
        Route(gnb, ue, 64);
        REQUIRE(gnb.receive(later));
        REQUIRE(gnb.receive(later));
        CHECK(gnb.upper.empty());
        CHECK(gnb.rx().state().bufferedBytes == second.size());
        REQUIRE(gnb.pdcpTimer());
        REQUIRE(gnb.receive(delayed));
        REQUIRE(gnb.receive(delayed));

        CHECK(ue.upper == std::vector<Delivery>{{0, second}});
        CHECK(gnb.upper == std::vector<Delivery>{{limit - 1, first}, {limit, second}});
        CHECK(ue.count() == limit + 1);
        CHECK(gnb.count() == 1);
        REQUIRE(gnb.rlcDeliveries.size() == 2);
        REQUIRE(ue.attempts.size() == 2);
        CHECK(gnb.rlcDeliveries[0].wire == ue.attempts[1]);
        CHECK(gnb.rlcDeliveries[1].wire == ue.attempts[0]);
        CHECK_FALSE(gnb.pdcpTimer());
        CHECK(ue.attempts[0] != gnb.attempts[0]);
        MESSAGE("COMPOSITION profile=", static_cast<int>(profile.pdcp), " RLC AM SN=", profile.rlcSn,
                " bidirectional PDCP wrap and reordering");
    }
}

TEST_CASE("nr/pdcp/composition: AM STATUS retransmits protected segment without new PDCP admission")
{
    const ProfilePair profile{Profile::Drb12, 12, true, 8};
    Endpoint ue(profile, Direction::Uplink);
    Endpoint gnb(profile, Direction::Downlink);
    INFO(ue.trace());
    INFO(gnb.trace());
    const auto plain = Hex("cafebabe0112"); // two-byte PDCP header + six payload bytes + four MAC-I bytes
    REQUIRE(ue.submit(plain) == TxResult::Submitted);
    Route(ue, gnb, 6);
    const auto lost = ue.grant(8);
    REQUIRE(lost.wire.size() == 8);
    Route(ue, gnb, 8);
    REQUIRE(gnb.upper.empty());
    REQUIRE(gnb.rlcDeliveries.empty());
    const auto timer = gnb.rlcTimer();
    REQUIRE(timer);
    CHECK(timer->due == 10);
    gnb.at(timer->due);
    ue.at(timer->due);
    REQUIRE(gnb.dispatchRlc(*timer));
    const auto report = Route(gnb, ue, 32);
    std::unique_ptr<rlc::StatusPdu> status{rlc::RlcEncoder::DecodeStatus(report.wire.data(), report.wire.size(), true)};
    REQUIRE(status);
    REQUIRE(status->nackBlocks.size() == 1);
    CHECK(status->nackBlocks[0].soStart == 4);
    CHECK(status->nackBlocks[0].soEnd == 7);

    const auto retry = Route(ue, gnb, 8);
    REQUIRE(retry.wire.size() == lost.wire.size());
    CHECK(Bytes(retry.wire.begin() + 1, retry.wire.end()) == Bytes(lost.wire.begin() + 1, lost.wire.end()));
    REQUIRE(gnb.receive(retry));
    Route(gnb, ue, 32);
    CHECK(ue.acknowledged == std::vector<int>{1});
    CHECK(ue.count() == 1);
    REQUIRE(ue.attempts.size() == 1);
    REQUIRE(gnb.rlcDeliveries.size() == 1);
    CHECK(gnb.rlcDeliveries[0].wire == ue.attempts[0]);
    CHECK(gnb.upper == std::vector<Delivery>{{0, plain}});
    MESSAGE("COMPOSITION AM missing SO 4-7 recovered; sealed PDU and COUNT unchanged");
}

TEST_CASE("nr/pdcp/composition: UM6 loss, PDCP gap expiry, replay and generation-fenced replacement")
{
    const ProfilePair profile{Profile::Drb12, 6, false, 5, 16};
    Endpoint ue(profile, Direction::Uplink);
    Endpoint gnb(profile, Direction::Downlink);
    INFO(ue.trace());
    INFO(gnb.trace());
    const Bytes first{0x33, 0x4a};
    const Bytes second{0x6b, 0x10};
    REQUIRE(ue.submit(first) == TxResult::Submitted);
    REQUIRE(ue.submit(second) == TxResult::Submitted);
    CHECK(ue.submit(first) == TxResult::Pending);
    REQUIRE(ue.pending());
    CHECK(ue.count() == 3);
    const auto staleTransport = ue.grant(64); // loss in the old epoch
    Route(ue, gnb, 64);
    REQUIRE(gnb.rlcDeliveries.size() == 1);
    CHECK(gnb.rlcDeliveries[0].wire == ue.attempts[1]);
    CHECK(gnb.upper.empty());
    const auto timer = gnb.pdcpTimer();
    REQUIRE(timer);
    CHECK(timer->due == 8);
    gnb.at(7);
    CHECK_FALSE(gnb.dispatchPdcp(*timer));
    gnb.at(8);
    REQUIRE(gnb.dispatchPdcp(*timer));
    CHECK(gnb.upper == std::vector<Delivery>{{1, second}});
    const Frame oldCallback = gnb.rlcDeliveries.front();
    CHECK_FALSE(gnb.callback(oldCallback));
    CHECK(gnb.upper.size() == 1);

    const auto upperBefore = gnb.upper;
    ue.at(8);
    // Receive only the last downlink UM segment to create an actual old-generation RLC deadline.
    REQUIRE(gnb.submit(first) == TxResult::Submitted);
    const auto lostDownlink = gnb.grant(4);
    REQUIRE(lostDownlink.wire.size() == 4);
    Route(gnb, ue, 64);
    REQUIRE(ue.upper.empty());
    const auto oldRlcTimer = ue.rlcTimer();
    REQUIRE(oldRlcTimer);
    ue.replace();
    gnb.replace();
    CHECK_FALSE(ue.pending());
    CHECK(ue.count() == 0);
    CHECK_FALSE(gnb.receive(staleTransport));
    CHECK_FALSE(gnb.callback(oldCallback));
    CHECK_FALSE(gnb.dispatchPdcp(*timer));
    ue.at(oldRlcTimer->due);
    CHECK_FALSE(ue.dispatchRlc(*oldRlcTimer));
    CHECK(gnb.rx().state().next == 0);
    CHECK(gnb.upper == upperBefore);
    CHECK_FALSE(gnb.callback({oldCallback.generation + 1, oldCallback.wire}));
    REQUIRE(ue.submit(first) == TxResult::Submitted);
    Route(ue, gnb, 64);
    CHECK(gnb.upper == std::vector<Delivery>{{1, second}, {0, first}});
    for (unsigned epoch = 3; epoch <= 10; ++epoch)
    {
        REQUIRE(ue.submit(first) == TxResult::Submitted);
        const auto delayed = ue.grant(64);
        REQUIRE(delayed.generation == epoch - 1);
        REQUIRE_FALSE(delayed.wire.empty());
        const auto deferred = gnb.rlcDeliveries.back();
        ue.replace();
        gnb.replace();
        CHECK_FALSE(gnb.receive(delayed));
        CHECK_FALSE(gnb.callback(deferred));
        CHECK(gnb.rx().state().next == 0);
        // Exercise replacement repeatedly without preserving a key or a transport queue.
        REQUIRE(ue.submit(second) == TxResult::Submitted);
        Route(ue, gnb, 64);
        CHECK(gnb.upper.back() == Delivery{0, second});
    }
    MESSAGE("COMPOSITION UM loss expired; old transport, delivery and timers blocked across replacements");
}

TEST_CASE("nr/pdcp/composition: real RLC admission saturation and retry isolate concurrent bearer pairs")
{
    Endpoint ue({Profile::Drb12, 6, false, 10, 8}, Direction::Uplink);
    Endpoint gnb({Profile::Drb12, 6, false, 10, 8}, Direction::Downlink);
    Endpoint otherUe({Profile::Srb12, 12, true, 1}, Direction::Uplink);
    Endpoint otherGnb({Profile::Srb12, 12, true, 1}, Direction::Downlink);
    INFO(ue.trace());
    INFO(gnb.trace());
    const Bytes a{0x32, 0xab};
    const Bytes b{0x72, 0xdd};
    REQUIRE(ue.submit(a) == TxResult::Submitted);
    REQUIRE(ue.submit(b) == TxResult::Pending);
    CHECK(ue.submit(a) == TxResult::Busy);
    CHECK_FALSE(ue.retry());

    REQUIRE(otherUe.submit(b) == TxResult::Submitted);
    Route(otherUe, otherGnb, 64);
    CHECK(otherGnb.upper == std::vector<Delivery>{{0, b}});
    CHECK(gnb.upper.empty());

    Route(ue, gnb, 64);
    REQUIRE(ue.retry());
    Route(ue, gnb, 64);
    REQUIRE(ue.attempts.size() == 4);
    CHECK(ue.attempts[1] == ue.attempts[2]);
    CHECK(ue.attempts[2] == ue.attempts[3]);
    CHECK(gnb.upper == std::vector<Delivery>{{0, a}, {1, b}});
    CHECK(otherGnb.upper == std::vector<Delivery>{{0, b}});
    CHECK(otherGnb.rx().state().deliver == 1);
    CHECK(ue.count() == 2);
    CHECK(otherUe.count() == 1);
    MESSAGE("COMPOSITION RLC rejected two submissions of same sealed PDU before successful retry");
}
