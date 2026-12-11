#include <ext/doctest/doctest.h>

#include <array>

#include "bearer.hpp"

using namespace nrRlcTest;

TEST_CASE("lib/rlc/am: both profiles deliver both directions once with delayed duplicates")
{
    for (int width : {12, 18})
    {
        CAPTURE(width);
        Bearer bearer(AmProfile{width});
        INFO(bearer.trace());
        auto &a = bearer.endpoints[0];
        auto &b = bearer.endpoints[1];

        REQUIRE(a.submit({0xa1, 0xa2}, 71));
        REQUIRE(b.submit({0xb1}, 82));
        const auto first = bearer.send(0, 12, 4, 2);
        REQUIRE_FALSE(first.empty());
        auto invalid = first;
        invalid.resize(width == 12 ? 2 : 3);
        bearer.route(0, invalid);
        CHECK(b.delivered.empty());
        CHECK_FALSE(b.entity->nextTimerDeadline());

        REQUIRE_FALSE(bearer.send(1, 12, 1).empty());
        bearer.advance(3);
        CHECK(a.delivered == std::vector<Bytes>{{0xb1}});
        CHECK(a.acknowledged.empty());
        const auto replyToB = status(bearer.send(0, 12), width == 12);
        REQUIRE(replyToB);
        CHECK(replyToB->ackSn == 1);
        CHECK(replyToB->nackBlocks.empty());
        CHECK(b.acknowledged == std::vector<int>{82});
        bearer.advance(4);
        CHECK(b.delivered == std::vector<Bytes>{{0xa1, 0xa2}});
        REQUIRE(status(bearer.send(1, 12, 0, 2), width == 12));
        CHECK(a.acknowledged == std::vector<int>{71});
        CHECK_FALSE(a.entity->nextTimerDeadline());
    }
}

TEST_CASE("lib/rlc/am: a missing middle segment is NACKed, resegmented and delivered once")
{
    const Bytes data{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    for (int width : {12, 18})
    {
        CAPTURE(width);
        Bearer bearer(AmProfile{width, 64, -1, -1, 1, 20, 10, 0});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        const int header = width == 12 ? 2 : 3;
        REQUIRE(tx.submit(data, 8));
        const auto first = amd(bearer.send(0, header + 4), width == 12);
        const auto middle = amd(bearer.send(0, header + 2 + 4, 0, 0), width == 12);
        const auto last = amd(bearer.send(0, header + 2 + 4, 1), width == 12);
        REQUIRE(first);
        REQUIRE(middle);
        REQUIRE(last);
        CHECK(first->si == ESegmentInfo::FIRST);
        CHECK(middle->si == ESegmentInfo::MIDDLE);
        CHECK(last->si == ESegmentInfo::LAST);
        CHECK(last->p);
        bearer.advance(1);
        CHECK(rx.delivered.empty());
        CHECK(rx.volume().receptionSize == 8);
        CHECK(rx.entity->nextTimerDeadline() == 11);
        CHECK(bearer.send(1, 32).empty());
        bearer.advance(10);
        CHECK(bearer.send(1, 32).empty());
        bearer.advance(11);
        const auto feedbackWire = bearer.send(1, 32, 0, 2);
        auto report = status(feedbackWire, width == 12);
        REQUIRE(report);
        CHECK(report->ackSn == 1);
        REQUIRE(report->nackBlocks.size() == 1);
        CHECK(report->nackBlocks[0].nackSn == 0);
        CHECK(report->nackBlocks[0].soStart == 4);
        CHECK(report->nackBlocks[0].soEnd == 7);
        CHECK(tx.failureCount == 0);
        CHECK(tx.volume().retransmissionSize == header + 6);
        CHECK(bearer.grant(0, header + 2).empty());
        const auto retry1 = amd(bearer.send(0, header + 4, 3, 2), width == 12);
        const auto retry2 = amd(bearer.send(0, header + 4), width == 12);
        REQUIRE(retry1);
        REQUIRE(retry2);
        CHECK(retry1->so == 4);
        CHECK(retry2->so == 6);
        CHECK(rx.delivered.empty());
        bearer.advance(14);
        REQUIRE(status(bearer.send(1, 32), width == 12));
        CHECK(rx.delivered == std::vector<Bytes>{data});
        CHECK(tx.acknowledged == std::vector<int>{8});
        CHECK(rx.volume().receptionSize == 0);
        CHECK(tx.volume().retransmissionSize == 0);
    }
}

TEST_CASE("lib/rlc/am: STATUS rejects future ACK, invalid ranges and acknowledgement of an unsent suffix")
{
    for (int width : {12, 18})
    {
        CAPTURE(width);
        Bearer bearer(AmProfile{width, 8});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        const int header = width == 12 ? 2 : 3;
        const bool shortSn = width == 12;
        REQUIRE(tx.submit({1, 2, 3, 4, 5, 6}, 11));
        REQUIRE(tx.submit({7, 8}, 12));
        CHECK_FALSE(tx.submit({9}, 13));
        tx.entity->discardSdu(12);
        const auto partial = bearer.send(0, header + 2);
        REQUIRE_FALSE(partial.empty());
        tx.entity->discardSdu(11);
        const auto expectedVolume = tx.volume().transmissionSize;
        for (const StatusPdu &invalid : {StatusPdu{1, {}}, StatusPdu{2, {}}, StatusPdu{1, {{0, 8, 9, -1}}},
                                         StatusPdu{1, {{0, -1, -1, 2}}}, StatusPdu{1, {{1, -1, -1, -1}}}})
            bearer.route(1, feedback(invalid, shortSn));
        CHECK(tx.acknowledged.empty());
        CHECK(tx.volume().transmissionSize == expectedVolume);
        CHECK(tx.volume().retransmissionSize == 0);
        CHECK_FALSE(tx.submit({0xa1, 0xa2, 0xa3}, 13));

        // Exercise receiver-generated completion after the outstanding bytes.
        const auto last = amd(bearer.send(0, 32), shortSn);
        REQUIRE(last);
        CHECK(last->sn == 0);
        CHECK(last->so == 2);
        REQUIRE(status(bearer.send(1, 32, 0, 2), shortSn));
        CHECK(rx.delivered == std::vector<Bytes>{{1, 2, 3, 4, 5, 6}});
        CHECK(tx.acknowledged == std::vector<int>{11});
        bearer.route(1, feedback({0, {}}, shortSn));
        CHECK(tx.acknowledged == std::vector<int>{11});
        REQUIRE(tx.submit({0xa1, 0xa2, 0xa3}, 13));
    }
}

TEST_CASE("lib/rlc/am: restrictive STATUS grants advance through a run without acknowledging a hole")
{
    for (int width : {12, 18})
    {
        CAPTURE(width);
        Bearer bearer(AmProfile{width});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        const int nackSize = width == 12 ? 2 : 3;
        const bool shortSn = width == 12;
        for (int sn = 0; sn < 4; ++sn)
        {
            REQUIRE(tx.submit({static_cast<uint8_t>(sn)}, sn));
            REQUIRE_FALSE(bearer.send(0, 8, 0, sn < 2 ? 0 : 1).empty());
        }
        bearer.advance(10);
        CHECK(bearer.grant(1, 2).empty());
        auto trimmed = status(bearer.send(1, 3 + nackSize), shortSn);
        REQUIRE(trimmed);
        CHECK(trimmed->ackSn == 1);
        REQUIRE(trimmed->nackBlocks.size() == 1);
        CHECK(trimmed->nackBlocks[0].nackSn == 0);
        CHECK(trimmed->nackBlocks[0].nackRange == -1);
        CHECK(tx.acknowledged.empty());
        REQUIRE_FALSE(bearer.send(0, 8).empty());
        const auto after = status(bearer.send(1, 32), shortSn);
        REQUIRE(after);
        REQUIRE(after->nackBlocks.size() == 1);
        CHECK(after->nackBlocks[0].nackSn == 1);
        REQUIRE_FALSE(bearer.send(0, 8).empty());
        REQUIRE(status(bearer.send(1, 32), shortSn));
        CHECK(rx.delivered == std::vector<Bytes>{{2}, {3}, {0}, {1}});
        REQUIRE(tx.acknowledged.size() == 4);
    }
}

TEST_CASE("lib/rlc/am: a compressed whole-SDU NACK range schedules precisely the lost SDUs")
{
    for (int width : {12, 18})
    {
        Bearer bearer(AmProfile{width});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        for (int sn = 0; sn < 4; ++sn)
        {
            REQUIRE(tx.submit({static_cast<uint8_t>(sn)}, sn));
            REQUIRE_FALSE(bearer.send(0, 8, 0, sn < 3 ? 0 : 1).empty());
        }
        bearer.advance(10);
        auto report = status(bearer.send(1, 32), width == 12);
        REQUIRE(report);
        CHECK(report->ackSn == 4);
        REQUIRE(report->nackBlocks.size() == 1);
        CHECK(report->nackBlocks[0].nackSn == 0);
        CHECK(report->nackBlocks[0].nackRange == 3);
        CHECK(tx.acknowledged == std::vector<int>{3});
        for (int sn = 0; sn < 3; ++sn)
        {
            const auto retry = amd(bearer.send(0, 8), width == 12);
            REQUIRE(retry);
            CHECK(retry->sn == sn);
        }
        REQUIRE(status(bearer.send(1, 32), width == 12));
        CHECK(tx.acknowledged == std::vector<int>{3, 0, 1, 2});
        CHECK(bearer.endpoints[1].delivered == std::vector<Bytes>{{3}, {0}, {1}, {2}});
    }
}

TEST_CASE("lib/rlc/am: poll thresholds and STATUS prohibit use explicit logical time")
{
    for (const auto &profile : {AmProfile{12, 100, 2, -1, 3, 20, 10, 7},
                                AmProfile{18, 100, -1, 4, 3, 20, 10, 7}})
    {
        Bearer bearer(profile);
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        for (int i = 0; i < 4; ++i)
            REQUIRE(tx.submit({0x12, static_cast<uint8_t>(i)}, i));
        const auto first = amd(bearer.send(0, 16), profile.width == 12);
        const auto secondWire = bearer.send(0, 16);
        const auto second = amd(secondWire, profile.width == 12);
        REQUIRE(first);
        REQUIRE(second);
        CHECK_FALSE(first->p);
        CHECK(second->p);
        CHECK(tx.entity->nextTimerDeadline() == 20);
        auto feedback = status(bearer.send(1, 16), profile.width == 12);
        REQUIRE(feedback);
        CHECK(feedback->ackSn == 2);
        CHECK_FALSE(tx.entity->nextTimerDeadline());
        bearer.route(0, secondWire, 0, 2);
        CHECK(rx.entity->nextTimerDeadline() == 7);
        bearer.advance(6);
        CHECK(bearer.send(1, 16).empty());
        bearer.advance(7);
        REQUIRE(status(bearer.send(1, 16), profile.width == 12));
        CHECK(rx.delivered.size() == 2);
    }
}

TEST_CASE("lib/rlc/am: poll timeout recovers lost STATUS and indicates the retry threshold once")
{
    for (int width : {12, 18})
    {
        Bearer bearer(AmProfile{width, 32, -1, -1, 1, 20});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        REQUIRE(tx.submit({0xab}, 42));
        REQUIRE_FALSE(bearer.send(0, 8, 0, 0).empty()); // Lost poll-bearing AMD.
        bearer.advance(19);
        CHECK(bearer.grant(0, 8).empty());
        bearer.advance(20);
        auto firstRetry = amd(bearer.send(0, 8), width == 12);
        REQUIRE(firstRetry);
        CHECK(firstRetry->p);
        CHECK(firstRetry->sn == 0);
        CHECK(tx.failureCount == 0);
        REQUIRE(status(bearer.send(1, 16, 0, 0), width == 12)); // Lost real STATUS.
        bearer.advance(40);
        CHECK(tx.failureCount == 1);
        REQUIRE_FALSE(bearer.send(0, 8, 0, 0).empty());
        bearer.advance(60);
        CHECK(tx.failureCount == 1);
        REQUIRE_FALSE(bearer.send(0, 8, 0, 2).empty());
        REQUIRE(status(bearer.send(1, 16), width == 12));
        CHECK(tx.acknowledged == std::vector<int>{42});
        CHECK(rx.delivered == std::vector<Bytes>{{0xab}});
        CHECK_FALSE(tx.entity->nextTimerDeadline());
    }
}

TEST_CASE("lib/rlc/am: actual 12 and 18 bit transmit and receive sequence numbers wrap")
{
    for (int width : {12, 18})
    {
        CAPTURE(width);
        Bearer bearer(AmProfile{width, 4});
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        const int modulus = 1 << width;
        std::array<uint8_t, 8> wire{};
        for (int i = 0; i <= modulus; ++i)
        {
            const uint8_t payload = static_cast<uint8_t>(i ^ 0xb3);
            if (!tx.entity->tryReceiveSdu(&payload, 1, i))
                FAIL("admission failed at sequence step ", i);
            const auto len = tx.entity->createPdu(wire.data(), wire.size());
            const int sn = width == 12 ? ((wire[0] & 15) << 8) | wire[1]
                                      : ((wire[0] & 3) << 16) | (wire[1] << 8) | wire[2];
            if (len != (width == 12 ? 3 : 4) || sn != i % modulus)
                FAIL("SN or grant mismatch at sequence step ", i);
            rx.entity->receivePdu(wire.data(), len);
            if (rx.delivered.size() != 1 || rx.delivered[0] != Bytes{payload})
                FAIL("delivery mismatch at sequence step ", i);
            const auto ackLen = rx.entity->createPdu(wire.data(), wire.size());
            if (ackLen != 3)
                FAIL("receiver did not issue ACK at sequence step ", i);
            tx.entity->receivePdu(wire.data(), ackLen);
            if (tx.acknowledged.size() != 1 || tx.acknowledged[0] != i)
                FAIL("acknowledgement mismatch at sequence step ", i);
            rx.delivered.clear();
            tx.acknowledged.clear();
        }
        CHECK(rx.volume().receptionSize == 0);
        CHECK(tx.volume().transmissionSize == 0);
    }
}

TEST_CASE("lib/rlc/am: transmit window stalls and receive window refuses its upper edge")
{
    for (bool shortSn : {true, false})
    {
        Bearer bearer(AmProfile{shortSn ? 12 : 18});
        Bytes wire(8);
        const uint8_t byte = 0x09;
        const int size = RlcEncoder::EncodeAmd(wire.data(), wire.size(), shortSn, ESegmentInfo::FULL,
                                              0, shortSn ? 2048 : 131072, &byte, 1, true);
        REQUIRE(size > 0);
        wire.resize(size);
        bearer.route(0, wire);
        CHECK(bearer.endpoints[1].delivered.empty());
        const auto reply = status(bearer.send(1, 8), shortSn);
        REQUIRE(reply);
        CHECK(reply->ackSn == 0);
    }

    Bearer bearer(AmProfile{12, 2050});
    INFO(bearer.trace());
    auto &tx = bearer.endpoints[0];
    auto &rx = bearer.endpoints[1];
    std::array<uint8_t, 8> wire{};
    for (int i = 0; i <= 2048; ++i)
        REQUIRE(tx.submit({static_cast<uint8_t>(i)}, i));
    for (int i = 0; i < 2048; ++i)
    {
        const auto len = tx.entity->createPdu(wire.data(), wire.size());
        if (len != 3)
            FAIL("transmit window stalled early at ", i);
        rx.entity->receivePdu(wire.data(), len);
    }
    CHECK(bearer.grant(0, 8).empty());
    auto report = status(bearer.send(1, 8), true);
    REQUIRE(report);
    CHECK(report->ackSn == 2048);
    const auto next = amd(bearer.send(0, 8), true);
    REQUIRE(next);
    CHECK(next->sn == 2048);
    CHECK(rx.delivered.size() == 2049);
}

TEST_CASE("lib/rlc/am: isolated pairs bound retained queues and discard in-flight data at reset")
{
    Bearer first(AmProfile{12, 6});
    Bearer second(AmProfile{12, 6});
    INFO(first.trace());
    INFO(second.trace());
    auto &a = first.endpoints[0];
    auto &b = first.endpoints[1];
    auto &c = second.endpoints[0];
    auto &d = second.endpoints[1];
    for (int i = 0; i < 8; ++i)
    {
        REQUIRE(a.submit({0x11, static_cast<uint8_t>(i), 0x12}, i * 2));
        REQUIRE(a.submit({0x21, static_cast<uint8_t>(i), 0x22}, i * 2 + 1));
        CHECK_FALSE(a.submit({1}, 100));
        first.send(0, 5, 1);
        first.send(0, 5, 1);
        CHECK_FALSE(a.submit({1}, 100)); // Transmitted data still owns capacity.
        first.advance(i + 1);
        REQUIRE(status(first.send(1, 8), true));
    }
    CHECK(b.delivered.size() == 16);
    CHECK(a.acknowledged.size() == 16);
    CHECK(d.delivered.empty());

    REQUIRE(a.submit({0x31, 0x32}, 90));
    first.send(0, 8, 20);
    REQUIRE(a.entity->nextTimerDeadline());
    first.reestablish();
    first.advance(40);
    CHECK(b.delivered.size() == 16);
    CHECK(a.acknowledged.size() == 16);
    CHECK_FALSE(a.entity->nextTimerDeadline());
    CHECK(a.volume().transmissionSize == 0);
    REQUIRE(c.submit({0xfa}, 0));
    REQUIRE_FALSE(second.send(0, 8).empty());
    REQUIRE(status(second.send(1, 8), true));
    CHECK(d.delivered == std::vector<Bytes>{{0xfa}});
    CHECK(c.acknowledged == std::vector<int>{0});
    REQUIRE(a.submit({0xfb}, 0));
    const auto after = amd(first.send(0, 8), true);
    REQUIRE(after);
    CHECK(after->sn == 0);
    CHECK(b.delivered.back() == Bytes{0xfb});
}

TEST_CASE("lib/rlc/am: receive payload budget rejects new bytes and frees them at reset")
{
    for (int width : {12, 18})
    {
        Endpoint tx;
        Endpoint rx;
        tx.entity.reset(NewAmEntity(&tx, width, 16, 16, -1, -1, 2, 20, 10, 0));
        rx.entity.reset(NewAmEntity(&rx, width, 16, 4, -1, -1, 2, 20, 10, 0));
        std::array<uint8_t, 16> wire{};
        REQUIRE(tx.submit({1, 2, 3, 4, 5, 6}, 1));
        const int header = width == 12 ? 2 : 3;
        const auto firstSize = tx.entity->createPdu(wire.data(), header + 4);
        REQUIRE(firstSize == header + 4);
        rx.entity->receivePdu(wire.data(), firstSize);
        rx.entity->receivePdu(wire.data(), firstSize);
        CHECK(rx.volume().receptionSize == 4);
        const auto lastSize = tx.entity->createPdu(wire.data(), wire.size());
        REQUIRE(lastSize > 0);
        rx.entity->receivePdu(wire.data(), lastSize);
        CHECK(rx.volume().receptionSize == 4);
        CHECK(rx.delivered.empty());
        tx.entity->reestablishment();
        rx.entity->reestablishment();
        CHECK(rx.volume().receptionSize == 0);

        REQUIRE(tx.submit({7, 8, 9, 10}, 2));
        const auto fresh = tx.entity->createPdu(wire.data(), wire.size());
        REQUIRE(fresh == header + 4);
        rx.entity->receivePdu(wire.data(), fresh);
        CHECK(rx.delivered == std::vector<Bytes>{{7, 8, 9, 10}});
        CHECK(rx.volume().receptionSize == 0);
        const auto ack = rx.entity->createPdu(wire.data(), wire.size());
        REQUIRE(ack == 3);
        tx.entity->receivePdu(wire.data(), ack);
        CHECK(tx.acknowledged == std::vector<int>{2});
    }
}
