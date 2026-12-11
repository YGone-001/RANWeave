#include <ext/doctest/doctest.h>

#include "bearer.hpp"

using namespace nrRlcTest;

TEST_CASE("lib/rlc/tm: transparent FIFO, backpressure, grants and reset")
{
    Bearer bearer(Bearer::Mode::TM, 0, 5);
    auto &a = bearer.endpoints[0];
    auto &b = bearer.endpoints[1];
    INFO(bearer.trace());
    const Bytes first{1, 2, 3};
    const Bytes next{4, 5};
    REQUIRE(a.submit(first, 1));
    REQUIRE(a.submit(next, 2));
    REQUIRE(b.submit({6, 7}, 3));
    CHECK_FALSE(a.submit({9}, 4));
    CHECK_FALSE(a.entity->tryReceiveSdu(nullptr, 1, 4));
    CHECK_FALSE(a.entity->tryReceiveSdu(first.data(), -1, 4));
    a.entity->receivePdu(nullptr, 1);
    a.entity->receivePdu(nullptr, -1);
    CHECK(a.delivered.empty());
    a.entity->discardSdu(1);
    CHECK(a.volume().transmissionSize == 5);
    CHECK(bearer.send(0, 2).empty());
    CHECK(bearer.send(0, 5) == first);
    CHECK(bearer.send(0, 5) == next);
    CHECK(bearer.send(0, 5).empty());
    CHECK(bearer.send(1, 2) == Bytes{6, 7});
    CHECK(b.delivered == std::vector<Bytes>{first, next});
    CHECK(a.delivered == std::vector<Bytes>{{6, 7}});
    CHECK_FALSE(a.entity->nextTimerDeadline());
    REQUIRE(a.submit(first, 5));
    bearer.advance(10);
    bearer.reestablish();
    CHECK(a.volume().transmissionSize == 0);
    CHECK(a.entity->debug_getCurrentTime() == 10);
    CHECK(bearer.send(0, 5).empty());
}

TEST_CASE("lib/rlc/um: both SN profiles reassemble constrained grants across reordered duplicates")
{
    const Bytes data{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    for (int width : {6, 12})
    {
        Bearer bearer(Bearer::Mode::UM, width);
        auto &a = bearer.endpoints[0];
        auto &b = bearer.endpoints[1];
        INFO(bearer.trace());
        CAPTURE(width);
        REQUIRE(a.submit(data, 1));
        REQUIRE(b.submit({0xbd}, 2));
        CHECK(bearer.send(1, 4) == Bytes{0, 0xbd});
        CHECK(a.delivered == std::vector<Bytes>{{0xbd}});
        const int header = width == 6 ? 1 : 2;
        const int initial = a.volume().transmissionSize;
        CHECK(bearer.send(0, header).empty());
        CHECK(a.volume().transmissionSize == initial);
        const auto first = bearer.send(0, header + 4, 4);
        const auto middle = bearer.send(0, header + 2 + 4, 1, 2);
        const auto last = bearer.send(0, header + 2 + 4, 2);
        REQUIRE(first.size() == static_cast<size_t>(header + 4));
        REQUIRE(middle.size() == static_cast<size_t>(header + 6));
        REQUIRE(last.size() == static_cast<size_t>(header + 6));
        CHECK((first[0] >> 6) == 1);
        CHECK((middle[0] >> 6) == 3);
        CHECK((last[0] >> 6) == 2);
        bearer.advance(2);
        CHECK(b.delivered.empty());
        CHECK(b.volume().receptionSize == 8);
        bearer.advance(4);
        CHECK(b.delivered == std::vector<Bytes>{data});
        bearer.route(0, middle);
        bearer.route(0, last);
        CHECK(b.delivered.size() == 1);
        CHECK(b.volume().receptionSize == 0);
        CHECK(a.volume().transmissionSize == 0);
    }
}

TEST_CASE("lib/rlc/um: t-Reassembly discards missing SDUs and allows subsequent progress")
{
    for (int width : {6, 12})
    {
        Bearer bearer(Bearer::Mode::UM, width);
        auto &a = bearer.endpoints[0];
        auto &b = bearer.endpoints[1];
        INFO(bearer.trace());
        CAPTURE(width);
        const int header = width == 6 ? 1 : 2;
        REQUIRE(a.submit({1, 2, 3, 4, 5, 6}, 1));
        const auto first = bearer.send(0, header + 2);
        const auto lost = bearer.send(0, header + 4, 0, 0);
        const auto last = bearer.send(0, header + 4);
        REQUIRE_FALSE(first.empty());
        REQUIRE_FALSE(lost.empty());
        REQUIRE_FALSE(last.empty());
        CHECK(b.entity->nextTimerDeadline() == 10);
        bearer.advance(9);
        CHECK(b.volume().receptionSize == 4);
        bearer.advance(10);
        CHECK_FALSE(b.entity->nextTimerDeadline());
        CHECK(b.volume().receptionSize == 0);
        bearer.route(0, lost);
        CHECK(b.delivered.empty());
        CHECK(bearer.send(0, 16).empty());
        REQUIRE(a.submit({7, 8, 9, 10, 11, 12}, 2));
        bearer.send(0, header + 2);
        bearer.send(0, 16);
        CHECK(b.delivered == std::vector<Bytes>{{7, 8, 9, 10, 11, 12}});
    }
}

TEST_CASE("lib/rlc/um: segmented sequence numbers wrap through the real entities")
{
    for (int width : {6, 12})
    {
        Bearer bearer(Bearer::Mode::UM, width);
        auto &a = bearer.endpoints[0];
        auto &b = bearer.endpoints[1];
        INFO(bearer.trace());
        CAPTURE(width);
        const int header = width == 6 ? 1 : 2;
        for (int n = 0; n <= (1 << width); ++n)
        {
            const Bytes data{static_cast<uint8_t>(n), 2, 3, 4, 5};
            REQUIRE(a.submit(data, n));
            const auto first = bearer.send(0, header + 2);
            std::unique_ptr<UmdPdu> pdu(RlcEncoder::DecodeUmd(first.data(), first.size(), width == 6));
            REQUIRE(pdu);
            if (pdu->sn != (n % (1 << width)))
                FAIL("incorrect sequence number at transmission ", n);
            bearer.send(0, 16);
            if (b.delivered.size() != 1 || b.delivered.front() != data)
                FAIL("delivery mismatch at transmission ", n);
            b.delivered.clear();
        }
        CHECK(b.volume().receptionSize == 0);
    }
}

TEST_CASE("lib/rlc/um: RX capacity, partially sent discard and generation cleanup")
{
    Bearer bearer(Bearer::Mode::UM, 12, 8, 3);
    auto &a = bearer.endpoints[0];
    auto &b = bearer.endpoints[1];
    INFO(bearer.trace());
    REQUIRE(a.submit({1, 2, 3, 4, 5, 6}, 1));
    REQUIRE(a.submit({7, 8}, 2));
    CHECK_FALSE(a.submit({9}, 3));
    a.entity->discardSdu(2);
    const auto first = bearer.send(0, 4);
    REQUIRE_FALSE(first.empty());
    a.entity->discardSdu(1);
    CHECK(a.volume().transmissionSize == 8);
    const auto last = bearer.send(0, 8, 5);
    REQUIRE_FALSE(last.empty());
    CHECK(b.volume().receptionSize == 2);
    bearer.advance(5);
    CHECK(b.volume().receptionSize == 2);
    CHECK(b.delivered.empty());
    REQUIRE(a.submit({7, 8, 9, 10, 11}, 2));
    bearer.send(0, 4, 9);
    bearer.reestablish();
    bearer.advance(20);
    CHECK(b.volume().receptionSize == 0);
    CHECK(b.delivered.empty());
    CHECK(a.entity->debug_getCurrentTime() == 20);
    REQUIRE(a.submit({0xab, 0xcd}, 3));
    bearer.send(0, 3);
    CHECK(b.delivered == std::vector<Bytes>{{0xab, 0xcd}});
}

TEST_CASE("lib/rlc/entity: only supported sequence widths and buffer configurations are accepted")
{
    Endpoint sink;
    CHECK_THROWS_AS(NewUmEntity(&sink, -1, 10, 100, 100), std::invalid_argument);
    CHECK_THROWS_AS(NewUmEntity(&sink, 31, 10, 100, 100), std::invalid_argument);
    CHECK_THROWS_AS(NewUmEntity(&sink, 6, -1, 100, 100), std::invalid_argument);
    CHECK_THROWS_AS(NewAmEntity(&sink, 6, 100, 100, -1, -1, 2, 10, 10, 0), std::invalid_argument);
    CHECK_THROWS_AS(NewAmEntity(&sink, 18, 100, 100, 0, -1, 2, 10, 10, 0), std::invalid_argument);
    CHECK_THROWS_AS(NewTmEntity(&sink, -1), std::invalid_argument);
    CHECK_THROWS_AS(NewTmEntity(nullptr, 10), std::invalid_argument);
}
