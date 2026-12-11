#include <ext/doctest/doctest.h>

#include "bearer.hpp"

using namespace nrRlcTest;

TEST_CASE("lib/rlc/am: all gaps for one SN fit before STATUS acknowledges beyond it")
{
    for (int width : {12, 18})
    {
        CAPTURE(width);
        const bool shortSn = width == 12;
        const int header = shortSn ? 2 : 3;
        Bearer bearer(AmProfile{width, 64, -1, -1, 1});
        INFO(bearer.trace());
        auto &tx = bearer.endpoints[0];
        auto &rx = bearer.endpoints[1];
        const Bytes payload{0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        REQUIRE(tx.submit(payload, 29));
        Bytes last;
        for (int part = 0; part < 5; ++part)
        {
            last = bearer.send(0, header + 2 + (part == 0 ? 0 : 2), 0, part % 2 == 0 ? 1 : 0);
            REQUIRE_FALSE(last.empty());
        }
        bearer.advance(10);
        auto limited = status(bearer.send(1, 3 + header + 4), shortSn);
        REQUIRE(limited);
        CHECK(limited->ackSn == 0);
        CHECK(limited->nackBlocks.empty());
        CHECK(tx.acknowledged.empty());
        CHECK(tx.volume().retransmissionSize == 0);

        bearer.route(0, last); // Poll on duplicate triggers a new STATUS.
        const auto report = status(bearer.send(1, 32, 0, 2), shortSn);
        REQUIRE(report);
        CHECK(report->ackSn == 1);
        REQUIRE(report->nackBlocks.size() == 2);
        CHECK(report->nackBlocks[0].soStart == 2);
        CHECK(report->nackBlocks[0].soEnd == 3);
        CHECK(report->nackBlocks[1].soStart == 6);
        CHECK(report->nackBlocks[1].soEnd == 7);
        CHECK(tx.failureCount == 0);
        CHECK(tx.volume().retransmissionSize == 2 * (header + 4));
        REQUIRE_FALSE(bearer.send(0, 12).empty());
        REQUIRE_FALSE(bearer.send(0, 12).empty());
        REQUIRE(status(bearer.send(1, 12), shortSn));
        CHECK(tx.acknowledged == std::vector<int>{29});
        CHECK(rx.delivered == std::vector<Bytes>{payload});
    }
}
