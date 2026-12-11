#include <ext/doctest/doctest.h>

#include "bearer.hpp"

using namespace nrRlcTest;

TEST_CASE("lib/rlc/um: pending allocations remain charged until the last segment leaves")
{
    Bearer bearer(Bearer::Mode::UM, 6, 6);
    INFO(bearer.trace());
    auto &tx = bearer.endpoints[0];
    REQUIRE(tx.submit({1, 2, 3, 4, 5, 6}, 1));
    REQUIRE_FALSE(bearer.send(0, 4).empty());
    CHECK_FALSE(tx.submit({7}, 2));
    CHECK(tx.volume().transmissionSize == 6);
    REQUIRE_FALSE(bearer.send(0, 8).empty());
    REQUIRE(tx.submit({7}, 2));
    REQUIRE_FALSE(bearer.send(0, 8).empty());
    CHECK(bearer.endpoints[1].delivered == std::vector<Bytes>{{1, 2, 3, 4, 5, 6}, {7}});
}
