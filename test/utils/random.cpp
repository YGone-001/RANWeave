#include <ext/doctest/doctest.h>

#include <limits>
#include <utils/random.hpp>

TEST_CASE("utils/random: simulation sequence uses defined modulo arithmetic")
{
    Random high(std::numeric_limits<int64_t>::max());
    CHECK(high.nextL() == 9223372036848918482LL);
    CHECK(high.nextL() == 9223323692075703557LL);
    CHECK(high.nextL() == 6803664594381357976LL);

    Random low(std::numeric_limits<int64_t>::min());
    CHECK(low.nextL() == 2396403LL);
    CHECK(low.nextL() == 19779263333190LL);
    CHECK(low.nextL() == 6455354745258173177LL);
}
