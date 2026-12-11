#include "fixture.hpp"

#include <ext/doctest/doctest.h>

using namespace nr::pdcp;
using nr::pdcp::testing::Hex;

TEST_CASE("nr/pdcp/codec: independent TS 38.323 header and trailer layouts")
{
    struct Vector { Profile profile; uint32_t sn; const char *hex; };
    const Vector vectors[] = {
        {Profile::Srb12, 0, "0000"}, {Profile::Srb12, 0x0a, "000a"}, {Profile::Srb12, 0xfff, "0fff"},
        {Profile::Drb12, 0, "8000"}, {Profile::Drb12, 0x0a, "800a"}, {Profile::Drb12, 0xfff, "8fff"},
        {Profile::Drb18, 0, "800000"}, {Profile::Drb18, 0x100, "800100"}, {Profile::Drb18, 0x3ffff, "83ffff"},
    };
    for (const auto &vector : vectors)
    {
        auto expected = Hex(vector.hex);
        Bytes header(expected.size() + 1, 0xcb);
        REQUIRE(EncodeHeader(vector.profile, vector.sn, header.data(), expected.size()));
        CHECK(Bytes(header.begin(), header.end() - 1) == expected);
        CHECK(header.back() == 0xcb);
        for (bool integrity : {false, true})
        {
            auto pdu = expected;
            pdu[0] |= vector.profile == Profile::Srb12 ? 0xf0 : vector.profile == Profile::Drb12 ? 0x70 : 0x7c;
            pdu.push_back(0x66);
            const size_t tagSize = integrity || vector.profile == Profile::Srb12 ? 4 : 0;
            pdu.resize(pdu.size() + tagSize, 0xa7);
            PduLayout layout;
            REQUIRE(DecodeLayout(vector.profile, integrity, pdu.data(), pdu.size(), layout) == WireResult::Data);
            CHECK(layout.sn == vector.sn);
            CHECK(layout.headerSize == expected.size());
            CHECK(layout.payloadSize == 1);
            CHECK(layout.trailerSize == tagSize);
        }
    }
}

TEST_CASE("nr/pdcp/codec: bounds, explicit control and invalid profiles")
{
    std::array<uint8_t, 5> storage{0x80, 0xab, 0xcd, 0xef, 0x11};
    const auto original = storage;
    const auto invalid = static_cast<Profile>(255);
    PduLayout untouched{0x123, 5, 6, 7};
    CHECK_FALSE(EncodeHeader(invalid, 0, storage.data(), storage.size()));
    CHECK_FALSE(EncodeHeader(Profile::Drb12, 0xfff, nullptr, 2));
    CHECK_FALSE(EncodeHeader(Profile::Drb18, 0, storage.data(), 2));
    CHECK_FALSE(EncodeHeader(Profile::Drb18, 0x40000, storage.data(), storage.size()));
    CHECK_FALSE(EncodeHeader(Profile::Srb12, 0x1000, storage.data(), storage.size()));
    CHECK(storage == original);

    CHECK(DecodeLayout(invalid, false, storage.data(), storage.size(), untouched) == WireResult::Invalid);
    CHECK(DecodeLayout(Profile::Drb12, false, nullptr, 16, untouched) == WireResult::Invalid);
    for (size_t size = 0; size <= storage.size(); ++size)
        CHECK(DecodeLayout(Profile::Drb18, true, storage.data(), size, untouched) == WireResult::Invalid);
    storage[0] = 0x10;
    CHECK(DecodeLayout(Profile::Drb12, false, storage.data(), storage.size(), untouched) == WireResult::UnsupportedControl);
    CHECK(untouched.sn == 0x123);
    CHECK(untouched.payloadSize == 6);
    Bytes big(9008, 0x80);
    CHECK(DecodeLayout(Profile::Drb18, true, big.data(), big.size(), untouched) == WireResult::Invalid);
    REQUIRE(DecodeLayout(Profile::Drb18, true, big.data(), big.size() - 1, untouched) == WireResult::Data);
    CHECK(untouched.payloadSize == 9000);
}
